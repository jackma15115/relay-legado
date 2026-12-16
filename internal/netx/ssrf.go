package netx

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const maxRedirects = 5

type SSRFPolicy struct {
	AllowPrivateNets    bool
	AllowedPrivateHosts []string
	MaxResponseBytes    int64
	DefaultTimeout      time.Duration
}

type Request struct {
	URL             string
	Method          string
	Headers         map[string]string
	Body            []byte
	FollowRedirects bool
	Timeout         time.Duration
}

type Response struct {
	URL        string
	Status     int
	StatusText string
	Headers    map[string]string
	RawHeaders map[string][]string
	SetCookies []string
	Body       []byte
	Redirected bool
	CallTimeMS int64
}

var reservedPrefixes = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::/128",
		"::1/128",
		"100::/64",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func IsPrivateOrReservedIP(raw string) bool {
	s := strings.TrimSpace(strings.Trim(raw, "[]"))
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return true
	}
	addr = addr.Unmap()
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func isHostAllowlisted(host string, list []string) bool {
	low := strings.ToLower(strings.Trim(host, "[]"))
	for _, item := range list {
		if item == low {
			return true
		}
	}
	return false
}

func validateAndResolveHost(ctx context.Context, rawURL string, policy SSRFPolicy) (*url.URL, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", fmt.Errorf("非法目标 URL: %s", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, "", fmt.Errorf("不允许的协议 %s（仅允许 http / https）", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, "", errors.New("目标 URL 缺少主机名")
	}

	bypass := policy.AllowPrivateNets || isHostAllowlisted(host, policy.AllowedPrivateHosts)

	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if !bypass && IsPrivateOrReservedIP(addr.String()) {
			return nil, "", fmt.Errorf("已拦截私网/回环地址请求: %s", host)
		}
		return u, addr.String(), nil
	}

	lowHost := strings.ToLower(host)
	if !bypass && (lowHost == "localhost" || strings.HasSuffix(lowHost, ".localhost")) {
		return nil, "", fmt.Errorf("已拦截本机域名请求: %s", host)
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, "", fmt.Errorf("DNS 解析失败 (%s): %w", host, err)
	}
	if len(ips) == 0 {
		return nil, "", fmt.Errorf("DNS 解析无记录: %s", host)
	}
	if !bypass {
		for _, ip := range ips {
			if IsPrivateOrReservedIP(ip.IP.String()) {
				return nil, "", fmt.Errorf("已拦截解析到私网/回环 IP 的目标: %s (%s)", host, ip.IP.String())
			}
		}
	}
	return u, ips[0].IP.String(), nil
}

func readLimitedBytes(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("上游响应体超过上限 (%d bytes)", limit)
	}
	return raw, nil
}

func sanitizeRequestURL(u *url.URL) string {
	cp := *u
	if cp.RawQuery != "" {
		var b strings.Builder
		b.Grow(len(cp.RawQuery) + 16)
		for i := 0; i < len(cp.RawQuery); i++ {
			c := cp.RawQuery[i]
			if c == ' ' {
				b.WriteString("%20")
			} else if c < 0x20 || c >= 0x7f || c == '"' || c == '<' || c == '>' || c == '{' || c == '}' || c == '|' || c == '\\' || c == '^' || c == '`' {
				fmt.Fprintf(&b, "%%%02X", c)
			} else {
				b.WriteByte(c)
			}
		}
		cp.RawQuery = b.String()
	}
	return cp.String()
}

// Fetch 执行带 SSRF 防护、DNS 绑定、逐跳重定向校验与字节上限控制的 HTTP 请求。
func Fetch(ctx context.Context, spec Request, policy SSRFPolicy) (*Response, error) {
	started := time.Now()
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = http.MethodGet
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = policy.DefaultTimeout
	}
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	maxBytes := policy.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = 16 << 20
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	curURL := spec.URL
	curMethod := method
	curBody := spec.Body
	curHeaders := make(map[string]string, len(spec.Headers))
	for k, v := range spec.Headers {
		curHeaders[k] = v
	}

	var allSetCookies []string
	redirected := false

	for hop := 0; hop <= maxRedirects; hop++ {
		parsedURL, pinnedIP, err := validateAndResolveHost(reqCtx, curURL, policy)
		if err != nil {
			return nil, err
		}

		port := parsedURL.Port()
		if port == "" {
			if strings.EqualFold(parsedURL.Scheme, "https") {
				port = "443"
			} else {
				port = "80"
			}
		}
		pinnedAddr := net.JoinHostPort(pinnedIP, port)

		dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		transport := &http.Transport{
			DisableCompression: true,
			ForceAttemptHTTP2:  true,
			DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(dctx, network, pinnedAddr)
			},
		}
		client := &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		var bodyReader io.Reader
		if len(curBody) > 0 && curMethod != http.MethodGet && curMethod != http.MethodHead {
			bodyReader = bytes.NewReader(curBody)
		}
		req, err := http.NewRequestWithContext(reqCtx, curMethod, sanitizeRequestURL(parsedURL), bodyReader)
		if err != nil {
			transport.CloseIdleConnections()
			return nil, err
		}
		hasAcceptEnc := false
		for k, v := range curHeaders {
			if strings.EqualFold(k, "Host") {
				continue
			}
			if strings.EqualFold(k, "Accept-Encoding") {
				hasAcceptEnc = true
			}
			req.Header.Set(k, v)
		}
		if !hasAcceptEnc {
			req.Header.Set("Accept-Encoding", "gzip, deflate")
		}

		resp, err := client.Do(req)
		if err != nil {
			transport.CloseIdleConnections()
			return nil, err
		}

		setCookies := resp.Header.Values("Set-Cookie")
		if len(setCookies) > 0 {
			allSetCookies = append(allSetCookies, setCookies...)
		}

		loc := resp.Header.Get("Location")
		if spec.FollowRedirects && loc != "" &&
			(resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 303 || resp.StatusCode == 307 || resp.StatusCode == 308) {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			transport.CloseIdleConnections()

			if hop == maxRedirects {
				return nil, fmt.Errorf("重定向次数超过上限 (%d)", maxRedirects)
			}
			nextU, err := parsedURL.Parse(loc)
			if err != nil {
				return nil, fmt.Errorf("非法重定向 Location: %s", loc)
			}
			if !strings.EqualFold(nextU.Scheme, parsedURL.Scheme) || !strings.EqualFold(nextU.Host, parsedURL.Host) {
				for k := range curHeaders {
					if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "Proxy-Authorization") {
						delete(curHeaders, k)
					}
				}
			}
			if resp.StatusCode == 303 || ((resp.StatusCode == 301 || resp.StatusCode == 302) && curMethod == http.MethodPost) {
				curMethod = http.MethodGet
				curBody = nil
			}
			curURL = nextU.String()
			redirected = true
			continue
		}

		limitedWire := io.LimitReader(resp.Body, maxBytes+1)
		var reader io.Reader = limitedWire
		var closeExtra io.Closer
		enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
		if curMethod != http.MethodHead && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
			switch enc {
			case "gzip", "x-gzip":
				gz, gzErr := gzip.NewReader(limitedWire)
				if gzErr == nil {
					reader = gz
					closeExtra = gz
				}
			case "deflate":
				fl := flate.NewReader(limitedWire)
				reader = fl
				closeExtra = fl
			}
		}

		raw, readErr := readLimitedBytes(reader, maxBytes)
		if closeExtra != nil {
			_ = closeExtra.Close()
		}
		_ = resp.Body.Close()
		transport.CloseIdleConnections()
		if readErr != nil {
			return nil, readErr
		}

		headers := make(map[string]string, len(resp.Header))
		rawHeaders := make(map[string][]string, len(resp.Header))
		for k, vals := range resp.Header {
			low := strings.ToLower(k)
			cpVals := make([]string, len(vals))
			copy(cpVals, vals)
			rawHeaders[low] = cpVals
			if low == "set-cookie" || low == "content-encoding" {
				continue
			}
			headers[low] = strings.Join(vals, ", ")
		}

		return &Response{
			URL:        parsedURL.String(),
			Status:     resp.StatusCode,
			StatusText: resp.Status,
			Headers:    headers,
			RawHeaders: rawHeaders,
			SetCookies: allSetCookies,
			Body:       raw,
			Redirected: redirected,
			CallTimeMS: time.Since(started).Milliseconds(),
		}, nil
	}

	return nil, errors.New("重定向循环异常结束")
}

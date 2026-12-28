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
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxRedirects       = 5
	dnsCacheTTL        = 60 * time.Second
	maxDNSCacheEntries = 512
	maxPooledClients   = 32
	perIPDialTimeout   = 6 * time.Second
)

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

func isPrivateOrReservedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func IsPrivateOrReservedIP(raw string) bool {
	s := strings.TrimSpace(strings.Trim(raw, "[]"))
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return true
	}
	return isPrivateOrReservedAddr(addr)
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

type dnsCacheEntry struct {
	ips       []netip.Addr
	expiresAt time.Time
}

type StreamResponse struct {
	URL        string
	Status     int
	StatusText string
	Headers    http.Header
	Body       io.ReadCloser
	Redirected bool
}

var (
	dnsCacheMu sync.RWMutex
	dnsCache   = make(map[string]dnsCacheEntry)

	clientPoolMu sync.RWMutex
	clientPool   = make(map[string]*http.Client)

	streamClientPoolMu sync.RWMutex
	streamClientPool   = make(map[string]*http.Client)
)

func evictDNSCache(host string) {
	low := strings.ToLower(strings.TrimSpace(host))
	if low == "" {
		return
	}
	dnsCacheMu.Lock()
	delete(dnsCache, low)
	dnsCacheMu.Unlock()
}

func lookupHostIPs(ctx context.Context, host string, skipCache bool) ([]netip.Addr, bool, error) {
	low := strings.ToLower(strings.TrimSpace(host))
	if !skipCache {
		dnsCacheMu.RLock()
		if ent, ok := dnsCache[low]; ok && time.Now().Before(ent.expiresAt) && len(ent.ips) > 0 {
			ips := ent.ips
			dnsCacheMu.RUnlock()
			return ips, true, nil
		}
		dnsCacheMu.RUnlock()
	}

	raw, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, false, fmt.Errorf("DNS 解析失败 (%s): %w", host, err)
	}
	if len(raw) == 0 {
		return nil, false, fmt.Errorf("DNS 解析无记录: %s", host)
	}

	seen := make(map[netip.Addr]struct{}, len(raw))
	v4 := make([]netip.Addr, 0, len(raw))
	v6 := make([]netip.Addr, 0, len(raw))
	for _, ipAddr := range raw {
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		if addr.Is4() {
			v4 = append(v4, addr)
		} else {
			v6 = append(v6, addr)
		}
	}
	ordered := append(v4, v6...)
	if len(ordered) == 0 {
		return nil, false, fmt.Errorf("DNS 解析无有效 IP: %s", host)
	}

	dnsCacheMu.Lock()
	if len(dnsCache) >= maxDNSCacheEntries {
		now := time.Now()
		for k, ent := range dnsCache {
			if !now.Before(ent.expiresAt) {
				delete(dnsCache, k)
			}
		}
		if len(dnsCache) >= maxDNSCacheEntries {
			dnsCache = make(map[string]dnsCacheEntry, maxDNSCacheEntries/2)
		}
	}
	dnsCache[low] = dnsCacheEntry{
		ips:       ordered,
		expiresAt: time.Now().Add(dnsCacheTTL),
	}
	dnsCacheMu.Unlock()
	return ordered, false, nil
}

func validateIPsAgainstPolicy(host string, ips []netip.Addr, policy SSRFPolicy) error {
	if policy.AllowPrivateNets || isHostAllowlisted(host, policy.AllowedPrivateHosts) {
		return nil
	}
	for _, addr := range ips {
		if isPrivateOrReservedAddr(addr) {
			return fmt.Errorf("已拦截解析到私网/回环 IP 的目标: %s (%s)", host, addr.String())
		}
	}
	return nil
}

func validateURLHost(ctx context.Context, rawURL string, policy SSRFPolicy) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("非法目标 URL: %s", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("不允许的协议 %s（仅允许 http / https）", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("目标 URL 缺少主机名")
	}

	bypass := policy.AllowPrivateNets || isHostAllowlisted(host, policy.AllowedPrivateHosts)

	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if !bypass && isPrivateOrReservedAddr(addr) {
			return nil, fmt.Errorf("已拦截私网/回环地址请求: %s", host)
		}
		return u, nil
	}

	lowHost := strings.ToLower(host)
	if !bypass && (lowHost == "localhost" || strings.HasSuffix(lowHost, ".localhost")) {
		return nil, fmt.Errorf("已拦截本机域名请求: %s", host)
	}

	ips, _, err := lookupHostIPs(ctx, host, false)
	if err != nil {
		return nil, err
	}
	if err := validateIPsAgainstPolicy(host, ips, policy); err != nil {
		return nil, err
	}
	return u, nil
}

func dialValidatedIPs(ctx context.Context, network, port string, ips []netip.Addr) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for i, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attemptCtx := ctx
		var cancel context.CancelFunc
		if len(ips) > 1 && i < len(ips)-1 {
			attemptCtx, cancel = context.WithTimeout(ctx, perIPDialTimeout)
		}
		conn, err := dialer.DialContext(attemptCtx, network, net.JoinHostPort(ip.String(), port))
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func dialWithPolicy(ctx context.Context, network, addr string, policy SSRFPolicy) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	bypass := policy.AllowPrivateNets || isHostAllowlisted(host, policy.AllowedPrivateHosts)

	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if !bypass && isPrivateOrReservedAddr(ip) {
			return nil, fmt.Errorf("已拦截私网/回环地址请求: %s", host)
		}
		return dialValidatedIPs(ctx, network, port, []netip.Addr{ip.Unmap()})
	}

	lowHost := strings.ToLower(host)
	if !bypass && (lowHost == "localhost" || strings.HasSuffix(lowHost, ".localhost")) {
		return nil, fmt.Errorf("已拦截本机域名请求: %s", host)
	}

	ips, fromCache, err := lookupHostIPs(ctx, host, false)
	if err != nil {
		return nil, err
	}
	if err := validateIPsAgainstPolicy(host, ips, policy); err != nil {
		return nil, err
	}
	conn, err := dialValidatedIPs(ctx, network, port, ips)
	if err == nil {
		return conn, nil
	}
	if fromCache && ctx.Err() == nil {
		evictDNSCache(host)
		freshIPs, _, rerr := lookupHostIPs(ctx, host, true)
		if rerr == nil {
			if verr := validateIPsAgainstPolicy(host, freshIPs, policy); verr != nil {
				return nil, verr
			}
			if conn2, err2 := dialValidatedIPs(ctx, network, port, freshIPs); err2 == nil {
				return conn2, nil
			}
		}
	}
	return nil, err
}

func policyPoolKey(policy SSRFPolicy) (string, SSRFPolicy) {
	hosts := make([]string, 0, len(policy.AllowedPrivateHosts))
	for _, h := range policy.AllowedPrivateHosts {
		if t := strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]")); t != "" {
			hosts = append(hosts, t)
		}
	}
	sort.Strings(hosts)
	cp := SSRFPolicy{
		AllowPrivateNets:    policy.AllowPrivateNets,
		AllowedPrivateHosts: hosts,
	}
	return fmt.Sprintf("%v|%s", cp.AllowPrivateNets, strings.Join(hosts, ",")), cp
}

func getPooledClient(policy SSRFPolicy) *http.Client {
	key, policyCopy := policyPoolKey(policy)
	clientPoolMu.RLock()
	if c, ok := clientPool[key]; ok {
		clientPoolMu.RUnlock()
		return c
	}
	clientPoolMu.RUnlock()

	tr := &http.Transport{
		DisableCompression:    true,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		MaxConnsPerHost:       16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialWithPolicy(dctx, network, addr, policyCopy)
		},
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	clientPoolMu.Lock()
	if existing, ok := clientPool[key]; ok {
		clientPoolMu.Unlock()
		return existing
	}
	if len(clientPool) >= maxPooledClients {
		for k, old := range clientPool {
			if oldTr, ok := old.Transport.(*http.Transport); ok {
				oldTr.CloseIdleConnections()
			}
			delete(clientPool, k)
		}
	}
	clientPool[key] = client
	clientPoolMu.Unlock()
	return client
}

func getStreamClient(policy SSRFPolicy) *http.Client {
	key, policyCopy := policyPoolKey(policy)
	streamClientPoolMu.RLock()
	if c, ok := streamClientPool[key]; ok {
		streamClientPoolMu.RUnlock()
		return c
	}
	streamClientPoolMu.RUnlock()

	tr := &http.Transport{
		DisableCompression:    true,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		MaxConnsPerHost:       16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 25 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialWithPolicy(dctx, network, addr, policyCopy)
		},
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	streamClientPoolMu.Lock()
	if existing, ok := streamClientPool[key]; ok {
		streamClientPoolMu.Unlock()
		return existing
	}
	if len(streamClientPool) >= maxPooledClients {
		for k, old := range streamClientPool {
			if oldTr, ok := old.Transport.(*http.Transport); ok {
				oldTr.CloseIdleConnections()
			}
			delete(streamClientPool, k)
		}
	}
	streamClientPool[key] = client
	streamClientPoolMu.Unlock()
	return client
}

// FetchStream 执行带 SSRF 防护与逐跳重定向校验的流式 HTTP 请求（不将响应体缓存在内存，适合音频/媒体 Range 透传）。
// 调用方负责关闭返回的 StreamResponse.Body。
func FetchStream(ctx context.Context, spec Request, policy SSRFPolicy) (*StreamResponse, error) {
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = http.MethodGet
	}
	curURL := spec.URL
	curMethod := method
	curHeaders := make(map[string]string, len(spec.Headers))
	for k, v := range spec.Headers {
		curHeaders[k] = v
	}

	redirected := false
	client := getStreamClient(policy)

	for hop := 0; hop <= maxRedirects; hop++ {
		parsedURL, err := validateURLHost(ctx, curURL, policy)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, curMethod, sanitizeRequestURL(parsedURL), nil)
		if err != nil {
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
			// 流式媒体强制 identity，避免透明压缩破坏 Range 字节偏移与 Content-Length
			req.Header.Set("Accept-Encoding", "identity")
		}

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}

		loc := resp.Header.Get("Location")
		if spec.FollowRedirects && loc != "" &&
			(resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 303 || resp.StatusCode == 307 || resp.StatusCode == 308) {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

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
			}
			curURL = nextU.String()
			redirected = true
			continue
		}

		return &StreamResponse{
			URL:        parsedURL.String(),
			Status:     resp.StatusCode,
			StatusText: resp.Status,
			Headers:    resp.Header,
			Body:       resp.Body,
			Redirected: redirected,
		}, nil
	}

	return nil, errors.New("重定向循环异常结束")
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

	client := getPooledClient(policy)

	for hop := 0; hop <= maxRedirects; hop++ {
		parsedURL, err := validateURLHost(reqCtx, curURL, policy)
		if err != nil {
			return nil, err
		}

		var bodyReader io.Reader
		if len(curBody) > 0 && curMethod != http.MethodGet && curMethod != http.MethodHead {
			bodyReader = bytes.NewReader(curBody)
		}
		req, err := http.NewRequestWithContext(reqCtx, curMethod, sanitizeRequestURL(parsedURL), bodyReader)
		if err != nil {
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
			if readErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			}
		}
		_ = resp.Body.Close()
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

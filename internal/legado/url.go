package legado

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackma15115/relay-legado/internal/netx"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/transform"
)

const DefaultUserAgent = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36"

type StrResponse struct {
	URL        string
	Code       int
	StatusText string
	Headers    map[string]string
	RawHeaders map[string][]string
	SetCookies []string
	Cookies    map[string]string
	RawBytes   []byte
	Body       string
	CallTimeMS int64
}

var (
	metaCharsetRe = regexp.MustCompile(`(?i)<meta[^>]+charset=["']?\s*([a-z0-9_-]+)`)
	ctCharsetRe   = regexp.MustCompile(`(?i)charset=([a-z0-9_-]+)`)
	tmplExprRe    = regexp.MustCompile(`\{\{([\s\S]*?)\}\}`)
)

func lookupCharsetEncoding(charset string) encoding.Encoding {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "gbk", "gb2312", "gb-2312", "x-gbk":
		return simplifiedchinese.GBK
	case "gb18030", "gb-18030":
		return simplifiedchinese.GB18030
	case "big5", "big-5":
		return traditionalchinese.Big5
	default:
		return nil
	}
}

func DecodeResponseBody(raw []byte, contentType, explicitCharset string) string {
	cs := strings.TrimSpace(explicitCharset)
	if cs == "" && contentType != "" {
		if m := ctCharsetRe.FindStringSubmatch(contentType); len(m) > 1 {
			cs = m[1]
		}
	}
	if cs == "" {
		head := raw
		if len(head) > 2048 {
			head = head[:2048]
		}
		if m := metaCharsetRe.FindSubmatch(head); len(m) > 1 {
			cs = string(m[1])
		}
	}
	if enc := lookupCharsetEncoding(cs); enc != nil {
		if dec, err := io.ReadAll(transform.NewReader(bytes.NewReader(raw), enc.NewDecoder())); err == nil {
			return string(dec)
		}
	}
	return string(raw)
}

func encodeURIComponentWithCharset(s, charset string) string {
	enc := lookupCharsetEncoding(charset)
	if enc == nil {
		return url.QueryEscape(s)
	}
	encoded, err := io.ReadAll(transform.NewReader(strings.NewReader(s), enc.NewEncoder()))
	if err != nil {
		return url.QueryEscape(s)
	}
	var b strings.Builder
	for _, c := range encoded {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func resolveAbsoluteURL(raw, base string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "data:") {
		return raw
	}
	if strings.HasPrefix(raw, "//") {
		if strings.HasPrefix(base, "http://") {
			return "http:" + raw
		}
		return "https:" + raw
	}
	bu, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return raw
	}
	ru, err := bu.Parse(raw)
	if err != nil {
		return raw
	}
	return ru.String()
}

type URLOption struct {
	Method  string `json:"method"`
	Charset string `json:"charset"`
	Body    any    `json:"body"`
	Headers any    `json:"headers"`
	Retry   int    `json:"retry"`
	Type    string `json:"type"`
}

func SplitURLAndOption(raw string) (string, string) {
	return splitURLAndOption(raw)
}

// ParseURLOptionHeaders 从 Legado URL 尾部 JSON 选项中提取 headers 映射。
func ParseURLOptionHeaders(optJSON string) map[string]string {
	out := make(map[string]string)
	if strings.TrimSpace(optJSON) == "" {
		return out
	}
	var opt URLOption
	if err := json.Unmarshal([]byte(optJSON), &opt); err != nil || opt.Headers == nil {
		return out
	}
	switch hv := opt.Headers.(type) {
	case map[string]any:
		for k, v := range hv {
			if strings.TrimSpace(k) != "" {
				out[k] = fmt.Sprint(v)
			}
		}
	case string:
		var hm map[string]any
		if json.Unmarshal([]byte(hv), &hm) == nil {
			for k, v := range hm {
				if strings.TrimSpace(k) != "" {
					out[k] = fmt.Sprint(v)
				}
			}
		}
	}
	return out
}

func splitURLAndOption(raw string) (string, string) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasSuffix(trimmed, "}") {
		return trimmed, ""
	}
	depth := 0
	inStr := false
	esc := false
	for i := len(trimmed) - 1; i >= 0; i-- {
		ch := trimmed[i]
		if esc {
			esc = false
			continue
		}
		if ch == '\\' && inStr {
			esc = true
			continue
		}
		if ch == '"' {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		if ch == '}' {
			depth++
		} else if ch == '{' {
			depth--
			if depth == 0 {
				prefix := strings.TrimRight(trimmed[:i], " \t\r\n")
				if strings.HasSuffix(prefix, ",") {
					return strings.TrimSpace(prefix[:len(prefix)-1]), trimmed[i:]
				}
				return trimmed, ""
			}
		}
	}
	return trimmed, ""
}

type AnalyzeURL struct {
	RawRule string
	URL     string
	Method  string
	Headers map[string]string
	Body    string
	Charset string
	Type    string
	Retry   int
	BaseURL string
	Key     string
	Page    int
	Session *JSSession
}

func NewAnalyzeURL(session *JSSession, ruleURL, baseURL, key string, page int) (*AnalyzeURL, error) {
	return newAnalyzeURL(session, ruleURL, baseURL, key, page, false)
}

func newAnalyzeURL(session *JSSession, ruleURL, baseURL, key string, page int, skipSourceHeader bool) (*AnalyzeURL, error) {
	if baseURL == "" {
		baseURL = session.Source.BookSourceURL
	}
	if page <= 0 {
		page = 1
	}
	au := &AnalyzeURL{
		RawRule: ruleURL,
		Method:  http.MethodGet,
		Headers: make(map[string]string),
		BaseURL: baseURL,
		Key:     key,
		Page:    page,
		Session: session,
	}

	if !skipSourceHeader {
		for k, v := range session.SourceHeaderMap() {
			au.Headers[k] = v
		}
	}
	for k, v := range session.LoginHeaderMap() {
		au.Headers[k] = v
	}

	cur := strings.TrimSpace(ruleURL)

	if strings.HasPrefix(cur, "@Header:") {
		rest := strings.TrimPrefix(cur, "@Header:")
		if idx := strings.IndexByte(rest, '}'); idx > 0 {
			var hm map[string]any
			if err := json.Unmarshal([]byte(rest[:idx+1]), &hm); err == nil {
				for k, v := range hm {
					au.Headers[k] = fmt.Sprint(v)
				}
			}
			cur = strings.TrimSpace(rest[idx+1:])
		}
	}

	if strings.HasPrefix(cur, "@js:") {
		val, err := session.Eval(strings.TrimPrefix(cur, "@js:"), map[string]any{
			"key": key, "page": page, "baseUrl": baseURL, "result": cur,
		}, true)
		if err != nil {
			return nil, err
		}
		cur = strings.TrimSpace(toString(val))
	} else if strings.HasPrefix(strings.ToLower(cur), "<js>") {
		if end := strings.Index(strings.ToLower(cur), "</js>"); end > 0 {
			val, err := session.Eval(cur[4:end], map[string]any{
				"key": key, "page": page, "baseUrl": baseURL, "result": cur,
			}, true)
			if err != nil {
				return nil, err
			}
			tail := strings.TrimSpace(cur[end+5:])
			cur = strings.TrimSpace(toString(val))
			if tail != "" {
				cur = cur + tail
			}
		}
	}

	urlPart, optJSON := splitURLAndOption(cur)
	var opt URLOption
	if optJSON != "" {
		optExpanded := au.expandTemplate(optJSON, false)
		if err := json.Unmarshal([]byte(optExpanded), &opt); err == nil {
			if strings.TrimSpace(opt.Method) != "" {
				au.Method = strings.ToUpper(strings.TrimSpace(opt.Method))
			}
			au.Charset = strings.TrimSpace(opt.Charset)
			au.Type = strings.TrimSpace(opt.Type)
			au.Retry = opt.Retry
			if opt.Headers != nil {
				switch hv := opt.Headers.(type) {
				case map[string]any:
					for k, v := range hv {
						au.Headers[k] = fmt.Sprint(v)
					}
				case string:
					var hm map[string]any
					if json.Unmarshal([]byte(hv), &hm) == nil {
						for k, v := range hm {
							au.Headers[k] = fmt.Sprint(v)
						}
					}
				}
			}
			if opt.Body != nil {
				switch bv := opt.Body.(type) {
				case string:
					au.Body = bv
				default:
					if raw, err := json.Marshal(bv); err == nil {
						au.Body = string(raw)
					}
				}
			}
		}
	}

	expandedURL := au.expandTemplate(urlPart, true)
	au.URL = resolveAbsoluteURL(expandedURL, baseURL)

	hasUA := false
	for k := range au.Headers {
		if strings.EqualFold(k, "User-Agent") {
			hasUA = true
			break
		}
	}
	if !hasUA {
		au.Headers["User-Agent"] = DefaultUserAgent
	}
	return au, nil
}

func (a *AnalyzeURL) expandTemplate(input string, encodeKey bool) string {
	return tmplExprRe.ReplaceAllStringFunc(input, func(match string) string {
		expr := strings.TrimSpace(match[2 : len(match)-2])
		if expr == "" {
			return ""
		}
		if expr == "key" {
			if encodeKey {
				return encodeURIComponentWithCharset(a.Key, a.Charset)
			}
			return a.Key
		}
		if expr == "page" {
			return strconv.Itoa(a.Page)
		}
		if expr == "baseUrl" {
			return a.BaseURL
		}
		val, err := a.Session.Eval(expr, map[string]any{
			"key": a.Key, "page": a.Page, "baseUrl": a.BaseURL,
		}, true)
		if err != nil {
			return ""
		}
		return toString(val)
	})
}

func (a *AnalyzeURL) Fetch() (*StrResponse, error) {
	if strings.HasPrefix(a.URL, "data:") {
		rawBytes := []byte(a.URL)
		if comma := strings.IndexByte(a.URL, ','); comma >= 0 {
			meta := a.URL[5:comma]
			payload := a.URL[comma+1:]
			if strings.Contains(strings.ToLower(meta), ";base64") {
				cleaned := strings.TrimSpace(payload)
				if dec, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
					rawBytes = dec
				} else if dec, err := base64.RawStdEncoding.DecodeString(cleaned); err == nil {
					rawBytes = dec
				} else {
					rawBytes = []byte(payload)
				}
			} else if unesc, err := url.QueryUnescape(payload); err == nil {
				rawBytes = []byte(unesc)
			} else {
				rawBytes = []byte(payload)
			}
		}
		body := string(rawBytes)
		if a.Type != "" {
			body = hex.EncodeToString(rawBytes)
		} else if a.Charset != "" {
			body = DecodeResponseBody(rawBytes, "", a.Charset)
		}
		return &StrResponse{
			URL:        a.URL,
			Code:       200,
			Headers:    map[string]string{},
			RawHeaders: map[string][]string{},
			RawBytes:   rawBytes,
			Body:       body,
		}, nil
	}

	headers := make(map[string]string, len(a.Headers)+2)
	for k, v := range a.Headers {
		headers[k] = v
	}
	hasCookie := false
	for k := range headers {
		if strings.EqualFold(k, "Cookie") {
			hasCookie = true
			break
		}
	}
	if !hasCookie {
		if ck := a.Session.CookieJar.GetCookie(a.URL); ck != "" {
			headers["Cookie"] = ck
		}
	}
	if a.Method == http.MethodPost && a.Body != "" {
		hasCT := false
		for k := range headers {
			if strings.EqualFold(k, "Content-Type") {
				hasCT = true
				break
			}
		}
		if !hasCT {
			trimmedBody := strings.TrimSpace(a.Body)
			if strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[") {
				headers["Content-Type"] = "application/json; charset=utf-8"
			} else {
				headers["Content-Type"] = "application/x-www-form-urlencoded"
			}
		}
	}

	attempts := 1 + a.Retry
	if attempts > 3 {
		attempts = 3
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		resp, err := a.Session.FetchHTTP(netx.Request{
			URL:             a.URL,
			Method:          a.Method,
			Headers:         headers,
			Body:            []byte(a.Body),
			FollowRedirects: true,
		})
		if err != nil {
			lastErr = err
			if i+1 < attempts {
				time.Sleep(250 * time.Millisecond)
			}
			continue
		}
		a.Session.CookieJar.MergeSetCookies(resp.URL, resp.SetCookies)
		decoded := DecodeResponseBody(resp.Body, resp.Headers["content-type"], a.Charset)
		if a.Type != "" {
			decoded = hex.EncodeToString(resp.Body)
		}
		return &StrResponse{
			URL:        resp.URL,
			Code:       resp.Status,
			StatusText: resp.StatusText,
			Headers:    resp.Headers,
			RawHeaders: resp.RawHeaders,
			SetCookies: resp.SetCookies,
			RawBytes:   resp.Body,
			Body:       decoded,
			CallTimeMS: resp.CallTimeMS,
		}, nil
	}
	return nil, lastErr
}

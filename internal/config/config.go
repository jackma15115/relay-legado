package config

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MaxClientBodyBytes = 2 << 20 // 2 MiB
	maxCORSRules       = 64
	maxCORSRuleLen     = 256
	maxOriginLen       = 512
)

// ErrInvalidConfig 表示面板提交的配置参数不合法（如 CORS 正则语法错误）。
var ErrInvalidConfig = errors.New("invalid config")

type CacheTTLSeconds struct {
	ExploreKinds int `json:"exploreKinds"`
	Search       int `json:"search"`
	Explore      int `json:"explore"`
	Book         int `json:"book"`
	Toc          int `json:"toc"`
	Content      int `json:"content"`
}

// Settings 是可在管理面板热改并落盘到 config.json 的运行时配置。
type Settings struct {
	DeviceID          string          `json:"deviceId"`
	RequireClientAuth bool            `json:"requireClientAuth"`
	ClientAPIKey      string          `json:"clientApiKey"`
	CORSOrigins       string          `json:"corsOrigins"`
	DefaultIntervalMS int64           `json:"defaultIntervalMs"`
	CacheTTL          CacheTTLSeconds `json:"cacheTtl"`
}

type CacheTTLSecondsPatch struct {
	ExploreKinds *int `json:"exploreKinds"`
	Search       *int `json:"search"`
	Explore      *int `json:"explore"`
	Book         *int `json:"book"`
	Toc          *int `json:"toc"`
	Content      *int `json:"content"`
}

type SettingsPatch struct {
	DeviceID          *string               `json:"deviceId"`
	RequireClientAuth *bool                 `json:"requireClientAuth"`
	ClientAPIKey      *string               `json:"clientApiKey"`
	GenerateClientKey bool                  `json:"generateClientApiKey"`
	ClearClientKey    bool                  `json:"clearClientApiKey"`
	CORSOrigins       *string               `json:"corsOrigins"`
	DefaultIntervalMS *int64                `json:"defaultIntervalMs"`
	CacheTTL          *CacheTTLSecondsPatch `json:"cacheTtl"`
}

type corsRule struct {
	allowAll bool
	exact    string
	re       *regexp.Regexp
}

type CORSMatcher struct {
	rules []corsRule
}

func SubtleEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// GenerateAndroidID 生成与 Android Settings.Secure.ANDROID_ID 一致的 16 位小写十六进制设备标识。
func GenerateAndroidID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		now := uint64(time.Now().UnixNano())
		for i := 7; i >= 0; i-- {
			b[i] = byte(now & 0xff)
			now >>= 8
		}
	}
	return hex.EncodeToString(b[:])
}

func GenerateRandomToken(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		now := sha256.Sum256([]byte(fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())))
		return base64.RawURLEncoding.EncodeToString(now[:nBytes])
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".relay-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	_ = tmp.Chmod(perm)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// splitCORSRules 按逗号或换行拆分规则，但忽略正则量词/字符类/分组内的逗号。
func splitCORSRules(raw string) []string {
	var out []string
	var cur strings.Builder
	brace, bracket, paren := 0, 0, 0
	escaped := false
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			cur.WriteByte(ch)
			escaped = true
			continue
		}
		switch ch {
		case '{':
			brace++
			cur.WriteByte(ch)
		case '}':
			if brace > 0 {
				brace--
			}
			cur.WriteByte(ch)
		case '[':
			bracket++
			cur.WriteByte(ch)
		case ']':
			if bracket > 0 {
				bracket--
			}
			cur.WriteByte(ch)
		case '(':
			paren++
			cur.WriteByte(ch)
		case ')':
			if paren > 0 {
				paren--
			}
			cur.WriteByte(ch)
		case '\n', '\r':
			flush()
		case ',':
			if brace == 0 && bracket == 0 && paren == 0 {
				flush()
			} else {
				cur.WriteByte(ch)
			}
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return out
}

func compileSingleCORSRule(item string) (corsRule, error) {
	if len(item) > maxCORSRuleLen {
		return corsRule{}, fmt.Errorf("CORS 规则过长（最多 %d 字符）", maxCORSRuleLen)
	}
	if item == "*" {
		return corsRule{allowAll: true}, nil
	}
	if len(item) >= 2 && strings.HasPrefix(item, "/") && strings.HasSuffix(item, "/") {
		pat := item[1 : len(item)-1]
		if pat == "" {
			return corsRule{}, fmt.Errorf("CORS 正则 %q 不能为空", item)
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return corsRule{}, fmt.Errorf("CORS 正则 %q 语法错误: %w", item, err)
		}
		return corsRule{re: re}, nil
	}
	if len(item) > 3 && strings.EqualFold(item[:3], "re:") {
		pat := strings.TrimSpace(item[3:])
		if pat == "" {
			return corsRule{}, fmt.Errorf("CORS 正则 %q 不能为空", item)
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return corsRule{}, fmt.Errorf("CORS 正则 %q 语法错误: %w", item, err)
		}
		return corsRule{re: re}, nil
	}
	if strings.Contains(item, "*") {
		norm := strings.TrimRight(item, "/")
		parts := strings.Split(norm, "*")
		for i, p := range parts {
			parts[i] = regexp.QuoteMeta(p)
		}
		pat := "(?i)^" + strings.Join(parts, `[^/]+`) + "$"
		re, err := regexp.Compile(pat)
		if err != nil {
			return corsRule{}, fmt.Errorf("CORS 通配规则 %q 编译失败: %w", item, err)
		}
		return corsRule{re: re}, nil
	}
	return corsRule{exact: strings.TrimRight(item, "/")}, nil
}

func CompileCORSMatcher(raw string, strict bool) (*CORSMatcher, error) {
	items := splitCORSRules(raw)
	if len(items) == 0 {
		return &CORSMatcher{}, nil
	}
	if len(items) > maxCORSRules {
		if strict {
			return nil, fmt.Errorf("%w: CORS 规则数量超过上限（最多 %d 条）", ErrInvalidConfig, maxCORSRules)
		}
		items = items[:maxCORSRules]
	}
	rules := make([]corsRule, 0, len(items))
	for _, item := range items {
		r, err := compileSingleCORSRule(item)
		if err != nil {
			if strict {
				return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
			}
			log.Printf("[relay] 忽略无效 CORS 规则: %v", err)
			continue
		}
		rules = append(rules, r)
	}
	return &CORSMatcher{rules: rules}, nil
}

func (m *CORSMatcher) Match(reqOrigin string) (string, bool) {
	reqOrigin = strings.TrimSpace(reqOrigin)
	if m == nil || len(m.rules) == 0 || reqOrigin == "" || len(reqOrigin) > maxOriginLen {
		return "", false
	}
	normReq := strings.TrimRight(reqOrigin, "/")
	for _, r := range m.rules {
		if r.allowAll {
			return "*", true
		}
		if r.re != nil {
			if r.re.MatchString(normReq) {
				return reqOrigin, true
			}
			continue
		}
		if strings.EqualFold(r.exact, normReq) {
			return reqOrigin, true
		}
	}
	return "", false
}

// Config 持有进程级只读安全边界与可热改的运行时设置。
type Config struct {
	Addr                string
	AdminToken          string
	DataDir             string
	PublicURL           string
	ExecTimeout         time.Duration
	HTTPTimeout         time.Duration
	MaxUpstreamBytes    int64
	MemLimitMB          int64
	MemCacheMB          int64
	DiskCacheMaxMB      int64
	MaxSearchResults    int
	AllowPrivateNets    bool
	AllowedPrivateHosts []string

	configFilePath string
	mu             sync.RWMutex
	cur            Settings
	corsMatcher    *CORSMatcher
}

type Options struct {
	DataDir             string
	Addr                string
	AdminToken          string
	PublicURL           string
	CORSOrigins         string
	ExecTimeout         time.Duration
	HTTPTimeout         time.Duration
	MaxUpstreamBytes    int64
	MemLimitMB          *int64
	MemCacheMB          *int64
	DiskCacheMaxMB      *int64
	MaxSearchResults    *int
	AllowPrivateNets    *bool
	AllowedPrivateHosts []string
	DefaultIntervalMS   *int64
}

func envStr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func envInt(key string, def int64) int64 {
	if v, ok := os.LookupEnv(key); ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func Load(opts *Options) *Config {
	dataDir := envStr("RELAY_DATA_DIR", "./relay-data")
	if opts != nil && opts.DataDir != "" {
		dataDir = opts.DataDir
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}

	addr := envStr("LISTEN_ADDR", ":8787")
	if opts != nil && opts.Addr != "" {
		addr = opts.Addr
	}
	adminToken := envStr("RELAY_ADMIN_TOKEN", envStr("RELAY_ADMIN_KEY", ""))
	if opts != nil && opts.AdminToken != "" {
		adminToken = opts.AdminToken
	}
	publicURL := strings.TrimRight(envStr("RELAY_PUBLIC_URL", ""), "/")
	if opts != nil && opts.PublicURL != "" {
		publicURL = strings.TrimRight(opts.PublicURL, "/")
	}

	execTimeout := time.Duration(maxInt64(3000, envInt("RELAY_EXEC_TIMEOUT_MS", 45000))) * time.Millisecond
	if opts != nil && opts.ExecTimeout > 0 {
		execTimeout = opts.ExecTimeout
	}
	httpTimeout := time.Duration(maxInt64(2000, envInt("RELAY_HTTP_TIMEOUT_MS", 25000))) * time.Millisecond
	if opts != nil && opts.HTTPTimeout > 0 {
		httpTimeout = opts.HTTPTimeout
	}
	maxBytes := maxInt64(256<<10, envInt("RELAY_MAX_UPSTREAM_BYTES", 16<<20))
	if opts != nil && opts.MaxUpstreamBytes > 0 {
		maxBytes = opts.MaxUpstreamBytes
	}

	memLimitMB := maxInt64(0, envInt("RELAY_MEM_LIMIT_MB", 100))
	if opts != nil && opts.MemLimitMB != nil {
		memLimitMB = maxInt64(0, *opts.MemLimitMB)
	}
	memCacheMB := maxInt64(0, envInt("RELAY_MEM_CACHE_MB", 8))
	if opts != nil && opts.MemCacheMB != nil {
		memCacheMB = maxInt64(0, *opts.MemCacheMB)
	}
	diskCacheMaxMB := maxInt64(0, envInt("RELAY_DISK_CACHE_MAX_MB", 256))
	if opts != nil && opts.DiskCacheMaxMB != nil {
		diskCacheMaxMB = maxInt64(0, *opts.DiskCacheMaxMB)
	}
	maxSearchResults := int(maxInt64(0, envInt("RELAY_MAX_SEARCH_RESULTS", 300)))
	if opts != nil && opts.MaxSearchResults != nil {
		maxSearchResults = int(maxInt64(0, int64(*opts.MaxSearchResults)))
	}

	allowPriv := envBool("RELAY_ALLOW_PRIVATE_NETS", false)
	if opts != nil && opts.AllowPrivateNets != nil {
		allowPriv = *opts.AllowPrivateNets
	}
	var allowedHosts []string
	for _, h := range strings.Split(envStr("RELAY_ALLOWED_PRIVATE_HOSTS", ""), ",") {
		if t := strings.ToLower(strings.TrimSpace(h)); t != "" {
			allowedHosts = append(allowedHosts, t)
		}
	}
	if opts != nil && len(opts.AllowedPrivateHosts) > 0 {
		allowedHosts = opts.AllowedPrivateHosts
	}

	defaultInterval := maxInt64(0, envInt("RELAY_DEFAULT_INTERVAL_MS", 100))
	if opts != nil && opts.DefaultIntervalMS != nil {
		defaultInterval = maxInt64(0, *opts.DefaultIntervalMS)
	}
	corsOrigins := envStr("RELAY_CORS_ORIGINS", "")
	if opts != nil && opts.CORSOrigins != "" {
		corsOrigins = opts.CORSOrigins
	}

	c := &Config{
		Addr:                addr,
		AdminToken:          adminToken,
		DataDir:             dataDir,
		PublicURL:           publicURL,
		ExecTimeout:         execTimeout,
		HTTPTimeout:         httpTimeout,
		MaxUpstreamBytes:    maxBytes,
		MemLimitMB:          memLimitMB,
		MemCacheMB:          memCacheMB,
		DiskCacheMaxMB:      diskCacheMaxMB,
		MaxSearchResults:    maxSearchResults,
		AllowPrivateNets:    allowPriv,
		AllowedPrivateHosts: allowedHosts,
		configFilePath:      filepath.Join(dataDir, "config.json"),
		cur: Settings{
			DeviceID:          envStr("RELAY_DEVICE_ID", ""),
			RequireClientAuth: envBool("RELAY_CLIENT_AUTH_REQUIRED", false),
			ClientAPIKey:      envStr("RELAY_CLIENT_API_KEY", ""),
			CORSOrigins:       corsOrigins,
			DefaultIntervalMS: defaultInterval,
			CacheTTL: CacheTTLSeconds{
				ExploreKinds: int(maxInt64(0, envInt("RELAY_CACHE_TTL_EXPLORE_KINDS", 3600))),
				Search:       int(maxInt64(0, envInt("RELAY_CACHE_TTL_SEARCH", 600))),
				Explore:      int(maxInt64(0, envInt("RELAY_CACHE_TTL_EXPLORE", 600))),
				Book:         int(maxInt64(0, envInt("RELAY_CACHE_TTL_BOOK", 3600))),
				Toc:          int(maxInt64(0, envInt("RELAY_CACHE_TTL_TOC", 1800))),
				Content:      int(maxInt64(0, envInt("RELAY_CACHE_TTL_CONTENT", 21600))),
			},
		},
	}

	c.loadPersisted()
	c.ensureDeviceID()
	c.corsMatcher, _ = CompileCORSMatcher(c.cur.CORSOrigins, false)
	return c
}

func (c *Config) loadPersisted() {
	raw, err := os.ReadFile(c.configFilePath)
	if err != nil {
		return
	}
	var saved struct {
		DeviceID          *string               `json:"deviceId"`
		RequireClientAuth *bool                 `json:"requireClientAuth"`
		ClientAPIKey      *string               `json:"clientApiKey"`
		CORSOrigins       *string               `json:"corsOrigins"`
		DefaultIntervalMS *int64                `json:"defaultIntervalMs"`
		CacheTTL          *CacheTTLSecondsPatch `json:"cacheTtl"`
	}
	if err := json.Unmarshal(raw, &saved); err != nil {
		return
	}
	if saved.DeviceID != nil && strings.TrimSpace(*saved.DeviceID) != "" {
		c.cur.DeviceID = strings.TrimSpace(*saved.DeviceID)
	}
	if saved.RequireClientAuth != nil {
		c.cur.RequireClientAuth = *saved.RequireClientAuth
	}
	if saved.ClientAPIKey != nil {
		c.cur.ClientAPIKey = strings.TrimSpace(*saved.ClientAPIKey)
	}
	if saved.CORSOrigins != nil {
		c.cur.CORSOrigins = strings.TrimSpace(*saved.CORSOrigins)
	}
	if saved.DefaultIntervalMS != nil && *saved.DefaultIntervalMS >= 0 {
		c.cur.DefaultIntervalMS = *saved.DefaultIntervalMS
	}
	if saved.CacheTTL != nil {
		if saved.CacheTTL.ExploreKinds != nil && *saved.CacheTTL.ExploreKinds >= 0 {
			c.cur.CacheTTL.ExploreKinds = *saved.CacheTTL.ExploreKinds
		}
		if saved.CacheTTL.Search != nil && *saved.CacheTTL.Search >= 0 {
			c.cur.CacheTTL.Search = *saved.CacheTTL.Search
		}
		if saved.CacheTTL.Explore != nil && *saved.CacheTTL.Explore >= 0 {
			c.cur.CacheTTL.Explore = *saved.CacheTTL.Explore
		}
		if saved.CacheTTL.Book != nil && *saved.CacheTTL.Book >= 0 {
			c.cur.CacheTTL.Book = *saved.CacheTTL.Book
		}
		if saved.CacheTTL.Toc != nil && *saved.CacheTTL.Toc >= 0 {
			c.cur.CacheTTL.Toc = *saved.CacheTTL.Toc
		}
		if saved.CacheTTL.Content != nil && *saved.CacheTTL.Content >= 0 {
			c.cur.CacheTTL.Content = *saved.CacheTTL.Content
		}
	}
}

func (c *Config) ensureDeviceID() {
	if strings.TrimSpace(c.cur.DeviceID) != "" {
		return
	}
	c.cur.DeviceID = GenerateAndroidID()
	if err := c.persistLocked(c.cur); err != nil {
		log.Printf("[relay] 自动生成设备标识后落盘失败: %v", err)
	}
}

func (c *Config) persistLocked(s Settings) error {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return WriteFileAtomic(c.configFilePath, raw, 0o600)
}

func (c *Config) Snapshot() Settings {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cur
}

func (c *Config) MatchCORS(reqOrigin string) (allowOrigin string, allowed bool, configured bool) {
	c.mu.RLock()
	m := c.corsMatcher
	configured = strings.TrimSpace(c.cur.CORSOrigins) != ""
	c.mu.RUnlock()
	if !configured || m == nil {
		return "", false, configured
	}
	allowOrigin, allowed = m.Match(reqOrigin)
	return allowOrigin, allowed, true
}

func (c *Config) Apply(p SettingsPatch) (Settings, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	next := c.cur
	generatedKey := ""

	if p.DeviceID != nil {
		if t := strings.TrimSpace(*p.DeviceID); t != "" {
			next.DeviceID = t
		} else {
			next.DeviceID = GenerateAndroidID()
		}
	}
	if p.RequireClientAuth != nil {
		next.RequireClientAuth = *p.RequireClientAuth
	}
	if p.GenerateClientKey {
		generatedKey = GenerateRandomToken(24)
		next.ClientAPIKey = generatedKey
	} else if p.ClearClientKey {
		next.ClientAPIKey = ""
	} else if p.ClientAPIKey != nil && strings.TrimSpace(*p.ClientAPIKey) != "" {
		next.ClientAPIKey = strings.TrimSpace(*p.ClientAPIKey)
	}

	if next.RequireClientAuth && next.ClientAPIKey == "" {
		return c.cur, "", fmt.Errorf("%w: 开启下游客户端鉴权前必须设置客户端访问口令", ErrInvalidConfig)
	}

	nextMatcher := c.corsMatcher
	if p.CORSOrigins != nil {
		trimmed := strings.TrimSpace(*p.CORSOrigins)
		m, err := CompileCORSMatcher(trimmed, true)
		if err != nil {
			return c.cur, "", err
		}
		next.CORSOrigins = trimmed
		nextMatcher = m
	}

	if p.DefaultIntervalMS != nil {
		if *p.DefaultIntervalMS < 0 || *p.DefaultIntervalMS > 60000 {
			return c.cur, "", fmt.Errorf("%w: 默认限流间隔需在 0 ~ 60000 ms 之间", ErrInvalidConfig)
		}
		next.DefaultIntervalMS = *p.DefaultIntervalMS
	}

	if p.CacheTTL != nil {
		checkTTL := func(val *int, name string, dst *int) error {
			if val == nil {
				return nil
			}
			if *val < 0 || *val > 7*24*3600 {
				return fmt.Errorf("%w: 缓存时长 %s 需在 0 ~ 604800 秒之间", ErrInvalidConfig, name)
			}
			*dst = *val
			return nil
		}
		if err := checkTTL(p.CacheTTL.ExploreKinds, "exploreKinds", &next.CacheTTL.ExploreKinds); err != nil {
			return c.cur, "", err
		}
		if err := checkTTL(p.CacheTTL.Search, "search", &next.CacheTTL.Search); err != nil {
			return c.cur, "", err
		}
		if err := checkTTL(p.CacheTTL.Explore, "explore", &next.CacheTTL.Explore); err != nil {
			return c.cur, "", err
		}
		if err := checkTTL(p.CacheTTL.Book, "book", &next.CacheTTL.Book); err != nil {
			return c.cur, "", err
		}
		if err := checkTTL(p.CacheTTL.Toc, "toc", &next.CacheTTL.Toc); err != nil {
			return c.cur, "", err
		}
		if err := checkTTL(p.CacheTTL.Content, "content", &next.CacheTTL.Content); err != nil {
			return c.cur, "", err
		}
	}

	if err := c.persistLocked(next); err != nil {
		return c.cur, "", err
	}
	c.cur = next
	c.corsMatcher = nextMatcher
	return next, generatedKey, nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

package legado

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	BookSourceTypeText  = 0
	BookSourceTypeAudio = 1
	BookSourceTypeImage = 2
	BookSourceTypeFile  = 3
	BookSourceTypeVideo = 4

	BookTypeText  = 8
	BookTypeAudio = 32
	BookTypeImage = 64
	BookTypeFile  = 128
	BookTypeVideo = 4
)

type FlexChildStyle struct {
	FlexGrow         *float64 `json:"layout_flexGrow,omitempty"`
	FlexShrink       *float64 `json:"layout_flexShrink,omitempty"`
	AlignSelf        string   `json:"layout_alignSelf,omitempty"`
	FlexBasisPercent *float64 `json:"layout_flexBasisPercent,omitempty"`
	WrapBefore       *bool    `json:"layout_wrapBefore,omitempty"`
}

type ExploreKind struct {
	Title  string          `json:"title"`
	URL    string          `json:"url,omitempty"`
	Type   string          `json:"type,omitempty"`
	Action string          `json:"action,omitempty"`
	Style  *FlexChildStyle `json:"style,omitempty"`
}

type BrowserRequest struct {
	URL        string `json:"url"`
	Title      string `json:"title"`
	HTML       string `json:"html,omitempty"`
	IsDataHTML bool   `json:"isDataHtml"`
	IsAwait    bool   `json:"isAwait"`
}

type RowUI struct {
	Name    string          `json:"name"`
	Type    string          `json:"type,omitempty"`
	Action  string          `json:"action,omitempty"`
	Default string          `json:"default,omitempty"`
	Key     string          `json:"key,omitempty"`
	Hint    string          `json:"hint,omitempty"`
	Style   *FlexChildStyle `json:"style,omitempty"`
}

type BookListRule struct {
	BookList     string `json:"bookList,omitempty"`
	Name         string `json:"name,omitempty"`
	Author       string `json:"author,omitempty"`
	Intro        string `json:"intro,omitempty"`
	Kind         string `json:"kind,omitempty"`
	LastChapter  string `json:"lastChapter,omitempty"`
	UpdateTime   string `json:"updateTime,omitempty"`
	BookURL      string `json:"bookUrl,omitempty"`
	CoverURL     string `json:"coverUrl,omitempty"`
	WordCount    string `json:"wordCount,omitempty"`
	CheckKeyWord string `json:"checkKeyWord,omitempty"`
}

type BookInfoRule struct {
	Init        string `json:"init,omitempty"`
	Name        string `json:"name,omitempty"`
	Author      string `json:"author,omitempty"`
	Intro       string `json:"intro,omitempty"`
	Kind        string `json:"kind,omitempty"`
	LastChapter string `json:"lastChapter,omitempty"`
	UpdateTime  string `json:"updateTime,omitempty"`
	CoverURL    string `json:"coverUrl,omitempty"`
	TocURL      string `json:"tocUrl,omitempty"`
	WordCount   string `json:"wordCount,omitempty"`
	CanReName   string `json:"canReName,omitempty"`
}

type TocRule struct {
	PreUpdateJS string `json:"preUpdateJs,omitempty"`
	ChapterList string `json:"chapterList,omitempty"`
	ChapterName string `json:"chapterName,omitempty"`
	ChapterURL  string `json:"chapterUrl,omitempty"`
	FormatJS    string `json:"formatJs,omitempty"`
	IsVolume    string `json:"isVolume,omitempty"`
	IsVip       string `json:"isVip,omitempty"`
	IsPay       string `json:"isPay,omitempty"`
	UpdateTime  string `json:"updateTime,omitempty"`
	NextTocURL  string `json:"nextTocUrl,omitempty"`
}

type ContentRule struct {
	Content        string `json:"content,omitempty"`
	Title          string `json:"title,omitempty"`
	NextContentURL string `json:"nextContentUrl,omitempty"`
	ReplaceRegex   string `json:"replaceRegex,omitempty"`
	ImageStyle     string `json:"imageStyle,omitempty"`
	ImageDecode    string `json:"imageDecode,omitempty"`
}

// BookSource 对齐 Legado 书源实体 JSON 结构（兼容声明式书源与纯 JS mainJs 书源）。
type BookSource struct {
	BookSourceURL     string        `json:"bookSourceUrl"`
	BookSourceName    string        `json:"bookSourceName"`
	BookSourceGroup   string        `json:"bookSourceGroup,omitempty"`
	BookSourceType    int           `json:"bookSourceType"`
	BookURLPattern    string        `json:"bookUrlPattern,omitempty"`
	CustomOrder       int           `json:"customOrder,omitempty"`
	Enabled           *bool         `json:"enabled,omitempty"`
	EnabledExplore    *bool         `json:"enabledExplore,omitempty"`
	EnabledCookieJar  *bool         `json:"enabledCookieJar,omitempty"`
	ConcurrentRate    string        `json:"concurrentRate,omitempty"`
	Header            string        `json:"header,omitempty"`
	LoginURL          string        `json:"loginUrl,omitempty"`
	LoginUI           string        `json:"loginUi,omitempty"`
	LoginCheckJS      string        `json:"loginCheckJs,omitempty"`
	CoverDecodeJS     string        `json:"coverDecodeJs,omitempty"`
	BookSourceComment string        `json:"bookSourceComment,omitempty"`
	VariableComment   string        `json:"variableComment,omitempty"`
	LastUpdateTime    int64         `json:"lastUpdateTime,omitempty"`
	Weight            int           `json:"weight,omitempty"`
	ExploreURL        string        `json:"exploreUrl,omitempty"`
	SearchURL         string        `json:"searchUrl,omitempty"`
	JSLib             string        `json:"jsLib,omitempty"`
	MainJS            string        `json:"mainJs,omitempty"`
	RuleExplore       *BookListRule `json:"ruleExplore,omitempty"`
	RuleSearch        *BookListRule `json:"ruleSearch,omitempty"`
	RuleBookInfo      *BookInfoRule `json:"ruleBookInfo,omitempty"`
	RuleToc           *TocRule      `json:"ruleToc,omitempty"`
	RuleContent       *ContentRule  `json:"ruleContent,omitempty"`
}

func (s BookSource) IsJSBookSource() bool {
	return strings.TrimSpace(s.MainJS) != ""
}

func BookTypeFromSourceType(sourceType int) int {
	switch sourceType {
	case BookSourceTypeFile:
		return BookTypeText | BookTypeFile
	case BookSourceTypeImage:
		return BookTypeImage
	case BookSourceTypeAudio:
		return BookTypeAudio
	case BookSourceTypeVideo:
		return BookTypeVideo
	default:
		return BookTypeText
	}
}

func (s BookSource) BookType() int {
	return BookTypeFromSourceType(s.BookSourceType)
}

type SearchBook struct {
	BookURL            string            `json:"bookUrl"`
	Origin             string            `json:"origin"`
	OriginName         string            `json:"originName"`
	Type               int               `json:"type"`
	Name               string            `json:"name"`
	Author             string            `json:"author"`
	Kind               string            `json:"kind,omitempty"`
	CoverURL           string            `json:"coverUrl,omitempty"`
	Intro              string            `json:"intro,omitempty"`
	WordCount          string            `json:"wordCount,omitempty"`
	LatestChapterTitle string            `json:"latestChapterTitle,omitempty"`
	TocURL             string            `json:"tocUrl,omitempty"`
	Variable           map[string]string `json:"variable,omitempty"`
	InfoHTML           string            `json:"infoHtml,omitempty"`
}

type BookContext struct {
	BookURL            string            `json:"bookUrl"`
	TocURL             string            `json:"tocUrl"`
	Origin             string            `json:"origin"`
	OriginName         string            `json:"originName"`
	Type               int               `json:"type"`
	Name               string            `json:"name"`
	Author             string            `json:"author"`
	Kind               string            `json:"kind,omitempty"`
	CoverURL           string            `json:"coverUrl,omitempty"`
	Intro              string            `json:"intro,omitempty"`
	WordCount          string            `json:"wordCount,omitempty"`
	LatestChapterTitle string            `json:"latestChapterTitle,omitempty"`
	Variable           map[string]string `json:"variable,omitempty"`
	InfoHTML           string            `json:"infoHtml,omitempty"`
}

type SourceChapter struct {
	Index    int               `json:"index"`
	Title    string            `json:"title"`
	URL      string            `json:"url"`
	BaseURL  string            `json:"baseUrl"`
	BookURL  string            `json:"bookUrl"`
	IsVolume bool              `json:"isVolume,omitempty"`
	IsVip    bool              `json:"isVip,omitempty"`
	IsPay    bool              `json:"isPay,omitempty"`
	Variable map[string]string `json:"variable,omitempty"`
}

type DebugLogEntry struct {
	TimeMS  int64  `json:"timeMs"`
	State   int    `json:"state"`
	Message string `json:"message"`
}

type KVEntry struct {
	Value     string `json:"value"`
	ExpiresAt int64  `json:"expiresAt"`
}

type StateMutations struct {
	CookiesSet     map[string]string  `json:"cookiesSet"`
	CookiesDeleted []string           `json:"cookiesDeleted"`
	KVSet          map[string]KVEntry `json:"kvSet"`
	KVDeleted      []string           `json:"kvDeleted"`
}

type ExecutionResult[T any] struct {
	Data           T
	Logs           []DebugLogEntry
	Toasts         []string
	HTTPStatus     int
	RefreshExplore bool
	HasFetchError  bool
	Mutations      StateMutations
}

func CloneStringMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func CloneBookContext(b BookContext) BookContext {
	b.Variable = CloneStringMap(b.Variable)
	return b
}

func CloneChapter(ch SourceChapter) SourceChapter {
	ch.Variable = CloneStringMap(ch.Variable)
	return ch
}

/* ----------------------------- 书源文本解析 ----------------------------- */

type ParsedImport struct {
	Sources []BookSource
	URLs    []string
}

var (
	nonSafeSlugRe  = regexp.MustCompile(`[^a-zA-Z0-9_-]`)
	jsConfigNameRe = regexp.MustCompile(`name\s*:\s*["']([^"']+)["']`)
	jsConfigURLRe  = regexp.MustCompile(`(?:url|host|bookSourceUrl)\s*:\s*["'](https?://[^"']+)["']`)
)

func ParseBookSourceText(raw string) (*ParsedImport, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if trimmed == "" {
		return nil, errors.New("输入内容为空")
	}

	if strings.HasPrefix(trimmed, "[") {
		var arr []BookSource
		if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
			out := make([]BookSource, 0, len(arr))
			for _, s := range arr {
				if strings.TrimSpace(s.BookSourceURL) != "" && strings.TrimSpace(s.BookSourceName) != "" {
					out = append(out, s)
				}
			}
			if len(out) > 0 {
				return &ParsedImport{Sources: out}, nil
			}
		}
	}

	if strings.HasPrefix(trimmed, "{") {
		var sub struct {
			SourceURLs []string `json:"sourceUrls"`
		}
		if err := json.Unmarshal([]byte(trimmed), &sub); err == nil && len(sub.SourceURLs) > 0 {
			return &ParsedImport{URLs: sub.SourceURLs}, nil
		}
		var single BookSource
		if err := json.Unmarshal([]byte(trimmed), &single); err == nil && strings.TrimSpace(single.BookSourceURL) != "" {
			if strings.TrimSpace(single.BookSourceName) == "" {
				single.BookSourceName = single.BookSourceURL
			}
			return &ParsedImport{Sources: []BookSource{single}}, nil
		}
	}

	if strings.Contains(trimmed, "function search") || strings.Contains(trimmed, "function getBookInfo") {
		name := "JS 书源"
		if m := jsConfigNameRe.FindStringSubmatch(trimmed); len(m) > 1 {
			name = strings.TrimSpace(m[1])
		}
		srcURL := "js://" + strings.ToLower(nonSafeSlugRe.ReplaceAllString(name, "-"))
		if m := jsConfigURLRe.FindStringSubmatch(trimmed); len(m) > 1 {
			srcURL = strings.TrimSpace(m[1])
		}
		t := true
		return &ParsedImport{
			Sources: []BookSource{{
				BookSourceURL:  srcURL,
				BookSourceName: name,
				Enabled:        &t,
				MainJS:         trimmed,
			}},
		}, nil
	}

	lines := strings.Split(trimmed, "\n")
	var urls []string
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "http://") || strings.HasPrefix(ln, "https://") {
			urls = append(urls, ln)
		}
	}
	if len(urls) > 0 {
		return &ParsedImport{URLs: urls}, nil
	}

	return nil, errors.New("无法识别的书源格式（请提供 Legado JSON 数组/对象、sourceUrls 订阅或 JS 书源）")
}

func ParseLoginUI(raw string) []RowUI {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "[") {
		return nil
	}
	var rows []RowUI
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		return nil
	}
	return rows
}

/* ----------------------------- 内存 CookieJar ----------------------------- */

type MemoryCookieJar struct {
	mu           sync.RWMutex
	store        map[string]string
	dirtySet     map[string]string
	dirtyDeleted map[string]bool
}

func NewMemoryCookieJar(initial map[string]string) *MemoryCookieJar {
	m := make(map[string]string, len(initial))
	for k, v := range initial {
		m[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return &MemoryCookieJar{
		store:        m,
		dirtySet:     make(map[string]string),
		dirtyDeleted: make(map[string]bool),
	}
}

func CookieDomainKey(rawURLOrDomain string) string {
	s := strings.TrimSpace(rawURLOrDomain)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	s = strings.TrimPrefix(s, ".")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func parseCookieMap(cookieStr string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(cookieStr, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(part[:eq])
		v := strings.TrimSpace(part[eq+1:])
		if k != "" {
			out[k] = v
		}
	}
	return out
}

func formatCookieMap(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, "; ")
}

func (j *MemoryCookieJar) GetCookie(rawURL string) string {
	host := CookieDomainKey(rawURL)
	if host == "" {
		return ""
	}
	j.mu.RLock()
	defer j.mu.RUnlock()
	merged := make(map[string]string)
	parts := strings.Split(host, ".")
	for i := len(parts) - 2; i >= 0; i-- {
		dom := strings.Join(parts[i:], ".")
		if val, ok := j.store[dom]; ok && val != "" {
			for k, v := range parseCookieMap(val) {
				merged[k] = v
			}
		}
	}
	if val, ok := j.store[host]; ok && val != "" {
		for k, v := range parseCookieMap(val) {
			merged[k] = v
		}
	}
	return formatCookieMap(merged)
}

func (j *MemoryCookieJar) GetKey(rawURL, key string) string {
	return parseCookieMap(j.GetCookie(rawURL))[key]
}

func (j *MemoryCookieJar) setCookieLocked(dom, cookie string) {
	if dom == "" {
		return
	}
	cookie = strings.TrimSpace(cookie)
	if cookie == "" {
		j.removeCookieLocked(dom)
		return
	}
	if cur, ok := j.store[dom]; ok && cur == cookie && !j.dirtyDeleted[dom] {
		return
	}
	j.store[dom] = cookie
	j.dirtySet[dom] = cookie
	delete(j.dirtyDeleted, dom)
}

func (j *MemoryCookieJar) removeCookieLocked(dom string) {
	if dom == "" {
		return
	}
	delete(j.store, dom)
	delete(j.dirtySet, dom)
	j.dirtyDeleted[dom] = true
}

func (j *MemoryCookieJar) SetCookie(rawURL, cookie string) {
	dom := CookieDomainKey(rawURL)
	if dom == "" {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.setCookieLocked(dom, cookie)
}

func (j *MemoryCookieJar) RemoveCookie(rawURL string) {
	dom := CookieDomainKey(rawURL)
	if dom == "" {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.removeCookieLocked(dom)
}

func (j *MemoryCookieJar) MergeSetCookies(rawURL string, setCookies []string) {
	if len(setCookies) == 0 {
		return
	}
	baseDom := CookieDomainKey(rawURL)
	if baseDom == "" {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	byDom := make(map[string]map[string]string)
	for _, sc := range setCookies {
		segs := strings.Split(sc, ";")
		if len(segs) == 0 {
			continue
		}
		kv := strings.TrimSpace(segs[0])
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		name := strings.TrimSpace(kv[:eq])
		val := strings.TrimSpace(kv[eq+1:])
		if name == "" {
			continue
		}
		dom := baseDom
		deleted := false
		for _, attr := range segs[1:] {
			attr = strings.TrimSpace(attr)
			low := strings.ToLower(attr)
			if strings.HasPrefix(low, "domain=") {
				if d := CookieDomainKey(attr[7:]); d != "" {
					dom = d
				}
			} else if strings.HasPrefix(low, "max-age=0") || strings.HasPrefix(low, "max-age=-") {
				deleted = true
			}
		}
		if byDom[dom] == nil {
			byDom[dom] = parseCookieMap(j.store[dom])
		}
		if deleted {
			delete(byDom[dom], name)
		} else {
			byDom[dom][name] = val
		}
	}
	for dom, cmap := range byDom {
		formatted := formatCookieMap(cmap)
		if formatted == "" {
			j.removeCookieLocked(dom)
		} else {
			j.setCookieLocked(dom, formatted)
		}
	}
}

/* ------------------------------ 内存 KV ------------------------------ */

type MemoryKVStore struct {
	mu           sync.RWMutex
	store        map[string]KVEntry
	memStore     map[string]any
	dirtySet     map[string]KVEntry
	dirtyDeleted map[string]bool
}

func NewMemoryKVStore(initial map[string]KVEntry) *MemoryKVStore {
	m := make(map[string]KVEntry, len(initial))
	now := time.Now().UnixMilli()
	for k, v := range initial {
		if v.ExpiresAt == 0 || v.ExpiresAt > now {
			m[k] = v
		}
	}
	return &MemoryKVStore{
		store:        m,
		memStore:     make(map[string]any),
		dirtySet:     make(map[string]KVEntry),
		dirtyDeleted: make(map[string]bool),
	}
}

func (k *MemoryKVStore) Get(key string) (string, bool) {
	k.mu.RLock()
	rec, ok := k.store[key]
	k.mu.RUnlock()
	if !ok {
		return "", false
	}
	if rec.ExpiresAt > 0 && rec.ExpiresAt <= time.Now().UnixMilli() {
		k.mu.Lock()
		if cur, exists := k.store[key]; exists && cur.ExpiresAt > 0 && cur.ExpiresAt <= time.Now().UnixMilli() {
			delete(k.store, key)
		}
		k.mu.Unlock()
		return "", false
	}
	return rec.Value, true
}

func (k *MemoryKVStore) Put(key, value string, saveTimeSec int64) {
	var exp int64
	if saveTimeSec > 0 {
		exp = time.Now().UnixMilli() + saveTimeSec*1000
	}
	entry := KVEntry{Value: value, ExpiresAt: exp}
	k.mu.Lock()
	defer k.mu.Unlock()
	if cur, ok := k.store[key]; ok && cur == entry && !k.dirtyDeleted[key] {
		return
	}
	k.store[key] = entry
	k.dirtySet[key] = entry
	delete(k.dirtyDeleted, key)
}

func (k *MemoryKVStore) Delete(key string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.store, key)
	delete(k.dirtySet, key)
	k.dirtyDeleted[key] = true
}

func (k *MemoryKVStore) PutMemory(key string, val any) {
	k.mu.Lock()
	k.memStore[key] = val
	k.mu.Unlock()
}

func (k *MemoryKVStore) GetMemory(key string) any {
	k.mu.RLock()
	v := k.memStore[key]
	k.mu.RUnlock()
	return v
}

func (k *MemoryKVStore) DeleteMemory(key string) {
	k.mu.Lock()
	delete(k.memStore, key)
	k.mu.Unlock()
}

func (k *MemoryKVStore) BuildMutations(jar *MemoryCookieJar) StateMutations {
	k.mu.RLock()
	defer k.mu.RUnlock()
	jar.mu.RLock()
	defer jar.mu.RUnlock()
	m := StateMutations{
		CookiesSet: CloneStringMap(jar.dirtySet),
		KVSet:      make(map[string]KVEntry, len(k.dirtySet)),
	}
	for dom := range jar.dirtyDeleted {
		m.CookiesDeleted = append(m.CookiesDeleted, dom)
	}
	for key, val := range k.dirtySet {
		m.KVSet[key] = val
	}
	for key := range k.dirtyDeleted {
		m.KVDeleted = append(m.KVDeleted, key)
	}
	return m
}

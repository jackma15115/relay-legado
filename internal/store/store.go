package store

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackma15115/relay-legado/internal/config"
	"github.com/jackma15115/relay-legado/internal/legado"
)

// ErrInvalidSourceConfig 表示管理后台提交的书源元数据参数不合法（如非法的下发类型枚举）。
var ErrInvalidSourceConfig = errors.New("invalid source config")

type ManagedSource struct {
	ID             string            `json:"id"`
	Source         legado.BookSource `json:"source"`
	Enabled        bool              `json:"enabled"`
	EnabledExplore *bool             `json:"enabledExplore,omitempty"`
	DisplayName    *string           `json:"displayName,omitempty"`
	DisplayGroup   *string           `json:"displayGroup,omitempty"`
	DisplayType    *int              `json:"displayType,omitempty"`
	AuthSourceID   *string           `json:"authSourceId,omitempty"`
	MinIntervalMS  *int64            `json:"minIntervalMs,omitempty"`
	DeviceID       *string           `json:"deviceId,omitempty"`
	CreatedAt      int64             `json:"createdAt"`
	UpdatedAt      int64             `json:"updatedAt"`
}

func isInstanceLocalKVKey(k string) bool {
	return strings.HasPrefix(k, "sourceVariable_")
}

func isValidBookSourceType(t int) bool {
	return t >= legado.BookSourceTypeText && t <= legado.BookSourceTypeVideo
}

func (m ManagedSource) PublicType() int {
	if m.DisplayType != nil && isValidBookSourceType(*m.DisplayType) {
		return *m.DisplayType
	}
	return m.Source.BookSourceType
}

func (m ManagedSource) PublicBookType() int {
	return legado.BookTypeFromSourceType(m.PublicType())
}

// ExploreEnabled 返回该托管实例是否对外开放发现/推荐（优先读取实例覆盖值，其次继承原书源开关，默认开启）。
func (m ManagedSource) ExploreEnabled() bool {
	if m.EnabledExplore != nil {
		return *m.EnabledExplore
	}
	if m.Source.EnabledExplore != nil {
		return *m.Source.EnabledExplore
	}
	return true
}

func (m ManagedSource) PublicName() string {
	if m.DisplayName != nil {
		if t := strings.TrimSpace(*m.DisplayName); t != "" {
			return t
		}
	}
	return m.Source.BookSourceName
}

func (m ManagedSource) PublicGroup() string {
	if m.DisplayGroup != nil {
		if t := strings.TrimSpace(*m.DisplayGroup); t != "" {
			return t
		}
	}
	if m.DisplayName != nil && strings.TrimSpace(*m.DisplayName) != "" {
		return "Relay"
	}
	return m.Source.BookSourceGroup
}

type SourceMetaPatch struct {
	Enabled           *bool
	EnabledExplore    *bool
	DisplayName       *string
	ClearDisplayName  bool
	DisplayGroup      *string
	ClearDisplayGroup bool
	DisplayType       *int
	ClearDisplayType  bool
	AuthSourceID      *string
	ClearAuthSource   bool
	MinIntervalMS     *int64
	ClearInterval     bool
	DeviceID          *string
	ClearDevice       bool
	RawSource         *legado.BookSource
}

type CloneSourceOptions struct {
	DisplayName    string
	DisplayGroup   string
	DisplayType    *int
	ShareAuth      bool
	CopyState      bool
	Enabled        *bool
	EnabledExplore *bool
}

type SourceStateSnapshot struct {
	Cookies map[string]string         `json:"cookies"`
	KV      map[string]legado.KVEntry `json:"kv"`
}

type SourceStateSummary struct {
	CookieCount    int      `json:"cookieCount"`
	CookieDomains  []string `json:"cookieDomains"`
	KVCount        int      `json:"kvCount"`
	HasLoginHeader bool     `json:"hasLoginHeader"`
	HasUserInfo    bool     `json:"hasUserInfo"`
	Variable       string   `json:"variable"`
}

type Event struct {
	At      string `json:"at"`
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

func MakeManagedSourceID(bookSourceURL string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(bookSourceURL)))
	return "s_" + hex.EncodeToString(sum[:])[:12]
}

var nonSafeIDRe = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

/* ----------------------------- 上下文补水表 ----------------------------- */

type StoredBookRef struct {
	Ref      string
	SourceID string
	Book     legado.BookContext
}

type StoredChapterRef struct {
	Ref      string
	SourceID string
	BookRef  string
	Chapter  legado.SourceChapter
}

type ContextStore struct {
	mu           sync.Mutex
	maxBooks     int
	maxChapters  int
	bookOrder    *list.List
	booksByRef   map[string]*list.Element
	bookRefByKey map[string]string
	chapOrder    *list.List
	chapsByRef   map[string]*list.Element
	chapRefByKey map[string]string
}

func NewContextStore(maxBooks, maxChapters int) *ContextStore {
	return &ContextStore{
		maxBooks:     maxBooks,
		maxChapters:  maxChapters,
		bookOrder:    list.New(),
		booksByRef:   make(map[string]*list.Element),
		bookRefByKey: make(map[string]string),
		chapOrder:    list.New(),
		chapsByRef:   make(map[string]*list.Element),
		chapRefByKey: make(map[string]string),
	}
}

func makeContextRef(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return base64.RawURLEncoding.EncodeToString(sum[:])[:14]
}

func (cs *ContextStore) PutBook(sourceID string, b legado.BookContext) string {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	key := sourceID + "\x00" + b.BookURL
	ref, exists := cs.bookRefByKey[key]
	if !exists {
		ref = makeContextRef("b:" + key)
	}
	merged := legado.CloneBookContext(b)
	if (merged.TocURL != "" && merged.TocURL != merged.BookURL) || len(merged.InfoHTML) > 256<<10 {
		merged.InfoHTML = ""
	}
	if el, ok := cs.booksByRef[ref]; ok {
		prev := el.Value.(*StoredBookRef).Book
		if merged.Name == "" {
			merged.Name = prev.Name
		}
		if merged.Author == "" {
			merged.Author = prev.Author
		}
		if merged.TocURL == "" {
			merged.TocURL = prev.TocURL
		}
		if merged.CoverURL == "" {
			merged.CoverURL = prev.CoverURL
		}
		if merged.Intro == "" {
			merged.Intro = prev.Intro
		}
		if merged.InfoHTML == "" && (merged.TocURL == "" || merged.TocURL == merged.BookURL) {
			merged.InfoHTML = prev.InfoHTML
		}
		if (merged.TocURL != "" && merged.TocURL != merged.BookURL) || len(merged.InfoHTML) > 256<<10 {
			merged.InfoHTML = ""
		}
		vars := legado.CloneStringMap(prev.Variable)
		for k, v := range merged.Variable {
			vars[k] = v
		}
		merged.Variable = vars
		el.Value.(*StoredBookRef).Book = merged
		cs.bookOrder.MoveToFront(el)
		return ref
	}
	el := cs.bookOrder.PushFront(&StoredBookRef{Ref: ref, SourceID: sourceID, Book: merged})
	cs.booksByRef[ref] = el
	cs.bookRefByKey[key] = ref
	for cs.bookOrder.Len() > cs.maxBooks {
		back := cs.bookOrder.Back()
		if back == nil {
			break
		}
		rec := back.Value.(*StoredBookRef)
		cs.bookOrder.Remove(back)
		delete(cs.booksByRef, rec.Ref)
		delete(cs.bookRefByKey, rec.SourceID+"\x00"+rec.Book.BookURL)
	}
	return ref
}

func (cs *ContextStore) GetBook(sourceID, ref, bookURL string) (*StoredBookRef, bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if ref != "" {
		if el, ok := cs.booksByRef[ref]; ok {
			rec := el.Value.(*StoredBookRef)
			if rec.SourceID == sourceID {
				cs.bookOrder.MoveToFront(el)
				cp := *rec
				cp.Book = legado.CloneBookContext(rec.Book)
				return &cp, true
			}
		}
	}
	if bookURL != "" {
		if r, ok := cs.bookRefByKey[sourceID+"\x00"+bookURL]; ok {
			if el, ok := cs.booksByRef[r]; ok {
				rec := el.Value.(*StoredBookRef)
				cp := *rec
				cp.Book = legado.CloneBookContext(rec.Book)
				return &cp, true
			}
		}
	}
	return nil, false
}

func (cs *ContextStore) PutChapter(sourceID string, ch legado.SourceChapter, bookRef string) string {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	key := sourceID + "\x00" + ch.BookURL + "\x00" + ch.URL
	ref, exists := cs.chapRefByKey[key]
	if !exists {
		ref = makeContextRef("c:" + key)
	}
	merged := legado.CloneChapter(ch)
	if el, ok := cs.chapsByRef[ref]; ok {
		prev := el.Value.(*StoredChapterRef)
		vars := legado.CloneStringMap(prev.Chapter.Variable)
		for k, v := range merged.Variable {
			vars[k] = v
		}
		merged.Variable = vars
		prev.Chapter = merged
		if bookRef != "" {
			prev.BookRef = bookRef
		}
		cs.chapOrder.MoveToFront(el)
		return ref
	}
	el := cs.chapOrder.PushFront(&StoredChapterRef{Ref: ref, SourceID: sourceID, BookRef: bookRef, Chapter: merged})
	cs.chapsByRef[ref] = el
	cs.chapRefByKey[key] = ref
	for cs.chapOrder.Len() > cs.maxChapters {
		back := cs.chapOrder.Back()
		if back == nil {
			break
		}
		rec := back.Value.(*StoredChapterRef)
		cs.chapOrder.Remove(back)
		delete(cs.chapsByRef, rec.Ref)
		delete(cs.chapRefByKey, rec.SourceID+"\x00"+rec.Chapter.BookURL+"\x00"+rec.Chapter.URL)
	}
	return ref
}

func (cs *ContextStore) GetChapter(sourceID, ref, chapterURL, bookURL string) (*StoredChapterRef, bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if ref != "" {
		if el, ok := cs.chapsByRef[ref]; ok {
			rec := el.Value.(*StoredChapterRef)
			if rec.SourceID == sourceID {
				cs.chapOrder.MoveToFront(el)
				cp := *rec
				cp.Chapter = legado.CloneChapter(rec.Chapter)
				return &cp, true
			}
		}
	}
	if chapterURL != "" {
		if r, ok := cs.chapRefByKey[sourceID+"\x00"+bookURL+"\x00"+chapterURL]; ok {
			if el, ok := cs.chapsByRef[r]; ok {
				rec := el.Value.(*StoredChapterRef)
				cp := *rec
				cp.Chapter = legado.CloneChapter(rec.Chapter)
				return &cp, true
			}
		}
		for _, el := range cs.chapsByRef {
			rec := el.Value.(*StoredChapterRef)
			if rec.SourceID == sourceID && rec.Chapter.URL == chapterURL {
				cp := *rec
				cp.Chapter = legado.CloneChapter(rec.Chapter)
				return &cp, true
			}
		}
	}
	return nil, false
}

func (cs *ContextStore) ClearSource(sourceID string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for ref, el := range cs.booksByRef {
		rec := el.Value.(*StoredBookRef)
		if rec.SourceID == sourceID {
			cs.bookOrder.Remove(el)
			delete(cs.booksByRef, ref)
			delete(cs.bookRefByKey, sourceID+"\x00"+rec.Book.BookURL)
		}
	}
	for ref, el := range cs.chapsByRef {
		rec := el.Value.(*StoredChapterRef)
		if rec.SourceID == sourceID {
			cs.chapOrder.Remove(el)
			delete(cs.chapsByRef, ref)
			delete(cs.chapRefByKey, sourceID+"\x00"+rec.Chapter.BookURL+"\x00"+rec.Chapter.URL)
		}
	}
}

/* ------------------------------- 统计与事件 ------------------------------- */

type Stats struct {
	mu          sync.Mutex
	startedAt   time.Time
	requests    int64
	cacheHits   int64
	cacheMisses int64
	execCalls   int64
	execErrors  int64
	byPath      map[string]int64
	events      []Event
}

func NewStats() *Stats {
	return &Stats{
		startedAt: time.Now(),
		byPath:    make(map[string]int64),
	}
}

func (s *Stats) RecordRequest(bucket string) {
	s.mu.Lock()
	s.requests++
	s.byPath[bucket]++
	s.mu.Unlock()
}

func (s *Stats) RecordHit() {
	s.mu.Lock()
	s.cacheHits++
	s.mu.Unlock()
}

func (s *Stats) RecordMiss() {
	s.mu.Lock()
	s.cacheMisses++
	s.mu.Unlock()
}

func (s *Stats) RecordExec(err error) {
	s.mu.Lock()
	s.execCalls++
	if err != nil {
		s.execErrors++
	}
	s.mu.Unlock()
}

func (s *Stats) Log(kind, msg string) {
	if len(msg) > 400 {
		msg = msg[:400]
	}
	ev := Event{
		At:      time.Now().Format("2006-01-02 15:04:05"),
		Kind:    kind,
		Message: msg,
	}
	s.mu.Lock()
	s.events = append([]Event{ev}, s.events...)
	if len(s.events) > 200 {
		s.events = s.events[:200]
	}
	s.mu.Unlock()
}

func (s *Stats) Events() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Event, len(s.events))
	copy(out, s.events)
	return out
}

func (s *Stats) Snapshot() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := s.cacheHits + s.cacheMisses
	hitRate := 0.0
	if total > 0 {
		hitRate = float64(int(float64(s.cacheHits)/float64(total)*1000+0.5)) / 10.0
	}
	byPath := make(map[string]int64, len(s.byPath))
	for k, v := range s.byPath {
		byPath[k] = v
	}
	return map[string]any{
		"uptimeSec":   int64(time.Since(s.startedAt).Seconds()),
		"requests":    s.requests,
		"cacheHits":   s.cacheHits,
		"cacheMisses": s.cacheMisses,
		"hitRate":     hitRate,
		"execCalls":   s.execCalls,
		"execErrors":  s.execErrors,
		"byPath":      byPath,
	}
}

/* ------------------------------- 持久化存储 ------------------------------- */

type CacheOptions struct {
	MemCacheMB     int64
	DiskCacheMaxMB int64
}

type Store struct {
	sourcesFilePath   string
	stateDir          string
	mu                sync.RWMutex
	sources           map[string]*ManagedSource
	states            map[string]*SourceStateSnapshot
	ExploreKindsCache *HybridCache
	ResponseCache     *HybridCache
	Contexts          *ContextStore
}

func New(dataDir string) *Store {
	return NewWithOptions(dataDir, CacheOptions{
		MemCacheMB:     8,
		DiskCacheMaxMB: 256,
	})
}

func NewWithOptions(dataDir string, opts CacheOptions) *Store {
	totalMem := opts.MemCacheMB << 20
	if totalMem < 0 {
		totalMem = 0
	}
	totalDisk := opts.DiskCacheMaxMB << 20
	if totalDisk < 0 {
		totalDisk = 0
	}

	kindsMem := totalMem / 8
	if kindsMem > 1<<20 {
		kindsMem = 1 << 20
	}
	respMem := totalMem - kindsMem

	kindsDisk := totalDisk / 16
	if kindsDisk > 8<<20 {
		kindsDisk = 8 << 20
	}
	respDisk := totalDisk - kindsDisk

	cacheRoot := filepath.Join(dataDir, "cache")
	s := &Store{
		sourcesFilePath:   filepath.Join(dataDir, "sources.json"),
		stateDir:          filepath.Join(dataDir, "source-state"),
		sources:           make(map[string]*ManagedSource),
		states:            make(map[string]*SourceStateSnapshot),
		ExploreKindsCache: NewHybridCache(filepath.Join(cacheRoot, "kinds"), kindsMem, kindsDisk, 1000),
		ResponseCache:     NewHybridCache(filepath.Join(cacheRoot, "response"), respMem, respDisk, defaultMaxDiskEntries),
		Contexts:          NewContextStore(1000, 6000),
	}
	s.loadSources()
	return s
}

func (s *Store) loadSources() {
	raw, err := os.ReadFile(s.sourcesFilePath)
	if err != nil {
		return
	}
	var arr []*ManagedSource
	if err := json.Unmarshal(raw, &arr); err != nil {
		return
	}
	for _, item := range arr {
		if item == nil || item.ID == "" || strings.TrimSpace(item.Source.BookSourceURL) == "" {
			continue
		}
		s.sources[item.ID] = item
	}
}

func (s *Store) persistSourcesLocked() error {
	arr := make([]*ManagedSource, 0, len(s.sources))
	for _, v := range s.sources {
		arr = append(arr, v)
	}
	raw, err := json.MarshalIndent(arr, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return config.WriteFileAtomic(s.sourcesFilePath, raw, 0o600)
}

func (s *Store) statePath(sourceID string) string {
	return filepath.Join(s.stateDir, nonSafeIDRe.ReplaceAllString(sourceID, "_")+".json")
}

func (s *Store) ListSources() []ManagedSource {
	s.mu.RLock()
	out := make([]ManagedSource, 0, len(s.sources))
	for _, v := range s.sources {
		out = append(out, *v)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source.CustomOrder != out[j].Source.CustomOrder {
			return out[i].Source.CustomOrder < out[j].Source.CustomOrder
		}
		ni, nj := out[i].PublicName(), out[j].PublicName()
		if ni != nj {
			return ni < nj
		}
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Store) GetSource(id string) (ManagedSource, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.sources[id]
	if !ok {
		return ManagedSource{}, false
	}
	return *v, true
}

type ImportSummary struct {
	Added   int      `json:"added"`
	Updated int      `json:"updated"`
	Skipped int      `json:"skipped"`
	IDs     []string `json:"ids"`
}

func (s *Store) UpsertSources(incoming []legado.BookSource, overwrite bool) (ImportSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UnixMilli()
	var res ImportSummary
	for _, src := range incoming {
		if strings.TrimSpace(src.BookSourceURL) == "" {
			continue
		}
		id := MakeManagedSourceID(src.BookSourceURL)
		enabled := src.Enabled == nil || *src.Enabled
		if cur, ok := s.sources[id]; ok {
			if !overwrite {
				res.Skipped++
				continue
			}
			cur.Source = src
			cur.Enabled = enabled
			cur.UpdatedAt = now
			res.Updated++
			s.InvalidateSourceCaches(id)
		} else {
			s.sources[id] = &ManagedSource{
				ID:        id,
				Source:    src,
				Enabled:   enabled,
				CreatedAt: now,
				UpdatedAt: now,
			}
			res.Added++
		}
		res.IDs = append(res.IDs, id)
	}
	if res.Added > 0 || res.Updated > 0 {
		if err := s.persistSourcesLocked(); err != nil {
			return res, err
		}
	}
	return res, nil
}

func (s *Store) UpdateSourceMeta(id string, p SourceMetaPatch) (ManagedSource, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.sources[id]
	if !ok {
		return ManagedSource{}, false, nil
	}
	if p.RawSource != nil {
		cur.Source = *p.RawSource
		if p.EnabledExplore == nil && p.RawSource.EnabledExplore != nil {
			v := *p.RawSource.EnabledExplore
			cur.EnabledExplore = &v
		}
	}
	if p.Enabled != nil {
		cur.Enabled = *p.Enabled
		b := *p.Enabled
		cur.Source.Enabled = &b
	}
	if p.EnabledExplore != nil {
		v := *p.EnabledExplore
		cur.EnabledExplore = &v
		cur.Source.EnabledExplore = &v
	}
	if p.ClearDisplayName {
		cur.DisplayName = nil
	} else if p.DisplayName != nil {
		t := strings.TrimSpace(*p.DisplayName)
		if t == "" {
			cur.DisplayName = nil
		} else {
			cur.DisplayName = &t
		}
	}
	if p.ClearDisplayGroup {
		cur.DisplayGroup = nil
	} else if p.DisplayGroup != nil {
		t := strings.TrimSpace(*p.DisplayGroup)
		if t == "" {
			cur.DisplayGroup = nil
		} else {
			cur.DisplayGroup = &t
		}
	}
	if p.ClearDisplayType {
		cur.DisplayType = nil
	} else if p.DisplayType != nil {
		if !isValidBookSourceType(*p.DisplayType) {
			return ManagedSource{}, true, fmt.Errorf("%w: 下发类型覆盖值必须为 0~4 之间的整数", ErrInvalidSourceConfig)
		}
		v := *p.DisplayType
		cur.DisplayType = &v
	}
	if p.ClearAuthSource {
		cur.AuthSourceID = nil
	} else if p.AuthSourceID != nil {
		target := strings.TrimSpace(*p.AuthSourceID)
		if target == "" {
			cur.AuthSourceID = nil
		} else {
			if target == id {
				return ManagedSource{}, true, fmt.Errorf("%w: 不能将书源自身设为共享登录态来源", ErrInvalidSourceConfig)
			}
			if _, exists := s.sources[target]; !exists {
				return ManagedSource{}, true, fmt.Errorf("%w: 指定的共享登录态来源不存在", ErrInvalidSourceConfig)
			}
			// 防止链式/循环共享：若其他实例正依赖当前实例，不允许再指向第三者
			for otherID, other := range s.sources {
				if otherID != id && other.AuthSourceID != nil && strings.TrimSpace(*other.AuthSourceID) == id {
					return ManagedSource{}, true, fmt.Errorf("%w: 当前书源正被其他克隆实例共享登录态，无法再指向其他来源", ErrInvalidSourceConfig)
				}
			}
			// 扁平化解析到主登录态源，避免多级链
			ownerID := s.resolveAuthOwnerIDLocked(target)
			if ownerID == id {
				return ManagedSource{}, true, fmt.Errorf("%w: 共享登录态来源存在循环引用", ErrInvalidSourceConfig)
			}
			cur.AuthSourceID = &ownerID
		}
	}
	if p.ClearInterval {
		cur.MinIntervalMS = nil
	} else if p.MinIntervalMS != nil {
		if *p.MinIntervalMS < 0 {
			cur.MinIntervalMS = nil
		} else {
			v := *p.MinIntervalMS
			cur.MinIntervalMS = &v
		}
	}
	if p.ClearDevice {
		cur.DeviceID = nil
	} else if p.DeviceID != nil {
		t := strings.TrimSpace(*p.DeviceID)
		if t == "" {
			cur.DeviceID = nil
		} else {
			cur.DeviceID = &t
		}
	}
	cur.UpdatedAt = time.Now().UnixMilli()
	if err := s.persistSourcesLocked(); err != nil {
		return ManagedSource{}, true, err
	}
	s.InvalidateSourceCaches(id)
	return *cur, true, nil
}

func deepCloneBookSource(src legado.BookSource) (legado.BookSource, error) {
	raw, err := json.Marshal(src)
	if err != nil {
		return legado.BookSource{}, err
	}
	var cp legado.BookSource
	if err := json.Unmarshal(raw, &cp); err != nil {
		return legado.BookSource{}, err
	}
	return cp, nil
}

func (s *Store) generateUniqueSourceIDLocked() string {
	for i := 0; i < 16; i++ {
		var b [6]byte
		if _, err := rand.Read(b[:]); err == nil {
			id := "s_" + hex.EncodeToString(b[:])
			if _, exists := s.sources[id]; !exists {
				return id
			}
		}
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d-%d", time.Now().UnixNano(), len(s.sources))))
	return "s_" + hex.EncodeToString(sum[:])[:12]
}

// CloneSource 将已有书源克隆为完全独立的托管实例（独立 sourceId、变量、Cookie 与缓存空间）。
func (s *Store) CloneSource(sourceID string, opts CloneSourceOptions) (ManagedSource, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	orig, ok := s.sources[sourceID]
	if !ok {
		return ManagedSource{}, false, nil
	}
	if opts.DisplayType != nil && !isValidBookSourceType(*opts.DisplayType) {
		return ManagedSource{}, true, fmt.Errorf("%w: 下发类型覆盖值必须为 0~4 之间的整数", ErrInvalidSourceConfig)
	}
	clonedSrc, err := deepCloneBookSource(orig.Source)
	if err != nil {
		return ManagedSource{}, true, err
	}

	now := time.Now().UnixMilli()
	newID := s.generateUniqueSourceIDLocked()
	enabled := true
	if opts.Enabled != nil {
		enabled = *opts.Enabled
	}
	clonedSrc.Enabled = &enabled

	dn := strings.TrimSpace(opts.DisplayName)
	if dn == "" {
		dn = orig.PublicName() + " (副本)"
	}
	cloned := &ManagedSource{
		ID:          newID,
		Source:      clonedSrc,
		Enabled:     enabled,
		DisplayName: &dn,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if dg := strings.TrimSpace(opts.DisplayGroup); dg != "" {
		cloned.DisplayGroup = &dg
	} else if orig.DisplayGroup != nil && strings.TrimSpace(*orig.DisplayGroup) != "" {
		g := strings.TrimSpace(*orig.DisplayGroup)
		cloned.DisplayGroup = &g
	}
	if opts.DisplayType != nil {
		v := *opts.DisplayType
		cloned.DisplayType = &v
	} else if orig.DisplayType != nil {
		v := *orig.DisplayType
		cloned.DisplayType = &v
	}
	if opts.EnabledExplore != nil {
		v := *opts.EnabledExplore
		cloned.EnabledExplore = &v
		cloned.Source.EnabledExplore = &v
	} else if orig.EnabledExplore != nil {
		v := *orig.EnabledExplore
		cloned.EnabledExplore = &v
		cloned.Source.EnabledExplore = &v
	}
	if orig.MinIntervalMS != nil {
		v := *orig.MinIntervalMS
		cloned.MinIntervalMS = &v
	}
	if opts.ShareAuth {
		ownerID := s.resolveAuthOwnerIDLocked(sourceID)
		cloned.AuthSourceID = &ownerID
	} else if orig.DeviceID != nil && strings.TrimSpace(*orig.DeviceID) != "" {
		d := strings.TrimSpace(*orig.DeviceID)
		cloned.DeviceID = &d
	}

	s.sources[newID] = cloned
	if err := s.persistSourcesLocked(); err != nil {
		delete(s.sources, newID)
		return ManagedSource{}, true, err
	}
	if opts.ShareAuth {
		// 实时共享登录态时：Cookie/loginHeader/userInfo 均实时读取主实例，
		// 仅把原实例当前的 sourceVariable 复制一份作为新实例的独立起始配置。
		origSnap := s.getSourceStateLocked(sourceID)
		localSnap := &SourceStateSnapshot{
			Cookies: make(map[string]string),
			KV:      make(map[string]legado.KVEntry),
		}
		for k, v := range origSnap.KV {
			if isInstanceLocalKVKey(k) && (v.ExpiresAt == 0 || v.ExpiresAt > now) {
				localSnap.KV[k] = v
			}
		}
		if len(localSnap.KV) > 0 {
			if err := s.saveSourceStateLocked(newID, localSnap); err != nil {
				return *cloned, true, err
			}
		}
	} else if opts.CopyState {
		origSnap := s.getEffectiveSourceStateLocked(sourceID)
		cpSnap := &SourceStateSnapshot{
			Cookies: legado.CloneStringMap(origSnap.Cookies),
			KV:      make(map[string]legado.KVEntry, len(origSnap.KV)),
		}
		for k, v := range origSnap.KV {
			if v.ExpiresAt == 0 || v.ExpiresAt > now {
				cpSnap.KV[k] = v
			}
		}
		if err := s.saveSourceStateLocked(newID, cpSnap); err != nil {
			return *cloned, true, err
		}
	}
	return *cloned, true, nil
}

func (s *Store) resolveAuthOwnerIDLocked(sourceID string) string {
	cur, ok := s.sources[sourceID]
	if !ok || cur == nil || cur.AuthSourceID == nil {
		return sourceID
	}
	target := strings.TrimSpace(*cur.AuthSourceID)
	if target == "" || target == sourceID {
		return sourceID
	}
	visited := map[string]struct{}{sourceID: {}}
	for {
		if _, seen := visited[target]; seen {
			return sourceID
		}
		visited[target] = struct{}{}
		tSrc, exists := s.sources[target]
		if !exists || tSrc == nil {
			return sourceID
		}
		if tSrc.AuthSourceID == nil || strings.TrimSpace(*tSrc.AuthSourceID) == "" {
			return target
		}
		next := strings.TrimSpace(*tSrc.AuthSourceID)
		if next == target {
			return target
		}
		target = next
	}
}

// ResolveAuthSourceID 返回该书源实际承载 Cookie / LoginHeader / DeviceID 的主实例 ID。
// 未配置共享登录态时返回 sourceID 本身。
func (s *Store) ResolveAuthSourceID(sourceID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.resolveAuthOwnerIDLocked(sourceID)
}

func (s *Store) invalidateAuthGroupCachesLocked(authOwnerID string) {
	s.InvalidateSourceCaches(authOwnerID)
	for id := range s.sources {
		if id != authOwnerID && s.resolveAuthOwnerIDLocked(id) == authOwnerID {
			s.InvalidateSourceCaches(id)
		}
	}
}

// InvalidateAuthGroupCaches 清空指定书源及其共享登录态同组所有实例的响应缓存。
func (s *Store) InvalidateAuthGroupCaches(sourceID string) {
	s.mu.RLock()
	ownerID := s.resolveAuthOwnerIDLocked(sourceID)
	ids := []string{ownerID}
	for id := range s.sources {
		if id != ownerID && s.resolveAuthOwnerIDLocked(id) == ownerID {
			ids = append(ids, id)
		}
	}
	s.mu.RUnlock()
	for _, id := range ids {
		s.InvalidateSourceCaches(id)
	}
}

func (s *Store) DeleteSource(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	deleting, ok := s.sources[id]
	if !ok {
		return false, nil
	}

	// 若仍有克隆实例共享即将被删除书源的登录态，自动将共享会话与设备标识迁移给首个存活子实例，避免登录态丢失
	var dependents []*ManagedSource
	for otherID, other := range s.sources {
		if otherID != id && other.AuthSourceID != nil && strings.TrimSpace(*other.AuthSourceID) == id {
			dependents = append(dependents, other)
		}
	}
	if len(dependents) > 0 {
		sort.Slice(dependents, func(i, j int) bool {
			if dependents[i].CreatedAt != dependents[j].CreatedAt {
				return dependents[i].CreatedAt < dependents[j].CreatedAt
			}
			return dependents[i].ID < dependents[j].ID
		})
		oldSnap := s.getSourceStateLocked(id)
		newOwner := dependents[0]
		ownerSnap := s.getSourceStateLocked(newOwner.ID)
		now := time.Now().UnixMilli()
		for dom, ck := range oldSnap.Cookies {
			if _, exists := ownerSnap.Cookies[dom]; !exists {
				ownerSnap.Cookies[dom] = ck
			}
		}
		for k, v := range oldSnap.KV {
			if isInstanceLocalKVKey(k) {
				continue
			}
			if v.ExpiresAt == 0 || v.ExpiresAt > now {
				if _, exists := ownerSnap.KV[k]; !exists {
					ownerSnap.KV[k] = v
				}
			}
		}
		_ = s.saveSourceStateLocked(newOwner.ID, ownerSnap)
		newOwner.AuthSourceID = nil
		if newOwner.DeviceID == nil && deleting.DeviceID != nil && strings.TrimSpace(*deleting.DeviceID) != "" {
			d := strings.TrimSpace(*deleting.DeviceID)
			newOwner.DeviceID = &d
		}
		newOwner.UpdatedAt = now
		for _, sib := range dependents[1:] {
			ownerRef := newOwner.ID
			sib.AuthSourceID = &ownerRef
			sib.UpdatedAt = now
		}
	}

	delete(s.sources, id)
	delete(s.states, id)
	s.InvalidateSourceCaches(id)
	_ = os.Remove(s.statePath(id))
	return true, s.persistSourcesLocked()
}

func (s *Store) InvalidateSourceCaches(sourceID string) {
	s.ResponseCache.DeletePrefix(sourceID + ":")
	s.ExploreKindsCache.DeletePrefix(sourceID + ":")
	s.Contexts.ClearSource(sourceID)
}

func (s *Store) getSourceStateLocked(sourceID string) *SourceStateSnapshot {
	if cached, ok := s.states[sourceID]; ok {
		return cached
	}
	snap := &SourceStateSnapshot{
		Cookies: make(map[string]string),
		KV:      make(map[string]legado.KVEntry),
	}
	if raw, err := os.ReadFile(s.statePath(sourceID)); err == nil {
		var parsed SourceStateSnapshot
		if err := json.Unmarshal(raw, &parsed); err == nil {
			now := time.Now().UnixMilli()
			for k, v := range parsed.Cookies {
				snap.Cookies[k] = v
			}
			for k, v := range parsed.KV {
				if v.ExpiresAt == 0 || v.ExpiresAt > now {
					snap.KV[k] = v
				}
			}
		}
	}
	s.states[sourceID] = snap
	return snap
}

func (s *Store) getEffectiveSourceStateLocked(sourceID string) SourceStateSnapshot {
	now := time.Now().UnixMilli()
	authID := s.resolveAuthOwnerIDLocked(sourceID)
	if authID == sourceID {
		orig := s.getSourceStateLocked(sourceID)
		out := SourceStateSnapshot{
			Cookies: legado.CloneStringMap(orig.Cookies),
			KV:      make(map[string]legado.KVEntry, len(orig.KV)),
		}
		for k, v := range orig.KV {
			if v.ExpiresAt == 0 || v.ExpiresAt > now {
				out.KV[k] = v
			}
		}
		return out
	}

	authSnap := s.getSourceStateLocked(authID)
	ownSnap := s.getSourceStateLocked(sourceID)
	out := SourceStateSnapshot{
		Cookies: legado.CloneStringMap(authSnap.Cookies),
		KV:      make(map[string]legado.KVEntry, len(authSnap.KV)+len(ownSnap.KV)),
	}
	for k, v := range authSnap.KV {
		if !isInstanceLocalKVKey(k) && (v.ExpiresAt == 0 || v.ExpiresAt > now) {
			out.KV[k] = v
		}
	}
	for k, v := range ownSnap.KV {
		if isInstanceLocalKVKey(k) && (v.ExpiresAt == 0 || v.ExpiresAt > now) {
			out.KV[k] = v
		}
	}
	return out
}

func (s *Store) GetSourceState(sourceID string) SourceStateSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getEffectiveSourceStateLocked(sourceID)
}

func (s *Store) saveSourceStateLocked(sourceID string, snap *SourceStateSnapshot) error {
	s.states[sourceID] = snap
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return config.WriteFileAtomic(s.statePath(sourceID), raw, 0o600)
}

func (s *Store) applyMutationsToTargetLocked(targetID string, m legado.StateMutations) (bool, error) {
	if len(m.CookiesSet) == 0 && len(m.CookiesDeleted) == 0 && len(m.KVSet) == 0 && len(m.KVDeleted) == 0 {
		return false, nil
	}
	snap := s.getSourceStateLocked(targetID)
	changed := false
	for _, del := range m.CookiesDeleted {
		if _, exists := snap.Cookies[del]; exists {
			delete(snap.Cookies, del)
			changed = true
		}
	}
	for k, v := range m.CookiesSet {
		if cur, exists := snap.Cookies[k]; !exists || cur != v {
			snap.Cookies[k] = v
			changed = true
		}
	}
	for _, del := range m.KVDeleted {
		if _, exists := snap.KV[del]; exists {
			delete(snap.KV, del)
			changed = true
		}
	}
	now := time.Now().UnixMilli()
	for k, v := range m.KVSet {
		if v.ExpiresAt == 0 || v.ExpiresAt > now {
			if cur, exists := snap.KV[k]; !exists || cur != v {
				snap.KV[k] = v
				changed = true
			}
		} else {
			if _, exists := snap.KV[k]; exists {
				delete(snap.KV, k)
				changed = true
			}
		}
	}
	for k, v := range snap.KV {
		if v.ExpiresAt > 0 && v.ExpiresAt <= now {
			delete(snap.KV, k)
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	return true, s.saveSourceStateLocked(targetID, snap)
}

func (s *Store) ApplyMutations(sourceID string, m legado.StateMutations) error {
	if len(m.CookiesSet) == 0 && len(m.CookiesDeleted) == 0 && len(m.KVSet) == 0 && len(m.KVDeleted) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	authID := s.resolveAuthOwnerIDLocked(sourceID)
	if authID == sourceID {
		_, err := s.applyMutationsToTargetLocked(sourceID, m)
		return err
	}

	// 共享登录态时：Cookie 与会话 KV 写入主登录源；sourceVariable_* 仅写入当前实例自身。
	authMut := legado.StateMutations{
		CookiesSet:     m.CookiesSet,
		CookiesDeleted: m.CookiesDeleted,
		KVSet:          make(map[string]legado.KVEntry),
	}
	ownMut := legado.StateMutations{
		KVSet: make(map[string]legado.KVEntry),
	}
	for k, v := range m.KVSet {
		if isInstanceLocalKVKey(k) {
			ownMut.KVSet[k] = v
		} else {
			authMut.KVSet[k] = v
		}
	}
	for _, del := range m.KVDeleted {
		if isInstanceLocalKVKey(del) {
			ownMut.KVDeleted = append(ownMut.KVDeleted, del)
		} else {
			authMut.KVDeleted = append(authMut.KVDeleted, del)
		}
	}

	if _, err := s.applyMutationsToTargetLocked(authID, authMut); err != nil {
		return err
	}
	_, err := s.applyMutationsToTargetLocked(sourceID, ownMut)
	return err
}

type ManualStatePatch struct {
	Variable     *string `json:"variable"`
	LoginHeader  *string `json:"loginHeader"`
	CookieDomain *string `json:"cookieDomain"`
	CookieValue  *string `json:"cookieValue"`
	ClearState   bool    `json:"clearState"`
}

func (s *Store) PatchSourceManualState(sourceID, bookSourceURL string, p ManualStatePatch) (SourceStateSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	authID := s.resolveAuthOwnerIDLocked(sourceID)
	if p.ClearState {
		empty := &SourceStateSnapshot{Cookies: make(map[string]string), KV: make(map[string]legado.KVEntry)}
		if err := s.saveSourceStateLocked(sourceID, empty); err != nil {
			return SourceStateSummary{}, err
		}
		if authID == sourceID {
			s.invalidateAuthGroupCachesLocked(sourceID)
		} else {
			s.InvalidateSourceCaches(sourceID)
		}
		eff := s.getEffectiveSourceStateLocked(sourceID)
		return summarizeLocked(&eff, bookSourceURL), nil
	}

	ownChanged := false
	authChanged := false
	if p.Variable != nil {
		ownSnap := s.getSourceStateLocked(sourceID)
		key := "sourceVariable_" + bookSourceURL
		if *p.Variable == "" {
			delete(ownSnap.KV, key)
		} else {
			ownSnap.KV[key] = legado.KVEntry{Value: *p.Variable, ExpiresAt: 0}
		}
		if err := s.saveSourceStateLocked(sourceID, ownSnap); err != nil {
			return SourceStateSummary{}, err
		}
		ownChanged = true
	}

	if p.LoginHeader != nil || (p.CookieDomain != nil && strings.TrimSpace(*p.CookieDomain) != "") {
		authSnap := s.getSourceStateLocked(authID)
		if p.LoginHeader != nil {
			key := "loginHeader_" + bookSourceURL
			t := strings.TrimSpace(*p.LoginHeader)
			if t == "" {
				delete(authSnap.KV, key)
			} else {
				authSnap.KV[key] = legado.KVEntry{Value: t, ExpiresAt: 0}
			}
		}
		if p.CookieDomain != nil && strings.TrimSpace(*p.CookieDomain) != "" {
			dom := strings.ToLower(strings.TrimSpace(*p.CookieDomain))
			val := ""
			if p.CookieValue != nil {
				val = strings.TrimSpace(*p.CookieValue)
			}
			if val == "" {
				delete(authSnap.Cookies, dom)
			} else {
				authSnap.Cookies[dom] = val
			}
		}
		if err := s.saveSourceStateLocked(authID, authSnap); err != nil {
			return SourceStateSummary{}, err
		}
		authChanged = true
	}

	if authChanged {
		s.invalidateAuthGroupCachesLocked(authID)
	} else if ownChanged {
		s.InvalidateSourceCaches(sourceID)
	}
	eff := s.getEffectiveSourceStateLocked(sourceID)
	return summarizeLocked(&eff, bookSourceURL), nil
}

func (s *Store) SummarizeSourceState(sourceID, bookSourceURL string) SourceStateSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	eff := s.getEffectiveSourceStateLocked(sourceID)
	return summarizeLocked(&eff, bookSourceURL)
}

func summarizeLocked(snap *SourceStateSnapshot, bookSourceURL string) SourceStateSummary {
	domains := make([]string, 0, len(snap.Cookies))
	for k := range snap.Cookies {
		domains = append(domains, k)
	}
	sort.Strings(domains)
	return SourceStateSummary{
		CookieCount:    len(domains),
		CookieDomains:  domains,
		KVCount:        len(snap.KV),
		HasLoginHeader: strings.TrimSpace(snap.KV["loginHeader_"+bookSourceURL].Value) != "",
		HasUserInfo:    strings.TrimSpace(snap.KV["userInfo_"+bookSourceURL].Value) != "",
		Variable:       snap.KV["sourceVariable_"+bookSourceURL].Value,
	}
}

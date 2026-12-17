package store

import (
	"container/list"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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

type ManagedSource struct {
	ID            string            `json:"id"`
	Source        legado.BookSource `json:"source"`
	Enabled       bool              `json:"enabled"`
	DisplayName   *string           `json:"displayName,omitempty"`
	DisplayGroup  *string           `json:"displayGroup,omitempty"`
	MinIntervalMS *int64            `json:"minIntervalMs,omitempty"`
	DeviceID      *string           `json:"deviceId,omitempty"`
	CreatedAt     int64             `json:"createdAt"`
	UpdatedAt     int64             `json:"updatedAt"`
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
	DisplayName       *string
	ClearDisplayName  bool
	DisplayGroup      *string
	ClearDisplayGroup bool
	MinIntervalMS     *int64
	ClearInterval     bool
	DeviceID          *string
	ClearDevice       bool
	RawSource         *legado.BookSource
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

/* ------------------------------- LRU 缓存 ------------------------------- */

type lruItem struct {
	key       string
	value     any
	expiresAt time.Time
}

type LruCache struct {
	mu      sync.Mutex
	max     int
	ll      *list.List
	entries map[string]*list.Element
}

func NewLruCache(maxEntries int) *LruCache {
	if maxEntries <= 0 {
		maxEntries = 1000
	}
	return &LruCache{
		max:     maxEntries,
		ll:      list.New(),
		entries: make(map[string]*list.Element, maxEntries),
	}
}

func (c *LruCache) Get(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	item := el.Value.(*lruItem)
	if !item.expiresAt.IsZero() && time.Now().After(item.expiresAt) {
		c.ll.Remove(el)
		delete(c.entries, key)
		return nil, false
	}
	c.ll.MoveToFront(el)
	return item.value, true
}

func (c *LruCache) Set(key string, val any, ttlSec int) {
	if ttlSec <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	exp := time.Now().Add(time.Duration(ttlSec) * time.Second)
	if el, ok := c.entries[key]; ok {
		item := el.Value.(*lruItem)
		item.value = val
		item.expiresAt = exp
		c.ll.MoveToFront(el)
		return
	}
	el := c.ll.PushFront(&lruItem{key: key, value: val, expiresAt: exp})
	c.entries[key] = el
	for c.ll.Len() > c.max {
		back := c.ll.Back()
		if back == nil {
			break
		}
		item := back.Value.(*lruItem)
		c.ll.Remove(back)
		delete(c.entries, item.key)
	}
}

func (c *LruCache) DeletePrefix(prefix string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, el := range c.entries {
		if strings.HasPrefix(k, prefix) {
			c.ll.Remove(el)
			delete(c.entries, k)
		}
	}
}

func (c *LruCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	c.entries = make(map[string]*list.Element)
}

func (c *LruCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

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
		if merged.InfoHTML == "" {
			merged.InfoHTML = prev.InfoHTML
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

type Store struct {
	sourcesFilePath   string
	stateDir          string
	mu                sync.RWMutex
	sources           map[string]*ManagedSource
	states            map[string]*SourceStateSnapshot
	ExploreKindsCache *LruCache
	ResponseCache     *LruCache
	Contexts          *ContextStore
}

func New(dataDir string) *Store {
	s := &Store{
		sourcesFilePath:   filepath.Join(dataDir, "sources.json"),
		stateDir:          filepath.Join(dataDir, "source-state"),
		sources:           make(map[string]*ManagedSource),
		states:            make(map[string]*SourceStateSnapshot),
		ExploreKindsCache: NewLruCache(1000),
		ResponseCache:     NewLruCache(4000),
		Contexts:          NewContextStore(5000, 20000),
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
		return out[i].Source.BookSourceName < out[j].Source.BookSourceName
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
	}
	if p.Enabled != nil {
		cur.Enabled = *p.Enabled
		b := *p.Enabled
		cur.Source.Enabled = &b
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

func (s *Store) DeleteSource(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sources[id]; !ok {
		return false, nil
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

func (s *Store) GetSourceState(sourceID string) SourceStateSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	orig := s.getSourceStateLocked(sourceID)
	out := SourceStateSnapshot{
		Cookies: legado.CloneStringMap(orig.Cookies),
		KV:      make(map[string]legado.KVEntry, len(orig.KV)),
	}
	now := time.Now().UnixMilli()
	for k, v := range orig.KV {
		if v.ExpiresAt == 0 || v.ExpiresAt > now {
			out.KV[k] = v
		}
	}
	return out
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

func (s *Store) ApplyMutations(sourceID string, m legado.StateMutations) error {
	if len(m.CookiesSet) == 0 && len(m.CookiesDeleted) == 0 && len(m.KVSet) == 0 && len(m.KVDeleted) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := s.getSourceStateLocked(sourceID)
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
		return nil
	}
	return s.saveSourceStateLocked(sourceID, snap)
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
	if p.ClearState {
		empty := &SourceStateSnapshot{Cookies: make(map[string]string), KV: make(map[string]legado.KVEntry)}
		if err := s.saveSourceStateLocked(sourceID, empty); err != nil {
			return SourceStateSummary{}, err
		}
		s.InvalidateSourceCaches(sourceID)
		return summarizeLocked(empty, bookSourceURL), nil
	}
	snap := s.getSourceStateLocked(sourceID)
	if p.Variable != nil {
		key := "sourceVariable_" + bookSourceURL
		if *p.Variable == "" {
			delete(snap.KV, key)
		} else {
			snap.KV[key] = legado.KVEntry{Value: *p.Variable, ExpiresAt: 0}
		}
	}
	if p.LoginHeader != nil {
		key := "loginHeader_" + bookSourceURL
		t := strings.TrimSpace(*p.LoginHeader)
		if t == "" {
			delete(snap.KV, key)
		} else {
			snap.KV[key] = legado.KVEntry{Value: t, ExpiresAt: 0}
		}
	}
	if p.CookieDomain != nil && strings.TrimSpace(*p.CookieDomain) != "" {
		dom := strings.ToLower(strings.TrimSpace(*p.CookieDomain))
		val := ""
		if p.CookieValue != nil {
			val = strings.TrimSpace(*p.CookieValue)
		}
		if val == "" {
			delete(snap.Cookies, dom)
		} else {
			snap.Cookies[dom] = val
		}
	}
	if err := s.saveSourceStateLocked(sourceID, snap); err != nil {
		return SourceStateSummary{}, err
	}
	s.InvalidateSourceCaches(sourceID)
	return summarizeLocked(snap, bookSourceURL), nil
}

func (s *Store) SummarizeSourceState(sourceID, bookSourceURL string) SourceStateSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return summarizeLocked(s.getSourceStateLocked(sourceID), bookSourceURL)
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

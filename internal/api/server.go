package api

import (
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackma15115/relay-legado/internal/admin"
	"github.com/jackma15115/relay-legado/internal/config"
	"github.com/jackma15115/relay-legado/internal/legado"
	"github.com/jackma15115/relay-legado/internal/netx"
	"github.com/jackma15115/relay-legado/internal/runner"
	"github.com/jackma15115/relay-legado/internal/store"
)

// Version 可在编译期通过 -ldflags "-X github.com/jackma15115/relay-legado/internal/api.Version=vX.Y.Z" 注入。
var Version = "dev"

type BookItem struct {
	SourceID      string `json:"sourceId"`
	SourceName    string `json:"sourceName"`
	Ref           string `json:"ref"`
	Type          int    `json:"type,omitempty"`
	BookURL       string `json:"bookUrl"`
	BookAPIURL    string `json:"bookApiUrl"`
	Name          string `json:"name"`
	Author        string `json:"author"`
	Kind          string `json:"kind,omitempty"`
	Intro         string `json:"intro,omitempty"`
	CoverURL      string `json:"coverUrl,omitempty"`
	CoverProxyURL string `json:"coverProxyUrl,omitempty"`
	LastChapter   string `json:"lastChapter,omitempty"`
	WordCount     string `json:"wordCount,omitempty"`
}

type BookDetail struct {
	SourceID      string `json:"sourceId"`
	SourceName    string `json:"sourceName"`
	Ref           string `json:"ref"`
	Type          int    `json:"type,omitempty"`
	BookURL       string `json:"bookUrl"`
	TocURL        string `json:"tocUrl"`
	TocAPIURL     string `json:"tocApiUrl"`
	Name          string `json:"name"`
	Author        string `json:"author"`
	Kind          string `json:"kind,omitempty"`
	Intro         string `json:"intro,omitempty"`
	CoverURL      string `json:"coverUrl,omitempty"`
	CoverProxyURL string `json:"coverProxyUrl,omitempty"`
	LastChapter   string `json:"lastChapter,omitempty"`
	WordCount     string `json:"wordCount,omitempty"`
}

type ChapterItem struct {
	Index         int    `json:"index"`
	Ref           string `json:"ref"`
	Title         string `json:"title"`
	URL           string `json:"url"`
	ContentAPIURL string `json:"contentApiUrl"`
	IsVolume      bool   `json:"isVolume,omitempty"`
	IsVip         bool   `json:"isVip,omitempty"`
}

type flightCall struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	val     any
	err     error
}

// flightGroup 合并同 key 并发回源请求；当所有等待者均取消时才中止底层任务。
type flightGroup struct {
	mu sync.Mutex
	m  map[string]*flightCall
}

func (g *flightGroup) Do(reqCtx context.Context, key string, fn func(ctx context.Context) (any, error)) (any, error) {
	if err := reqCtx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*flightCall)
	}
	if c, ok := g.m[key]; ok {
		c.waiters++
		g.mu.Unlock()
		return g.wait(reqCtx, key, c)
	}
	fctx, cancel := context.WithCancel(context.Background())
	c := &flightCall{
		done:    make(chan struct{}),
		cancel:  cancel,
		waiters: 1,
	}
	g.m[key] = c
	g.mu.Unlock()

	go func() {
		defer func() {
			g.mu.Lock()
			if g.m[key] == c {
				delete(g.m, key)
			}
			g.mu.Unlock()
			cancel()
			close(c.done)
		}()
		c.val, c.err = fn(fctx)
	}()

	return g.wait(reqCtx, key, c)
}

func (g *flightGroup) wait(reqCtx context.Context, key string, c *flightCall) (any, error) {
	select {
	case <-c.done:
		return c.val, c.err
	case <-reqCtx.Done():
		g.mu.Lock()
		c.waiters--
		if c.waiters <= 0 {
			if g.m[key] == c {
				delete(g.m, key)
			}
			c.cancel()
		}
		g.mu.Unlock()
		return nil, reqCtx.Err()
	}
}

// Server 聚合公开 /api/v1/* 中继接口与 /admin/* 管理面板。
type Server struct {
	Cfg     *config.Config
	Store   *store.Store
	Stats   *store.Stats
	Runner  *runner.Runner
	Admin   *admin.Handler
	flights flightGroup
}

func NewServer(cfg *config.Config) *Server {
	st := store.NewWithOptions(cfg.DataDir, store.CacheOptions{
		MemCacheMB:     cfg.MemCacheMB,
		DiskCacheMaxMB: cfg.DiskCacheMaxMB,
	})
	stats := store.NewStats()
	r := runner.New(cfg, st, stats)
	adm := admin.New(cfg, st, stats, r)
	return &Server{
		Cfg:    cfg,
		Store:  st,
		Stats:  stats,
		Runner: r,
		Admin:  adm,
	}
}

var gzipWriterPool = sync.Pool{
	New: func() any {
		gw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return gw
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gw          *gzip.Writer
	wroteHeader bool
	compressing bool
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	if code == http.StatusNoContent || code == http.StatusNotModified {
		g.ResponseWriter.WriteHeader(code)
		return
	}
	h := g.Header()
	h.Del("Content-Length")
	h.Set("Content-Encoding", "gzip")
	h.Add("Vary", "Accept-Encoding")
	g.compressing = true
	g.gw = gzipWriterPool.Get().(*gzip.Writer)
	g.gw.Reset(g.ResponseWriter)
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		g.WriteHeader(http.StatusOK)
	}
	if !g.compressing || g.gw == nil {
		return g.ResponseWriter.Write(p)
	}
	return g.gw.Write(p)
}

func (g *gzipResponseWriter) Close() {
	if g.gw != nil {
		_ = g.gw.Close()
		g.gw.Reset(io.Discard)
		gzipWriterPool.Put(g.gw)
		g.gw = nil
	}
}

func writeAPIJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) applyCORS(w http.ResponseWriter, r *http.Request) (handled bool) {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	allowOrigin, allowed, configured := s.Cfg.MatchCORS(origin)
	if allowed {
		w.Header().Set("Access-Control-Allow-Origin", allowOrigin)
		if allowOrigin != "*" {
			w.Header().Add("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key, X-Relay-Key")
		w.Header().Set("Access-Control-Max-Age", "86400")
	}
	if r.Method == http.MethodOptions {
		if origin != "" && configured && !allowed {
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

func (s *Server) checkClientAuth(r *http.Request) bool {
	set := s.Cfg.Snapshot()
	if !set.RequireClientAuth {
		return true
	}
	if strings.TrimSpace(set.ClientAPIKey) == "" {
		return false
	}
	// /api/v1/asset 允许通过短期 HMAC 签名访问，避免在 <img src> 中暴露明文客户端口令
	if r.URL.Path == "/api/v1/asset" && s.verifyAssetSig(r, set.ClientAPIKey) {
		return true
	}
	var candidate string
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		candidate = strings.TrimSpace(auth[7:])
	}
	if candidate == "" {
		candidate = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	if candidate == "" {
		candidate = strings.TrimSpace(r.Header.Get("X-Relay-Key"))
	}
	if candidate == "" {
		candidate = strings.TrimSpace(r.URL.Query().Get("apiKey"))
	}
	if candidate == "" {
		return false
	}
	return config.SubtleEqual(candidate, set.ClientAPIKey)
}

func computeAssetSig(apiKey, sourceID, rawURL, isCover, kind, expStr string) string {
	mac := hmac.New(sha256.New, []byte(apiKey))
	mac.Write([]byte(sourceID))
	mac.Write([]byte{0})
	mac.Write([]byte(rawURL))
	mac.Write([]byte{0})
	mac.Write([]byte(isCover))
	mac.Write([]byte{0})
	mac.Write([]byte(kind))
	mac.Write([]byte{0})
	mac.Write([]byte(expStr))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

func (s *Server) verifyAssetSig(r *http.Request, apiKey string) bool {
	q := r.URL.Query()
	sig := strings.TrimSpace(q.Get("sig"))
	expStr := strings.TrimSpace(q.Get("exp"))
	if sig == "" || expStr == "" {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || exp < time.Now().Unix() {
		return false
	}
	expected := computeAssetSig(
		apiKey,
		strings.TrimSpace(q.Get("source")),
		strings.TrimSpace(q.Get("url")),
		strings.TrimSpace(q.Get("cover")),
		strings.ToLower(strings.TrimSpace(q.Get("kind"))),
		expStr,
	)
	return config.SubtleEqual(sig, expected)
}

func (s *Server) resolveBaseURL(r *http.Request) string {
	if s.Cfg.PublicURL != "" {
		return strings.TrimRight(s.Cfg.PublicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	return scheme + "://" + host
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path

	if p == "/" {
		http.Redirect(w, r, "/admin/", http.StatusFound)
		return
	}
	if p == "/admin" || strings.HasPrefix(p, "/admin/") {
		s.Admin.ServeHTTP(w, r)
		return
	}

	if p == "/healthz" {
		if s.applyCORS(w, r) {
			return
		}
		writeAPIJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"status":  "ok",
			"version": Version,
		})
		return
	}

	if strings.HasPrefix(p, "/api/v1/") {
		if s.applyCORS(w, r) {
			return
		}
		if !s.checkClientAuth(r) {
			writeAPIJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "缺少或无效的客户端访问口令"})
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeAPIJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "Method Not Allowed"})
			return
		}
		if p != "/api/v1/asset" && r.Method == http.MethodGet && strings.Contains(strings.ToLower(r.Header.Get("Accept-Encoding")), "gzip") {
			gzw := &gzipResponseWriter{ResponseWriter: w}
			defer gzw.Close()
			w = gzw
		}
		switch p {
		case "/api/v1/sources":
			s.Stats.RecordRequest("sources")
			s.handleSources(w, r)
		case "/api/v1/explore/kinds":
			s.Stats.RecordRequest("explore/kinds")
			s.handleExploreKinds(w, r)
		case "/api/v1/search":
			s.Stats.RecordRequest("search")
			s.handleSearch(w, r)
		case "/api/v1/explore":
			s.Stats.RecordRequest("explore")
			s.handleExplore(w, r)
		case "/api/v1/book":
			s.Stats.RecordRequest("book")
			s.handleBook(w, r)
		case "/api/v1/toc":
			s.Stats.RecordRequest("toc")
			s.handleToc(w, r)
		case "/api/v1/content":
			s.Stats.RecordRequest("content")
			s.handleContent(w, r)
		case "/api/v1/asset":
			s.Stats.RecordRequest("asset")
			s.handleAsset(w, r)
		case "/api/v1/legado-source":
			s.Stats.RecordRequest("legado-source")
			s.handleLegadoSource(w, r)
		default:
			writeAPIJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "API 路径不存在"})
		}
		return
	}

	writeAPIJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "Not Found"})
}

func parsePageParam(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return 1
	}
	return n
}

func (s *Server) lookupEnabledSource(id string) (store.ManagedSource, int, string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return store.ManagedSource{}, http.StatusBadRequest, "缺少 source 参数"
	}
	m, ok := s.Store.GetSource(id)
	if !ok {
		return store.ManagedSource{}, http.StatusNotFound, "未找到指定书源: " + id
	}
	if !m.Enabled {
		return store.ManagedSource{}, http.StatusForbidden, "该书源已停用"
	}
	return m, 0, ""
}

func (s *Server) buildBookAPIURL(base, sourceID, ref, bookURL string) string {
	return base + "/api/v1/book?source=" + url.QueryEscape(sourceID) +
		"&ref=" + url.QueryEscape(ref) +
		"&url=" + url.QueryEscape(bookURL)
}

func (s *Server) buildTocAPIURL(base, sourceID, ref, tocURL string) string {
	return base + "/api/v1/toc?source=" + url.QueryEscape(sourceID) +
		"&ref=" + url.QueryEscape(ref) +
		"&url=" + url.QueryEscape(tocURL)
}

func (s *Server) buildContentAPIURL(base, sourceID, chRef, bookRef, chURL string) string {
	return base + "/api/v1/content?source=" + url.QueryEscape(sourceID) +
		"&ref=" + url.QueryEscape(chRef) +
		"&bookRef=" + url.QueryEscape(bookRef) +
		"&url=" + url.QueryEscape(chURL)
}

func (s *Server) buildAssetProxyURLWithKind(base, sourceID, rawAssetURL string, isCover bool, kind string) string {
	trimmed := strings.TrimSpace(rawAssetURL)
	if trimmed == "" {
		return ""
	}
	coverFlag := ""
	if isCover {
		coverFlag = "1"
	}
	normKind := strings.ToLower(strings.TrimSpace(kind))
	out := base + "/api/v1/asset?source=" + url.QueryEscape(sourceID) + "&url=" + url.QueryEscape(trimmed)
	if coverFlag != "" {
		out += "&cover=1"
	}
	if normKind != "" {
		out += "&kind=" + url.QueryEscape(normKind)
	}
	set := s.Cfg.Snapshot()
	if set.RequireClientAuth && strings.TrimSpace(set.ClientAPIKey) != "" {
		expStr := strconv.FormatInt(time.Now().Add(24*time.Hour).Unix(), 10)
		sig := computeAssetSig(set.ClientAPIKey, sourceID, trimmed, coverFlag, normKind, expStr)
		out += "&exp=" + expStr + "&sig=" + sig
	}
	return out
}

func (s *Server) buildAssetProxyURL(base, sourceID, rawAssetURL string, isCover bool) string {
	return s.buildAssetProxyURLWithKind(base, sourceID, rawAssetURL, isCover, "")
}

func (s *Server) buildCoverProxyURL(base, sourceID, coverURL string) string {
	return s.buildAssetProxyURL(base, sourceID, coverURL, true)
}

func (s *Server) mapBookItems(base string, managed store.ManagedSource, raw []legado.SearchBook) []BookItem {
	items := make([]BookItem, 0, len(raw))
	for _, b := range raw {
		bookType := b.Type
		if managed.DisplayType != nil {
			bookType = managed.PublicBookType()
		} else if bookType == 0 {
			bookType = managed.PublicBookType()
		}
		ctx := legado.BookContext{
			BookURL:            b.BookURL,
			TocURL:             b.TocURL,
			Origin:             b.Origin,
			OriginName:         b.OriginName,
			Type:               bookType,
			Name:               b.Name,
			Author:             b.Author,
			Kind:               b.Kind,
			CoverURL:           b.CoverURL,
			Intro:              b.Intro,
			WordCount:          b.WordCount,
			LatestChapterTitle: b.LatestChapterTitle,
			Variable:           b.Variable,
			InfoHTML:           b.InfoHTML,
		}
		ref := s.Store.Contexts.PutBook(managed.ID, ctx)
		items = append(items, BookItem{
			SourceID:      managed.ID,
			SourceName:    managed.PublicName(),
			Ref:           ref,
			Type:          bookType,
			BookURL:       b.BookURL,
			BookAPIURL:    s.buildBookAPIURL(base, managed.ID, ref, b.BookURL),
			Name:          b.Name,
			Author:        b.Author,
			Kind:          b.Kind,
			Intro:         b.Intro,
			CoverURL:      b.CoverURL,
			CoverProxyURL: s.buildCoverProxyURL(base, managed.ID, b.CoverURL),
			LastChapter:   b.LatestChapterTitle,
			WordCount:     b.WordCount,
		})
	}
	return items
}

func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	base := s.resolveBaseURL(r)
	list := s.Store.ListSources()
	out := make([]map[string]any, 0, len(list))
	for _, m := range list {
		if !m.Enabled {
			continue
		}
		hasExplore := m.ExploreEnabled() && (strings.TrimSpace(m.Source.ExploreURL) != "" || m.Source.IsJSBookSource())
		row := map[string]any{
			"id":         m.ID,
			"name":       m.PublicName(),
			"group":      m.PublicGroup(),
			"type":       m.PublicType(),
			"hasSearch":  strings.TrimSpace(m.Source.SearchURL) != "" || m.Source.IsJSBookSource(),
			"hasExplore": hasExplore,
			"isJsSource": m.Source.IsJSBookSource(),
		}
		if hasExplore {
			row["exploreKindsUrl"] = base + "/api/v1/explore/kinds?source=" + url.QueryEscape(m.ID)
		}
		out = append(out, row)
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "data": out})
}

func (s *Server) getExploreKindsCached(ctx context.Context, managed store.ManagedSource) ([]legado.ExploreKind, error) {
	cacheKey := managed.ID + ":kinds"
	var cached []legado.ExploreKind
	if s.Store.ExploreKindsCache.GetInto(cacheKey, &cached) {
		s.Stats.RecordHit()
		return cached, nil
	}
	val, err := s.flights.Do(ctx, cacheKey, func(fctx context.Context) (any, error) {
		var hit []legado.ExploreKind
		if s.Store.ExploreKindsCache.GetInto(cacheKey, &hit) {
			s.Stats.RecordHit()
			return hit, nil
		}
		s.Stats.RecordMiss()
		res, err := runner.RunTask(fctx, s.Runner, managed, func(session *legado.JSSession) (*legado.ExecutionResult[[]legado.ExploreKind], error) {
			return legado.ExecExploreKinds(session)
		})
		if err != nil {
			return nil, err
		}
		kinds := res.Data
		if kinds == nil {
			kinds = []legado.ExploreKind{}
		}
		ttl := s.Cfg.Snapshot().CacheTTL.ExploreKinds
		if fctx.Err() == nil && len(kinds) > 0 && !res.HasFetchError {
			s.Store.ExploreKindsCache.Set(cacheKey, kinds, ttl)
		}
		return kinds, nil
	})
	if err != nil {
		return nil, err
	}
	return val.([]legado.ExploreKind), nil
}

func (s *Server) handleExploreKinds(w http.ResponseWriter, r *http.Request) {
	managed, code, msg := s.lookupEnabledSource(r.URL.Query().Get("source"))
	if code != 0 {
		writeAPIJSON(w, code, map[string]any{"ok": false, "error": msg})
		return
	}
	if !managed.ExploreEnabled() {
		writeAPIJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "该书源已关闭发现/推荐"})
		return
	}
	kinds, err := s.getExploreKindsCached(r.Context(), managed)
	if err != nil {
		writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "source": managed.ID, "data": kinds})
}

func parseSearchLimitParam(raw string, defaultLimit int) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultLimit
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < 0 {
		return defaultLimit
	}
	if n == 0 {
		if defaultLimit > 0 {
			return defaultLimit
		}
		return 0
	}
	if n > 1000 {
		return 1000
	}
	return n
}

func rankAndLimitSearchBooks(books []legado.SearchBook, q string, limit int) ([]legado.SearchBook, int) {
	total := len(books)
	if limit <= 0 || total <= limit {
		return books, total
	}
	kw := strings.ToLower(strings.TrimSpace(q))
	if kw == "" {
		return books[:limit], total
	}
	exact := make([]legado.SearchBook, 0, 16)
	contains := make([]legado.SearchBook, 0, limit)
	others := make([]legado.SearchBook, 0, limit)
	for _, b := range books {
		nameL := strings.ToLower(strings.TrimSpace(b.Name))
		authorL := strings.ToLower(strings.TrimSpace(b.Author))
		switch {
		case nameL == kw || authorL == kw:
			exact = append(exact, b)
		case strings.Contains(nameL, kw) || strings.Contains(authorL, kw):
			contains = append(contains, b)
		default:
			others = append(others, b)
		}
	}
	out := make([]legado.SearchBook, 0, limit)
	appendUpTo := func(src []legado.SearchBook) {
		if len(out) >= limit || len(src) == 0 {
			return
		}
		need := limit - len(out)
		if len(src) < need {
			need = len(src)
		}
		out = append(out, src[:need]...)
	}
	appendUpTo(exact)
	appendUpTo(contains)
	appendUpTo(others)
	return out, total
}

func rankAndLimitBookItems(items []BookItem, q string, limit int) []BookItem {
	if limit <= 0 || len(items) <= limit {
		return items
	}
	kw := strings.ToLower(strings.TrimSpace(q))
	if kw == "" {
		return items[:limit]
	}
	exact := make([]BookItem, 0, 16)
	contains := make([]BookItem, 0, limit)
	others := make([]BookItem, 0, limit)
	for _, b := range items {
		nameL := strings.ToLower(strings.TrimSpace(b.Name))
		authorL := strings.ToLower(strings.TrimSpace(b.Author))
		switch {
		case nameL == kw || authorL == kw:
			exact = append(exact, b)
		case strings.Contains(nameL, kw) || strings.Contains(authorL, kw):
			contains = append(contains, b)
		default:
			others = append(others, b)
		}
	}
	out := make([]BookItem, 0, limit)
	appendUpTo := func(src []BookItem) {
		if len(out) >= limit || len(src) == 0 {
			return
		}
		need := limit - len(out)
		if len(src) < need {
			need = len(src)
		}
		out = append(out, src[:need]...)
	}
	appendUpTo(exact)
	appendUpTo(contains)
	appendUpTo(others)
	return out
}

func (s *Server) searchOne(ctx context.Context, base string, managed store.ManagedSource, q string, page, limit int) ([]BookItem, int, []string, error) {
	cacheCap := s.Cfg.MaxSearchResults
	if limit > 0 && cacheCap > 0 && limit > cacheCap {
		cacheCap = limit
	}
	cacheKey := fmt.Sprintf("%s:search:%d:%s", managed.ID, page, q)
	if limit > 0 && s.Cfg.MaxSearchResults > 0 && limit > s.Cfg.MaxSearchResults {
		cacheKey = fmt.Sprintf("%s:search:%d:%d:%s", managed.ID, page, limit, q)
	}
	var cached []legado.SearchBook
	if s.Store.ResponseCache.GetInto(cacheKey, &cached) {
		s.Stats.RecordHit()
		trimmed, total := rankAndLimitSearchBooks(cached, q, limit)
		return s.mapBookItems(base, managed, trimmed), total, nil, nil
	}
	type searchRawResult struct {
		books  []legado.SearchBook
		total  int
		toasts []string
	}
	val, err := s.flights.Do(ctx, cacheKey, func(fctx context.Context) (any, error) {
		var hit []legado.SearchBook
		if s.Store.ResponseCache.GetInto(cacheKey, &hit) {
			s.Stats.RecordHit()
			return searchRawResult{books: hit, total: len(hit)}, nil
		}
		s.Stats.RecordMiss()
		res, err := runner.RunTask(fctx, s.Runner, managed, func(session *legado.JSSession) (*legado.ExecutionResult[[]legado.SearchBook], error) {
			return legado.ExecSearch(session, q, page)
		})
		if err != nil {
			return nil, err
		}
		ranked, total := rankAndLimitSearchBooks(res.Data, q, cacheCap)
		ttl := s.Cfg.Snapshot().CacheTTL.Search
		if fctx.Err() == nil && len(ranked) > 0 && !res.HasFetchError {
			s.Store.ResponseCache.Set(cacheKey, ranked, ttl)
		}
		if len(ranked) == 0 && len(res.Toasts) > 0 {
			s.Stats.Log("warn", fmt.Sprintf("搜索无结果 (%s, q=%s): %s", managed.PublicName(), q, strings.Join(res.Toasts, " | ")))
		}
		return searchRawResult{books: ranked, total: total, toasts: res.Toasts}, nil
	})
	if err != nil {
		return nil, 0, nil, err
	}
	got := val.(searchRawResult)
	trimmed, _ := rankAndLimitSearchBooks(got.books, q, limit)
	return s.mapBookItems(base, managed, trimmed), got.total, got.toasts, nil
}

func parseSearchTypeFilter(raw string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all":
		return -1, false
	case "0", "text", "novel":
		return legado.BookSourceTypeText, true
	case "1", "audio":
		return legado.BookSourceTypeAudio, true
	case "2", "image", "comic", "manga":
		return legado.BookSourceTypeImage, true
	case "3", "file":
		return legado.BookSourceTypeFile, true
	case "4", "video":
		return legado.BookSourceTypeVideo, true
	default:
		return -1, false
	}
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		q = strings.TrimSpace(r.URL.Query().Get("key"))
	}
	if q == "" {
		writeAPIJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少搜索关键词 q"})
		return
	}
	page := parsePageParam(r.URL.Query().Get("page"))
	limit := parseSearchLimitParam(r.URL.Query().Get("limit"), s.Cfg.MaxSearchResults)
	sourceParam := strings.TrimSpace(r.URL.Query().Get("source"))
	filterType, hasTypeFilter := parseSearchTypeFilter(r.URL.Query().Get("type"))
	base := s.resolveBaseURL(r)

	if sourceParam == "" || strings.EqualFold(sourceParam, "all") {
		allSources := s.Store.ListSources()
		var targets []store.ManagedSource
		for _, m := range allSources {
			if m.Enabled && (strings.TrimSpace(m.Source.SearchURL) != "" || m.Source.IsJSBookSource()) {
				if hasTypeFilter && m.PublicType() != filterType {
					continue
				}
				targets = append(targets, m)
			}
		}
		if len(targets) == 0 {
			writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "source": "all", "q": q, "page": page, "total": 0, "truncated": false, "data": []BookItem{}})
			return
		}
		results := make([][]BookItem, len(targets))
		totals := make([]int, len(targets))
		toastLists := make([][]string, len(targets))
		sem := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for i, m := range targets {
			wg.Add(1)
			go func(idx int, ms store.ManagedSource) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				items, total, toasts, err := s.searchOne(r.Context(), base, ms, q, page, limit)
				if err != nil {
					s.Stats.Log("error", fmt.Sprintf("聚合搜索失败 (%s, q=%s): %v", ms.PublicName(), q, err))
					return
				}
				results[idx] = items
				totals[idx] = total
				toastLists[idx] = toasts
			}(i, m)
		}
		wg.Wait()
		merged := make([]BookItem, 0)
		totalFound := 0
		var allToasts []string
		seenToast := make(map[string]struct{})
		for i, chunk := range results {
			merged = append(merged, chunk...)
			totalFound += totals[i]
			for _, t := range toastLists[i] {
				if _, dup := seenToast[t]; !dup {
					seenToast[t] = struct{}{}
					allToasts = append(allToasts, t)
				}
			}
		}
		merged = rankAndLimitBookItems(merged, q, limit)
		payload := map[string]any{
			"ok":        true,
			"source":    "all",
			"q":         q,
			"page":      page,
			"total":     totalFound,
			"truncated": totalFound > len(merged),
			"data":      merged,
		}
		if len(allToasts) > 0 {
			payload["toasts"] = allToasts
		}
		writeAPIJSON(w, http.StatusOK, payload)
		return
	}

	managed, code, msg := s.lookupEnabledSource(sourceParam)
	if code != 0 {
		writeAPIJSON(w, code, map[string]any{"ok": false, "error": msg})
		return
	}
	items, totalFound, toasts, err := s.searchOne(r.Context(), base, managed, q, page, limit)
	if err != nil {
		s.Stats.Log("error", fmt.Sprintf("搜索失败 (%s, q=%s): %v", managed.PublicName(), q, err))
		writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	payload := map[string]any{
		"ok":        true,
		"source":    managed.ID,
		"q":         q,
		"page":      page,
		"total":     totalFound,
		"truncated": totalFound > len(items),
		"data":      items,
	}
	if len(toasts) > 0 {
		payload["toasts"] = toasts
	}
	writeAPIJSON(w, http.StatusOK, payload)
}

func (s *Server) handleExplore(w http.ResponseWriter, r *http.Request) {
	managed, code, msg := s.lookupEnabledSource(r.URL.Query().Get("source"))
	if code != 0 {
		writeAPIJSON(w, code, map[string]any{"ok": false, "error": msg})
		return
	}
	if !managed.ExploreEnabled() {
		writeAPIJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "该书源已关闭发现/推荐"})
		return
	}
	exploreURL := strings.TrimSpace(r.URL.Query().Get("url"))
	if exploreURL == "" {
		writeAPIJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少发现分类 url 参数"})
		return
	}
	page := parsePageParam(r.URL.Query().Get("page"))
	base := s.resolveBaseURL(r)

	cacheKey := fmt.Sprintf("%s:explore:%d:%s", managed.ID, page, exploreURL)
	var cached []legado.SearchBook
	if s.Store.ResponseCache.GetInto(cacheKey, &cached) {
		s.Stats.RecordHit()
		items := s.mapBookItems(base, managed, cached)
		writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "source": managed.ID, "url": exploreURL, "page": page, "data": items})
		return
	}

	type exploreRawResult struct {
		books  []legado.SearchBook
		toasts []string
	}
	val, err := s.flights.Do(r.Context(), cacheKey, func(fctx context.Context) (any, error) {
		var hit []legado.SearchBook
		if s.Store.ResponseCache.GetInto(cacheKey, &hit) {
			s.Stats.RecordHit()
			return exploreRawResult{books: hit}, nil
		}
		s.Stats.RecordMiss()
		res, err := runner.RunTask(fctx, s.Runner, managed, func(session *legado.JSSession) (*legado.ExecutionResult[[]legado.SearchBook], error) {
			return legado.ExecExplore(session, exploreURL, page)
		})
		if err != nil {
			return nil, err
		}
		if fctx.Err() == nil && len(res.Data) > 0 && !res.HasFetchError {
			s.Store.ResponseCache.Set(cacheKey, res.Data, s.Cfg.Snapshot().CacheTTL.Explore)
		}
		if len(res.Data) == 0 && len(res.Toasts) > 0 {
			s.Stats.Log("warn", fmt.Sprintf("发现无结果 (%s): %s", managed.PublicName(), strings.Join(res.Toasts, " | ")))
		}
		return exploreRawResult{books: res.Data, toasts: res.Toasts}, nil
	})
	if err != nil {
		s.Stats.Log("error", fmt.Sprintf("发现失败 (%s): %v", managed.PublicName(), err))
		writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	got := val.(exploreRawResult)
	items := s.mapBookItems(base, managed, got.books)
	payload := map[string]any{"ok": true, "source": managed.ID, "url": exploreURL, "page": page, "data": items}
	if len(got.toasts) > 0 {
		payload["toasts"] = got.toasts
	}
	writeAPIJSON(w, http.StatusOK, payload)
}

func (s *Server) handleBook(w http.ResponseWriter, r *http.Request) {
	managed, code, msg := s.lookupEnabledSource(r.URL.Query().Get("source"))
	if code != 0 {
		writeAPIJSON(w, code, map[string]any{"ok": false, "error": msg})
		return
	}
	ref := strings.TrimSpace(r.URL.Query().Get("ref"))
	rawURL := strings.TrimSpace(r.URL.Query().Get("url"))

	var book legado.BookContext
	if stored, ok := s.Store.Contexts.GetBook(managed.ID, ref, rawURL); ok {
		book = stored.Book
		if ref == "" {
			ref = stored.Ref
		}
	} else if rawURL != "" {
		book = legado.BookContext{
			BookURL:    rawURL,
			Origin:     managed.Source.BookSourceURL,
			OriginName: managed.Source.BookSourceName,
			Type:       managed.PublicBookType(),
			Variable:   make(map[string]string),
		}
	} else {
		writeAPIJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少书籍 ref 或 url 参数"})
		return
	}

	base := s.resolveBaseURL(r)
	cacheKey := managed.ID + ":book:" + book.BookURL
	var updated legado.BookContext
	if s.Store.ResponseCache.GetInto(cacheKey, &updated) {
		s.Stats.RecordHit()
	} else {
		val, err := s.flights.Do(r.Context(), cacheKey, func(fctx context.Context) (any, error) {
			var hit legado.BookContext
			if s.Store.ResponseCache.GetInto(cacheKey, &hit) {
				s.Stats.RecordHit()
				return hit, nil
			}
			s.Stats.RecordMiss()
			res, err := runner.RunTask(fctx, s.Runner, managed, func(session *legado.JSSession) (*legado.ExecutionResult[legado.BookContext], error) {
				return legado.ExecBookInfo(session, book)
			})
			if err != nil {
				return nil, err
			}
			got := res.Data
			isPoisonedDataToc := strings.HasPrefix(got.TocURL, "data:") && strings.Contains(got.TocURL, ";base64,e30=")
			if isPoisonedDataToc {
				return nil, errors.New("上游书籍详情返回空数据，请稍后重试")
			}
			if (got.TocURL != "" && got.TocURL != got.BookURL) || len(got.InfoHTML) > 256<<10 {
				got.InfoHTML = ""
			}
			if fctx.Err() == nil && !res.HasFetchError && got.TocURL != "" {
				s.Store.ResponseCache.Set(cacheKey, got, s.Cfg.Snapshot().CacheTTL.Book)
			}
			return got, nil
		})
		if err != nil {
			writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		updated = val.(legado.BookContext)
	}

	ref = s.Store.Contexts.PutBook(managed.ID, updated)
	tocURL := updated.TocURL
	if tocURL == "" {
		tocURL = updated.BookURL
	}
	detailType := updated.Type
	if managed.DisplayType != nil {
		detailType = managed.PublicBookType()
	} else if detailType == 0 {
		detailType = managed.PublicBookType()
	}
	detail := BookDetail{
		SourceID:      managed.ID,
		SourceName:    managed.PublicName(),
		Ref:           ref,
		Type:          detailType,
		BookURL:       updated.BookURL,
		TocURL:        tocURL,
		TocAPIURL:     s.buildTocAPIURL(base, managed.ID, ref, tocURL),
		Name:          updated.Name,
		Author:        updated.Author,
		Kind:          updated.Kind,
		Intro:         updated.Intro,
		CoverURL:      updated.CoverURL,
		CoverProxyURL: s.buildCoverProxyURL(base, managed.ID, updated.CoverURL),
		LastChapter:   updated.LatestChapterTitle,
		WordCount:     updated.WordCount,
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "source": managed.ID, "data": detail})
}

func (s *Server) handleToc(w http.ResponseWriter, r *http.Request) {
	managed, code, msg := s.lookupEnabledSource(r.URL.Query().Get("source"))
	if code != 0 {
		writeAPIJSON(w, code, map[string]any{"ok": false, "error": msg})
		return
	}
	ref := strings.TrimSpace(r.URL.Query().Get("ref"))
	rawURL := strings.TrimSpace(r.URL.Query().Get("url"))

	var book legado.BookContext
	if stored, ok := s.Store.Contexts.GetBook(managed.ID, ref, rawURL); ok {
		book = stored.Book
		ref = stored.Ref
		if rawURL != "" && (book.TocURL == "" || rawURL != book.BookURL) {
			book.TocURL = rawURL
		}
	} else if rawURL != "" {
		book = legado.BookContext{
			BookURL:    rawURL,
			TocURL:     rawURL,
			Origin:     managed.Source.BookSourceURL,
			OriginName: managed.Source.BookSourceName,
			Type:       managed.PublicBookType(),
			Variable:   make(map[string]string),
		}
		ref = s.Store.Contexts.PutBook(managed.ID, book)
	} else {
		writeAPIJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少目录 ref 或 url 参数"})
		return
	}

	tocTarget := book.TocURL
	if tocTarget == "" {
		tocTarget = book.BookURL
	}
	cacheKey := managed.ID + ":toc:" + tocTarget
	var chapters []legado.SourceChapter
	if s.Store.ResponseCache.GetInto(cacheKey, &chapters) {
		s.Stats.RecordHit()
	} else {
		val, err := s.flights.Do(r.Context(), cacheKey, func(fctx context.Context) (any, error) {
			var hit []legado.SourceChapter
			if s.Store.ResponseCache.GetInto(cacheKey, &hit) {
				s.Stats.RecordHit()
				return hit, nil
			}
			s.Stats.RecordMiss()
			res, err := runner.RunTask(fctx, s.Runner, managed, func(session *legado.JSSession) (*legado.ExecutionResult[[]legado.SourceChapter], error) {
				return legado.ExecChapterList(session, book)
			})
			if err != nil {
				return nil, err
			}
			if fctx.Err() == nil && len(res.Data) > 0 && !res.HasFetchError {
				s.Store.ResponseCache.Set(cacheKey, res.Data, s.Cfg.Snapshot().CacheTTL.Toc)
			}
			return res.Data, nil
		})
		if err != nil {
			writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		chapters = val.([]legado.SourceChapter)
	}

	base := s.resolveBaseURL(r)
	out := make([]ChapterItem, 0, len(chapters))
	for _, ch := range chapters {
		chRef := s.Store.Contexts.PutChapter(managed.ID, ch, ref)
		contentAPIURL := ""
		if !ch.IsVolume || strings.TrimSpace(ch.URL) != "" {
			contentAPIURL = s.buildContentAPIURL(base, managed.ID, chRef, ref, ch.URL)
		}
		out = append(out, ChapterItem{
			Index:         ch.Index,
			Ref:           chRef,
			Title:         ch.Title,
			URL:           ch.URL,
			ContentAPIURL: contentAPIURL,
			IsVolume:      ch.IsVolume,
			IsVip:         ch.IsVip,
		})
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "source": managed.ID, "data": out})
}

func (s *Server) handleContent(w http.ResponseWriter, r *http.Request) {
	managed, code, msg := s.lookupEnabledSource(r.URL.Query().Get("source"))
	if code != 0 {
		writeAPIJSON(w, code, map[string]any{"ok": false, "error": msg})
		return
	}
	chRef := strings.TrimSpace(r.URL.Query().Get("ref"))
	bookRef := strings.TrimSpace(r.URL.Query().Get("bookRef"))
	rawURL := strings.TrimSpace(r.URL.Query().Get("url"))
	nextURL := strings.TrimSpace(r.URL.Query().Get("next"))

	var chapter legado.SourceChapter
	if storedCh, ok := s.Store.Contexts.GetChapter(managed.ID, chRef, rawURL, ""); ok {
		chapter = storedCh.Chapter
		if bookRef == "" {
			bookRef = storedCh.BookRef
		}
	} else if rawURL != "" {
		chapter = legado.SourceChapter{
			URL:      rawURL,
			BaseURL:  managed.Source.BookSourceURL,
			Variable: make(map[string]string),
		}
	} else {
		writeAPIJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少章节 ref 或 url 参数"})
		return
	}

	var book legado.BookContext
	if storedBook, ok := s.Store.Contexts.GetBook(managed.ID, bookRef, chapter.BookURL); ok {
		book = storedBook.Book
	} else {
		book = legado.BookContext{
			BookURL:    chapter.BookURL,
			Origin:     managed.Source.BookSourceURL,
			OriginName: managed.Source.BookSourceName,
			Type:       managed.PublicBookType(),
			Variable:   make(map[string]string),
		}
	}

	cacheKey := managed.ID + ":content:" + chapter.URL
	var text string
	if s.Store.ResponseCache.GetInto(cacheKey, &text) {
		s.Stats.RecordHit()
	} else {
		val, err := s.flights.Do(r.Context(), cacheKey, func(fctx context.Context) (any, error) {
			var hit string
			if s.Store.ResponseCache.GetInto(cacheKey, &hit) {
				s.Stats.RecordHit()
				return hit, nil
			}
			s.Stats.RecordMiss()
			res, err := runner.RunTask(fctx, s.Runner, managed, func(session *legado.JSSession) (*legado.ExecutionResult[string], error) {
				return legado.ExecContent(session, book, chapter, nextURL)
			})
			if err != nil {
				return nil, err
			}
			got := res.Data
			if strings.TrimSpace(got) == "" {
				return nil, errors.New("章节正文为空，请稍后重试")
			}
			if fctx.Err() == nil && !res.HasFetchError {
				ttl := resolveContentCacheTTL(s.Cfg.Snapshot().CacheTTL.Content, got, book.Type, managed.PublicType())
				if ttl > 0 {
					s.Store.ResponseCache.Set(cacheKey, got, ttl)
				}
			}
			return got, nil
		})
		if err != nil {
			writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		text = val.(string)
	}

	// 默认将正文中的 <img src="..."> 改写为 Relay /api/v1/asset 代理地址，解决漫画/插图防盗链与 imageDecode；
	// 音频章节默认将直链改写为支持 HTTP Range 流式透传的 /api/v1/asset?...&kind=audio 地址（m3u8 播放列表保留直链）。
	// 传 proxyImage=0 / proxyAudio=0 可关闭对应改写；缓存中始终保存未改写原文，确保签名与 Host 始终实时有效。
	proxyImgParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("proxyImage")))
	shouldProxyImg := proxyImgParam != "0" && proxyImgParam != "false" && proxyImgParam != "off"
	proxyAudioParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("proxyAudio")))
	shouldProxyAudio := proxyAudioParam != "0" && proxyAudioParam != "false" && proxyAudioParam != "off"
	isAudioBook := (book.Type&legado.BookTypeAudio) != 0 || managed.PublicType() == legado.BookSourceTypeAudio

	outputText := text
	base := s.resolveBaseURL(r)
	if base != "" {
		if shouldProxyAudio {
			if rawAudioSrc, ok := extractProxyableAudioURL(outputText, isAudioBook); ok {
				outputText = s.buildAssetProxyURLWithKind(base, managed.ID, rawAudioSrc, false, "audio")
			}
		}
		if shouldProxyImg && strings.Contains(strings.ToLower(outputText), "<img") {
			outputText = legado.RewriteContentImgSrc(outputText, func(rawSrc string) string {
				return s.buildAssetProxyURL(base, managed.ID, rawSrc, false)
			})
		}
	}

	writeAPIJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"source": managed.ID,
		"data": map[string]any{
			"title":   chapter.Title,
			"url":     chapter.URL,
			"content": outputText,
		},
	})
}

var expiringMediaQueryRe = regexp.MustCompile(`(?i)(?:[?&]|%3f|%26)(?:auth_key|expires?|sign(?:ature)?|token|x-oss-expires|q-sign-time|t|k)(?:=|%3d)`)

// resolveContentCacheTTL 为含短效签名链接（如 auth_key/sign/token）的漫画或听书章节自动收紧缓存上限，
// 避免 6 小时默认正文缓存导致上游图床/音频签名链接在缓存期内过期返回 403/502；纯文本小说仍沿用完整配置 TTL。
func resolveContentCacheTTL(baseTTL int, content string, bookType int, publicSourceType int) int {
	if baseTTL <= 0 {
		return 0
	}
	isMedia := (bookType&(legado.BookTypeImage|legado.BookTypeAudio|legado.BookTypeVideo)) != 0 ||
		publicSourceType == legado.BookSourceTypeImage ||
		publicSourceType == legado.BookSourceTypeAudio ||
		publicSourceType == legado.BookSourceTypeVideo
	hasMediaMarkup := strings.Contains(strings.ToLower(content), "<img") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(content)), "http://") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(content)), "https://")
	if (isMedia || hasMediaMarkup) && expiringMediaQueryRe.MatchString(content) {
		const maxSignedMediaTTL = 300 // 最多缓存 5 分钟，防止 CDN 签名失效
		if baseTTL > maxSignedMediaTTL {
			return maxSignedMediaTTL
		}
	}
	return baseTTL
}

func parseSourceStaticHeaders(rawHeader string) map[string]string {
	out := make(map[string]string)
	trimmed := strings.TrimSpace(rawHeader)
	if !strings.HasPrefix(trimmed, "{") {
		return out
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err == nil {
		for k, v := range m {
			if strings.TrimSpace(k) != "" {
				out[k] = fmt.Sprint(v)
			}
		}
	}
	return out
}

func extractProxyableAudioURL(content string, isAudioBook bool) (string, bool) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return "", false
	}
	if !strings.HasPrefix(strings.ToLower(trimmed), "http://") && !strings.HasPrefix(strings.ToLower(trimmed), "https://") {
		return "", false
	}
	targetURL, _ := legado.SplitURLAndOption(trimmed)
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || u.Host == "" {
		return "", false
	}
	lowPath := strings.ToLower(u.Path)
	// HLS .m3u8 播放列表含相对 .ts 分片地址，保留直链交由客户端播放器原生解析
	if strings.HasSuffix(lowPath, ".m3u8") {
		return "", false
	}
	if isAudioBook {
		return trimmed, true
	}
	for _, ext := range []string{".mp3", ".m4a", ".aac", ".ogg", ".opus", ".wav", ".flac", ".weba", ".amr"} {
		if strings.HasSuffix(lowPath, ext) {
			return trimmed, true
		}
	}
	return "", false
}

func isHTTPURL(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}

func registrableHostKey(host string) string {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil || !strings.Contains(h, ".") {
		return h
	}
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	switch last2 {
	case "com.cn", "net.cn", "org.cn", "gov.cn", "co.jp", "co.uk", "com.hk", "com.tw":
		if len(parts) >= 3 {
			return parts[len(parts)-3] + "." + last2
		}
	}
	return last2
}

func isSameSiteURL(a, b string) bool {
	if !isHTTPURL(a) || !isHTTPURL(b) {
		return false
	}
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil || ua.Hostname() == "" || ub.Hostname() == "" {
		return false
	}
	if strings.EqualFold(ua.Hostname(), ub.Hostname()) {
		return true
	}
	// IP 地址或 localhost 仅在完全相同主机时视为同站
	if net.ParseIP(ua.Hostname()) != nil || net.ParseIP(ub.Hostname()) != nil {
		return false
	}
	ka := registrableHostKey(ua.Hostname())
	kb := registrableHostKey(ub.Hostname())
	return ka != "" && ka == kb
}

func setHeaderCI(headers map[string]string, key, val string) {
	for k := range headers {
		if strings.EqualFold(k, key) {
			delete(headers, k)
		}
	}
	headers[key] = val
}

func deleteHeaderCI(headers map[string]string, key string) {
	for k := range headers {
		if strings.EqualFold(k, key) {
			delete(headers, k)
		}
	}
}

func hasHeaderCI(headers map[string]string, key string) bool {
	for k := range headers {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

func isSafeCrossSiteHeader(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "user-agent", "accept", "accept-language":
		return true
	default:
		return false
	}
}

func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	managed, code, msg := s.lookupEnabledSource(r.URL.Query().Get("source"))
	if code != 0 {
		writeAPIJSON(w, code, map[string]any{"ok": false, "error": msg})
		return
	}
	rawAssetURL := strings.TrimSpace(r.URL.Query().Get("url"))
	if rawAssetURL == "" {
		writeAPIJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少 url 参数"})
		return
	}
	isCover := isQueryTrue(r.URL.Query().Get("cover"))
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))

	targetURL, optJSON := legado.SplitURLAndOption(rawAssetURL)
	if strings.TrimSpace(targetURL) == "" {
		writeAPIJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "无效的资源 url 参数"})
		return
	}

	// 对齐 Legado 真实行为：
	// - 仅在与书源同站时默认附带书源 Referer 与登录头；
	// - 跨站第三方图床/音频 CDN（如包子漫画等允许空 Referer 但拦截外站 Referer 的 CDN）默认不发送外站 Referer，
	//   也不向无关第三方域名泄露书源登录凭据；
	// - 资源 URL 选项 `,{"headers":{...}}` 拥有最高优先级（显式指定或清空 Referer 均严格遵从）。
	sameSite := isSameSiteURL(targetURL, managed.Source.BookSourceURL)
	headers := map[string]string{
		"User-Agent": legado.DefaultUserAgent,
	}
	explicitReferer := false

	for k, v := range parseSourceStaticHeaders(managed.Source.Header) {
		if !sameSite && !isSafeCrossSiteHeader(k) {
			continue
		}
		if strings.EqualFold(k, "Referer") {
			explicitReferer = true
		}
		setHeaderCI(headers, k, v)
	}
	snap := s.Store.GetSourceState(managed.ID)
	if sameSite {
		if loginHdrRec, ok := snap.KV["loginHeader_"+managed.Source.BookSourceURL]; ok {
			for k, v := range parseSourceStaticHeaders(loginHdrRec.Value) {
				if strings.EqualFold(k, "Referer") {
					explicitReferer = true
				}
				setHeaderCI(headers, k, v)
			}
		}
	}
	for k, v := range legado.ParseURLOptionHeaders(optJSON) {
		if strings.EqualFold(k, "Referer") {
			explicitReferer = true
			if strings.TrimSpace(v) == "" {
				deleteHeaderCI(headers, "Referer")
				continue
			}
		}
		setHeaderCI(headers, k, v)
	}

	if !explicitReferer && sameSite && isHTTPURL(managed.Source.BookSourceURL) {
		setHeaderCI(headers, "Referer", managed.Source.BookSourceURL)
	}

	if !hasHeaderCI(headers, "Cookie") {
		jar := legado.NewMemoryCookieJar(snap.Cookies)
		if ck := jar.GetCookie(targetURL); ck != "" {
			setHeaderCI(headers, "Cookie", ck)
		}
	}

	canFallbackReferer := !explicitReferer && !sameSite && isHTTPURL(managed.Source.BookSourceURL)
	policy := s.Runner.SSRFPolicy()

	// 流式音频/媒体透传模式：零内存缓冲，原生透传 Range / 206 断点续传，适配 2C1G 内存预算
	if kind == "audio" || kind == "media" {
		if rng := strings.TrimSpace(r.Header.Get("Range")); rng != "" {
			setHeaderCI(headers, "Range", rng)
		}
		if ifRng := strings.TrimSpace(r.Header.Get("If-Range")); ifRng != "" {
			setHeaderCI(headers, "If-Range", ifRng)
		}
		method := http.MethodGet
		if r.Method == http.MethodHead {
			method = http.MethodHead
		}
		stream, err := netx.FetchStream(r.Context(), netx.Request{
			URL:             targetURL,
			Method:          method,
			Headers:         headers,
			FollowRedirects: true,
		}, policy)
		if err != nil {
			writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if (stream.Status == http.StatusForbidden || stream.Status == http.StatusUnauthorized) && canFallbackReferer {
			_ = stream.Body.Close()
			setHeaderCI(headers, "Referer", managed.Source.BookSourceURL)
			stream, err = netx.FetchStream(r.Context(), netx.Request{
				URL:             targetURL,
				Method:          method,
				Headers:         headers,
				FollowRedirects: true,
			}, policy)
			if err != nil {
				writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
				return
			}
		}
		defer stream.Body.Close()

		if stream.Status == http.StatusRequestedRangeNotSatisfiable {
			if cr := stream.Headers.Get("Content-Range"); cr != "" {
				w.Header().Set("Content-Range", cr)
			}
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		if stream.Status >= 400 {
			writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": fmt.Sprintf("上游媒体返回 HTTP %d", stream.Status)})
			return
		}

		ct := strings.ToLower(strings.TrimSpace(stream.Headers.Get("Content-Type")))
		if strings.HasPrefix(ct, "text/html") {
			writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "上游返回 HTML 页面而非音频资源（可能触发防盗链或需登录）"})
			return
		}
		if ct == "" {
			ct = "audio/mpeg"
		}
		w.Header().Set("Content-Type", ct)
		for _, hk := range []string{"Content-Length", "Content-Range", "Accept-Ranges", "ETag", "Last-Modified"} {
			if v := stream.Headers.Get(hk); v != "" {
				w.Header().Set(hk, v)
			}
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		w.WriteHeader(stream.Status)
		if method != http.MethodHead {
			buf := make([]byte, 32<<10)
			_, _ = io.CopyBuffer(w, stream.Body, buf)
		}
		return
	}

	const maxAssetBytes int64 = 15 << 20 // 单图上限 15 MiB，避免 2C1G 内存峰值失控
	if policy.MaxResponseBytes <= 0 || policy.MaxResponseBytes > maxAssetBytes {
		policy.MaxResponseBytes = maxAssetBytes
	}

	resp, err := netx.Fetch(r.Context(), netx.Request{
		URL:             targetURL,
		Method:          http.MethodGet,
		Headers:         headers,
		FollowRedirects: true,
	}, policy)
	if err != nil {
		writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if (resp.Status == http.StatusForbidden || resp.Status == http.StatusUnauthorized) && canFallbackReferer {
		setHeaderCI(headers, "Referer", managed.Source.BookSourceURL)
		if retryResp, retryErr := netx.Fetch(r.Context(), netx.Request{
			URL:             targetURL,
			Method:          http.MethodGet,
			Headers:         headers,
			FollowRedirects: true,
		}, policy); retryErr == nil {
			resp = retryResp
		}
	}
	if resp.Status >= 400 {
		writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": fmt.Sprintf("上游图片返回 HTTP %d", resp.Status)})
		return
	}

	body := resp.Body
	hasDecodeRule := (isCover && strings.TrimSpace(managed.Source.CoverDecodeJS) != "") ||
		(!isCover && managed.Source.RuleContent != nil && strings.TrimSpace(managed.Source.RuleContent.ImageDecode) != "")
	if hasDecodeRule {
		res, decErr := runner.RunTask(r.Context(), s.Runner, managed, func(session *legado.JSSession) (*legado.ExecutionResult[[]byte], error) {
			return legado.ExecImageDecode(session, nil, rawAssetURL, body, isCover)
		})
		if decErr != nil {
			writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": decErr.Error()})
			return
		}
		body = res.Data
	}

	ct := strings.ToLower(strings.TrimSpace(resp.Headers["content-type"]))
	if hasDecodeRule || ct == "" || strings.HasPrefix(ct, "application/octet-stream") || strings.HasPrefix(ct, "text/plain") {
		detected := strings.ToLower(http.DetectContentType(body))
		if strings.HasPrefix(detected, "image/") {
			ct = detected
		} else if ct == "" {
			ct = detected
		}
	}
	if !strings.HasPrefix(ct, "image/") && !strings.HasPrefix(ct, "application/octet-stream") {
		writeAPIJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "上游资源非图片类型: " + ct})
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func isQueryTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func (s *Server) handleLegadoSource(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	singleID := strings.TrimSpace(q.Get("source"))
	includeAgg := isQueryTrue(q.Get("aggregate"))
	aggOnly := isQueryTrue(q.Get("aggregateOnly"))
	proxyCover := isQueryTrue(q.Get("proxyCover"))
	includeKey := isQueryTrue(q.Get("includeKey"))

	var targets []store.ManagedSource
	if singleID != "" {
		m, code, msg := s.lookupEnabledSource(singleID)
		if code != 0 {
			writeAPIJSON(w, code, map[string]any{"ok": false, "error": msg})
			return
		}
		targets = []store.ManagedSource{m}
	} else {
		for _, m := range s.Store.ListSources() {
			if m.Enabled {
				targets = append(targets, m)
			}
		}
	}

	kindsBySource := make(map[string][]legado.ExploreKind, len(targets))
	inputs := make([]legado.ThinSourceInput, 0, len(targets))
	for _, m := range targets {
		dn := ""
		if m.DisplayName != nil {
			dn = *m.DisplayName
		}
		dg := ""
		if m.DisplayGroup != nil {
			dg = *m.DisplayGroup
		}
		inputs = append(inputs, legado.ThinSourceInput{
			ID:           m.ID,
			Source:       m.Source,
			Enabled:      m.Enabled,
			DisplayName:  dn,
			DisplayGroup: dg,
			DisplayType:  m.DisplayType,
		})
		if m.ExploreEnabled() && strings.TrimSpace(m.Source.ExploreURL) != "" {
			if kinds, err := s.getExploreKindsCached(r.Context(), m); err == nil && len(kinds) > 0 {
				kindsBySource[m.ID] = kinds
			}
		}
	}

	clientKey := ""
	if includeKey {
		set := s.Cfg.Snapshot()
		if set.RequireClientAuth {
			clientKey = set.ClientAPIKey
		}
	}

	thin := legado.BuildThinBookSourceList(inputs, legado.ThinSourceOptions{
		BaseURL:              s.resolveBaseURL(r),
		ClientAPIKey:         clientKey,
		ProxyCover:           proxyCover,
		ExploreKindsBySource: kindsBySource,
		IncludeAggregate:     includeAgg,
		AggregateOnly:        aggOnly,
	})
	writeAPIJSON(w, http.StatusOK, thin)
}

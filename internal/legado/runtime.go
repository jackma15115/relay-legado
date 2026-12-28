package legado

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/dop251/goja"
	"github.com/jackma15115/relay-legado/internal/netx"
)

var (
	ErrScriptTimeout = errors.New("书源脚本执行超时（已强制中断）")

	progCacheMu  sync.RWMutex
	progCache    = make(map[[32]byte]*goja.Program)
	maxProgCache = 128
)

func compileCachedProgram(mode, name, code string) (*goja.Program, error) {
	key := sha256.Sum256([]byte(mode + "\x00" + code))
	progCacheMu.RLock()
	if p, ok := progCache[key]; ok {
		progCacheMu.RUnlock()
		return p, nil
	}
	progCacheMu.RUnlock()

	p, err := goja.Compile(name, code, false)
	if err != nil {
		return nil, err
	}
	progCacheMu.Lock()
	if len(progCache) >= maxProgCache {
		progCache = make(map[[32]byte]*goja.Program, maxProgCache/2)
	}
	progCache[key] = p
	progCacheMu.Unlock()
	return p, nil
}

func compileJSLibProgram(src string) (*goja.Program, error) {
	return compileCachedProgram("lib", "jsLib.js", src)
}

func compileSnippetProgram(src string) (*goja.Program, error) {
	key := sha256.Sum256([]byte("snip\x00" + src))
	progCacheMu.RLock()
	if p, ok := progCache[key]; ok {
		progCacheMu.RUnlock()
		return p, nil
	}
	progCacheMu.RUnlock()

	p, err := goja.Compile("snippet.js", "{\n"+src+"\n}", false)
	if err != nil {
		if isReturnSyntaxErr(err) {
			p, err = goja.Compile("snippet.js", "(function(){\n"+src+"\n}).call(this)", false)
		} else {
			if rawP, rawErr := goja.Compile("snippet.js", src, false); rawErr == nil {
				p, err = rawP, nil
			}
		}
	}
	if err != nil {
		return nil, err
	}
	progCacheMu.Lock()
	if len(progCache) >= maxProgCache {
		progCache = make(map[[32]byte]*goja.Program, maxProgCache/2)
	}
	progCache[key] = p
	progCacheMu.Unlock()
	return p, nil
}

type pooledVM struct {
	vm              *goja.Runtime
	hasJSLib        bool
	rc              *RuleContext
	currentContent  any
	inHeaderEval    bool
	lastBindingKeys []string
}

type HTTPFetcher func(ctx context.Context, req netx.Request) (*netx.Response, error)
type BrowserPromptFunc func(ctx context.Context, req BrowserRequest) (*StrResponse, error)

type JSSession struct {
	Ctx            context.Context
	ExecTimeout    time.Duration
	Deadline       time.Time
	Source         BookSource
	CookieJar      *MemoryCookieJar
	KV             *MemoryKVStore
	DeviceID       string
	Fetcher        HTTPFetcher
	BrowserHandler BrowserPromptFunc
	StartedAt      time.Time
	Logs           []DebugLogEntry
	Toasts         []string
	RefreshExplore bool
	FetchErrors    []error
	LastJSErr      error
	vars           map[string]string
	tickCounters   map[string]int
	mu             sync.Mutex
	vmMu           sync.Mutex
	idleVMs        []*pooledVM
	timerMu        sync.Mutex
	activeVMs      map[*goja.Runtime]struct{}
	deadlineTimer  *time.Timer
	timedOut       bool
	ctxWatchOnce   sync.Once
	stopCtxWatch   func() bool
}

func NewJSSession(ctx context.Context, timeout time.Duration, src BookSource, jar *MemoryCookieJar, kv *MemoryKVStore, deviceID string, fetcher HTTPFetcher) *JSSession {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &JSSession{
		Ctx:          ctx,
		ExecTimeout:  timeout,
		Deadline:     time.Now().Add(timeout),
		Source:       src,
		CookieJar:    jar,
		KV:           kv,
		DeviceID:     strings.TrimSpace(deviceID),
		Fetcher:      fetcher,
		StartedAt:    time.Now(),
		vars:         make(map[string]string),
		tickCounters: make(map[string]int),
	}
}

// Close 释放会话关联的上下文监听、超时定时器与缓存的 Goja VM。
func (s *JSSession) Close() {
	s.timerMu.Lock()
	if s.deadlineTimer != nil {
		s.deadlineTimer.Stop()
		s.deadlineTimer = nil
	}
	stopWatch := s.stopCtxWatch
	s.stopCtxWatch = nil
	s.timerMu.Unlock()
	if stopWatch != nil {
		stopWatch()
	}
	s.vmMu.Lock()
	s.idleVMs = nil
	s.vmMu.Unlock()
}

func (s *JSSession) ensureCtxWatch() {
	s.ctxWatchOnce.Do(func() {
		if s.Ctx != nil && s.Ctx.Done() != nil {
			stop := context.AfterFunc(s.Ctx, func() {
				s.interruptAllActive(s.Ctx.Err())
			})
			s.timerMu.Lock()
			s.stopCtxWatch = stop
			s.timerMu.Unlock()
		}
	})
}

func (s *JSSession) interruptAllActive(reason any) {
	s.timerMu.Lock()
	if reason == ErrScriptTimeout {
		s.timedOut = true
	}
	vms := make([]*goja.Runtime, 0, len(s.activeVMs))
	for vm := range s.activeVMs {
		vms = append(vms, vm)
	}
	s.timerMu.Unlock()
	for _, vm := range vms {
		vm.Interrupt(reason)
	}
}

func (s *JSSession) registerActiveVM(vm *goja.Runtime) error {
	s.ensureCtxWatch()
	s.timerMu.Lock()
	defer s.timerMu.Unlock()
	if s.Ctx != nil {
		if err := s.Ctx.Err(); err != nil {
			return err
		}
	}
	remaining := time.Until(s.Deadline)
	if s.timedOut || remaining <= 0 {
		s.timedOut = true
		return ErrScriptTimeout
	}
	vm.ClearInterrupt()
	if s.activeVMs == nil {
		s.activeVMs = make(map[*goja.Runtime]struct{}, 2)
	}
	s.activeVMs[vm] = struct{}{}
	if len(s.activeVMs) == 1 {
		if s.deadlineTimer == nil {
			s.deadlineTimer = time.AfterFunc(remaining, func() {
				s.interruptAllActive(ErrScriptTimeout)
			})
		} else {
			s.deadlineTimer.Reset(remaining)
		}
	}
	return nil
}

func (s *JSSession) unregisterActiveVM(vm *goja.Runtime) {
	s.timerMu.Lock()
	delete(s.activeVMs, vm)
	if len(s.activeVMs) == 0 && s.deadlineTimer != nil {
		s.deadlineTimer.Stop()
	}
	s.timerMu.Unlock()
}

func (s *JSSession) pauseWatchdog() {
	s.timerMu.Lock()
	if s.deadlineTimer != nil {
		s.deadlineTimer.Stop()
	}
	s.timerMu.Unlock()
}

func (s *JSSession) resumeWatchdog() {
	s.timerMu.Lock()
	dur := s.ExecTimeout
	if dur <= 0 {
		dur = 30 * time.Second
	}
	s.Deadline = time.Now().Add(dur)
	s.timedOut = false
	if len(s.activeVMs) > 0 {
		if s.deadlineTimer == nil {
			s.deadlineTimer = time.AfterFunc(dur, func() {
				s.interruptAllActive(ErrScriptTimeout)
			})
		} else {
			s.deadlineTimer.Reset(dur)
		}
	}
	s.timerMu.Unlock()
}

func (s *JSSession) AddToast(msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	s.mu.Lock()
	s.Toasts = append(s.Toasts, msg)
	s.mu.Unlock()
	s.Log("[toast] " + msg)
}

func (s *JSSession) RecordFetchError(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	s.FetchErrors = append(s.FetchErrors, err)
	s.mu.Unlock()
}

func (s *JSSession) LastFetchError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.FetchErrors) == 0 {
		return nil
	}
	return s.FetchErrors[len(s.FetchErrors)-1]
}

func (s *JSSession) interruptActiveIfCancelled() {
	if s.Ctx != nil {
		if ctxErr := s.Ctx.Err(); ctxErr != nil {
			s.interruptAllActive(ctxErr)
		}
	}
}

func (s *JSSession) Log(msg string) { s.LogState(1, msg) }

func (s *JSSession) LogState(state int, msg string) {
	s.mu.Lock()
	s.Logs = append(s.Logs, DebugLogEntry{
		TimeMS:  time.Since(s.StartedAt).Milliseconds(),
		State:   state,
		Message: msg,
	})
	s.mu.Unlock()
}

func (s *JSSession) FetchHTTP(req netx.Request) (*netx.Response, error) {
	return s.Fetcher(s.Ctx, req)
}

func (s *JSSession) SourceHeaderMap() map[string]string {
	out := make(map[string]string)
	raw := strings.TrimSpace(s.Source.Header)
	if raw == "" {
		return out
	}
	if strings.HasPrefix(raw, "@js:") || strings.HasPrefix(strings.ToLower(raw), "<js>") {
		code := strings.TrimPrefix(raw, "@js:")
		if strings.HasPrefix(strings.ToLower(code), "<js>") {
			if end := strings.Index(strings.ToLower(code), "</js>"); end > 0 {
				code = code[4:end]
			}
		}
		val, err := s.evalInternal(code, nil, nil, true, true)
		if err != nil {
			return out
		}
		if m, ok := val.(map[string]any); ok {
			for k, v := range m {
				if v != nil {
					out[k] = fmt.Sprint(v)
				}
			}
			return out
		}
		raw = strings.TrimSpace(toString(val))
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err == nil {
		for k, v := range m {
			if v != nil {
				out[k] = fmt.Sprint(v)
			}
		}
	}
	return out
}

func (s *JSSession) LoginHeaderMap() map[string]string {
	out := make(map[string]string)
	raw, ok := s.KV.Get("loginHeader_" + s.Source.BookSourceURL)
	if !ok || strings.TrimSpace(raw) == "" {
		return out
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err == nil {
		for k, v := range m {
			out[k] = fmt.Sprint(v)
		}
	}
	return out
}

func (s *JSSession) Eval(code string, bindings map[string]any, includeJSLib bool) (any, error) {
	return s.evalInternal(code, bindings, nil, includeJSLib, false)
}

// EvalBytes 执行返回字节数组的脚本（用于 ruleContent.imageDecode / coverDecodeJs）。
func (s *JSSession) EvalBytes(code string, bindings map[string]any, includeJSLib bool) ([]byte, error) {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return nil, nil
	}
	snippetProg, err := compileSnippetProgram(trimmed)
	if err != nil {
		return nil, err
	}
	pvm, err := s.acquireVM(includeJSLib)
	if err != nil {
		return nil, err
	}
	vm := pvm.vm
	if err := s.registerActiveVM(vm); err != nil {
		return nil, err
	}
	reuse := false
	defer func() {
		s.unregisterActiveVM(vm)
		if reuse {
			s.releaseVM(pvm)
		}
	}()

	for _, prevKey := range pvm.lastBindingKeys {
		if prevKey == "baseUrl" {
			continue
		}
		_ = vm.Set(prevKey, goja.Undefined())
	}
	_ = vm.Set("baseUrl", s.Source.BookSourceURL)
	pvm.lastBindingKeys = pvm.lastBindingKeys[:0]
	pvm.rc = nil
	pvm.currentContent = nil
	pvm.inHeaderEval = false

	var bookSync func()
	for k, v := range bindings {
		pvm.lastBindingKeys = append(pvm.lastBindingKeys, k)
		switch x := v.(type) {
		case []byte:
			_ = vm.Set(k, bytesToJSUint8Array(vm, x))
		case *BookContext:
			if x != nil {
				obj, syncFn := buildBookJSProxy(vm, x)
				bookSync = syncFn
				_ = vm.Set(k, obj)
			} else {
				_ = vm.Set(k, goja.Null())
			}
		default:
			_ = vm.Set(k, v)
		}
	}

	val, runErr := vm.RunProgram(snippetProg)
	if bookSync != nil {
		bookSync()
	}
	if runErr != nil {
		return nil, s.translateGojaErr(runErr)
	}
	reuse = true
	if val == nil || goja.IsUndefined(val) || goja.IsNull(val) {
		val = vm.Get("result")
	}
	return jsValToBytes(vm, val), nil
}

func (s *JSSession) EvalWithRule(code string, bindings map[string]any, rc *RuleContext) (any, error) {
	return s.evalInternal(code, bindings, rc, true, false)
}

func (s *JSSession) translateGojaErr(err error) error {
	if err == nil {
		return nil
	}
	var intr *goja.InterruptedError
	if errors.As(err, &intr) {
		if s.Ctx != nil && errors.Is(s.Ctx.Err(), context.Canceled) {
			return context.Canceled
		}
		return ErrScriptTimeout
	}
	return err
}

func (s *JSSession) acquireVM(includeJSLib bool) (*pooledVM, error) {
	jsLib := ""
	if includeJSLib {
		jsLib = strings.TrimSpace(s.Source.JSLib)
	}
	needJSLib := jsLib != ""

	s.vmMu.Lock()
	for i := len(s.idleVMs) - 1; i >= 0; i-- {
		if s.idleVMs[i].hasJSLib == needJSLib {
			pvm := s.idleVMs[i]
			last := len(s.idleVMs) - 1
			s.idleVMs[i] = s.idleVMs[last]
			s.idleVMs[last] = nil
			s.idleVMs = s.idleVMs[:last]
			s.vmMu.Unlock()
			return pvm, nil
		}
	}
	s.vmMu.Unlock()

	vm := goja.New()
	pvm := &pooledVM{vm: vm, hasJSLib: needJSLib}
	packagesObj, javaLangObj, javaUtilObj := s.buildPackagesObject(vm)
	javaObj := s.buildJavaObject(pvm, javaLangObj, javaUtilObj)
	sourceObj := s.buildSourceObject(vm)
	cookieObj := s.buildCookieObject(vm)
	cacheObj := s.buildCacheObject(vm)
	cryptoJSObj := buildCryptoJSObject(vm)
	jsoupObj := buildJsoupObject(vm)

	_ = vm.Set("java", javaObj)
	_ = vm.Set("source", sourceObj)
	_ = vm.Set("sourceApi", sourceObj)
	_ = vm.Set("cookie", cookieObj)
	_ = vm.Set("cache", cacheObj)
	_ = vm.Set("baseUrl", s.Source.BookSourceURL)
	_ = vm.Set("CryptoJS", cryptoJSObj)
	_ = vm.Set("Jsoup", jsoupObj)
	_ = vm.Set("Packages", packagesObj)
	_ = vm.Set("org", packagesObj.Get("org"))
	_ = vm.Set("javax", packagesObj.Get("javax"))
	_ = vm.Set("atob", func(b64 string) string {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			dec, _ = base64.RawStdEncoding.DecodeString(strings.TrimSpace(b64))
		}
		return string(dec)
	})
	_ = vm.Set("btoa", func(str string) string {
		return base64.StdEncoding.EncodeToString([]byte(str))
	})
	_ = vm.Set("console", map[string]any{
		"log": func(args ...any) {}, "warn": func(args ...any) {}, "error": func(args ...any) {},
	})

	if needJSLib {
		libProg, err := compileJSLibProgram(jsLib)
		if err != nil {
			return nil, err
		}
		if err := s.registerActiveVM(vm); err != nil {
			return nil, err
		}
		_, runErr := vm.RunProgram(libProg)
		s.unregisterActiveVM(vm)
		if runErr != nil {
			return nil, s.translateGojaErr(runErr)
		}
	}
	return pvm, nil
}

func (s *JSSession) releaseVM(pvm *pooledVM) {
	if pvm == nil {
		return
	}
	pvm.rc = nil
	pvm.currentContent = nil
	pvm.inHeaderEval = false
	s.vmMu.Lock()
	if len(s.idleVMs) < 4 {
		s.idleVMs = append(s.idleVMs, pvm)
	}
	s.vmMu.Unlock()
}

func (s *JSSession) evalInternal(code string, bindings map[string]any, rc *RuleContext, includeJSLib, isHeaderEval bool) (any, error) {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return "", nil
	}

	snippetProg, err := compileSnippetProgram(trimmed)
	if err != nil {
		return nil, err
	}

	pvm, err := s.acquireVM(includeJSLib)
	if err != nil {
		return nil, err
	}

	vm := pvm.vm
	if err := s.registerActiveVM(vm); err != nil {
		return nil, err
	}
	reuse := false
	defer func() {
		s.unregisterActiveVM(vm)
		if reuse {
			s.releaseVM(pvm)
		}
	}()

	for _, prevKey := range pvm.lastBindingKeys {
		if prevKey == "baseUrl" {
			continue
		}
		_ = vm.Set(prevKey, goja.Undefined())
	}
	_ = vm.Set("baseUrl", s.Source.BookSourceURL)
	pvm.lastBindingKeys = pvm.lastBindingKeys[:0]
	pvm.rc = rc
	if rc != nil {
		pvm.currentContent = rc.Content
	} else {
		pvm.currentContent = nil
	}
	pvm.inHeaderEval = isHeaderEval

	var bookSync func()
	var chapSync func()
	hasResultKey := false
	var initResultVal goja.Value

	for k, v := range bindings {
		pvm.lastBindingKeys = append(pvm.lastBindingKeys, k)
		switch x := v.(type) {
		case []byte:
			_ = vm.Set(k, bytesToJSUint8Array(vm, x))
		case *BookContext:
			if x != nil {
				obj, syncFn := buildBookJSProxy(vm, x)
				bookSync = syncFn
				_ = vm.Set(k, obj)
			} else {
				_ = vm.Set(k, goja.Null())
			}
		case *SourceChapter:
			if x != nil {
				obj, syncFn := buildChapterJSProxy(vm, x)
				chapSync = syncFn
				_ = vm.Set(k, obj)
			} else {
				_ = vm.Set(k, goja.Null())
			}
		case *StrResponse:
			if x != nil {
				_ = vm.Set(k, buildStrResponseJS(vm, x))
			} else {
				_ = vm.Set(k, goja.Null())
			}
		default:
			_ = vm.Set(k, v)
		}
		if k == "result" {
			hasResultKey = true
			initResultVal = vm.Get("result")
		}
	}

	val, runErr := vm.RunProgram(snippetProg)

	if bookSync != nil {
		bookSync()
	}
	if chapSync != nil {
		chapSync()
	}

	if runErr != nil {
		return nil, s.translateGojaErr(runErr)
	}

	reuse = true
	if hasResultKey && (val == nil || goja.IsUndefined(val)) {
		curRes := vm.Get("result")
		if curRes != nil && !goja.IsUndefined(curRes) && curRes != initResultVal {
			return exportGojaValue(curRes), nil
		}
	}
	return exportGojaValue(val), nil
}

func isReturnSyntaxErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "illegal return") || (strings.Contains(msg, "syntaxerror") && strings.Contains(msg, "return"))
}

func exportGojaValue(v goja.Value) any {
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) {
		return nil
	}
	return v.Export()
}

func buildBookJSProxy(vm *goja.Runtime, b *BookContext) (*goja.Object, func()) {
	if b.Variable == nil {
		b.Variable = make(map[string]string)
	}
	obj := vm.NewObject()
	_ = obj.Set("bookUrl", b.BookURL)
	_ = obj.Set("tocUrl", b.TocURL)
	_ = obj.Set("origin", b.Origin)
	_ = obj.Set("originName", b.OriginName)
	_ = obj.Set("type", b.Type)
	_ = obj.Set("durChapterIndex", 0)
	_ = obj.Set("name", b.Name)
	_ = obj.Set("author", b.Author)
	_ = obj.Set("kind", b.Kind)
	_ = obj.Set("coverUrl", b.CoverURL)
	_ = obj.Set("intro", b.Intro)
	_ = obj.Set("wordCount", b.WordCount)
	_ = obj.Set("latestChapterTitle", b.LatestChapterTitle)
	_ = obj.Set("getName", func() string { return b.Name })
	_ = obj.Set("getCoverUrl", func() string { return b.CoverURL })
	_ = obj.Set("putVariable", func(k string, v any) {
		if v == nil {
			delete(b.Variable, k)
		} else {
			b.Variable[k] = fmt.Sprint(v)
		}
	})
	_ = obj.Set("getVariable", func(k string) string { return b.Variable[k] })
	_ = obj.Set("getVariableMap", func() map[string]any {
		return map[string]any{
			"get": func(k string) string { return b.Variable[k] },
			"put": func(k string, v any) { b.Variable[k] = fmt.Sprint(v) },
		}
	})

	syncBack := func() {
		readStr := func(name string, dst *string) {
			if v := obj.Get(name); v != nil && !goja.IsUndefined(v) && !goja.IsNull(v) {
				*dst = v.String()
			}
		}
		readStr("bookUrl", &b.BookURL)
		readStr("tocUrl", &b.TocURL)
		readStr("name", &b.Name)
		readStr("author", &b.Author)
		readStr("kind", &b.Kind)
		readStr("coverUrl", &b.CoverURL)
		readStr("intro", &b.Intro)
		readStr("wordCount", &b.WordCount)
		readStr("latestChapterTitle", &b.LatestChapterTitle)
		if v := obj.Get("type"); v != nil && !goja.IsUndefined(v) && !goja.IsNull(v) {
			b.Type = int(v.ToInteger())
		}
	}
	return obj, syncBack
}

func buildChapterJSProxy(vm *goja.Runtime, ch *SourceChapter) (*goja.Object, func()) {
	if ch.Variable == nil {
		ch.Variable = make(map[string]string)
	}
	obj := vm.NewObject()
	_ = obj.Set("index", ch.Index)
	_ = obj.Set("title", ch.Title)
	_ = obj.Set("url", ch.URL)
	_ = obj.Set("baseUrl", ch.BaseURL)
	_ = obj.Set("bookUrl", ch.BookURL)
	_ = obj.Set("isVolume", ch.IsVolume)
	_ = obj.Set("isVip", ch.IsVip)
	_ = obj.Set("getIndex", func() int { return ch.Index })
	_ = obj.Set("putVariable", func(k string, v any) {
		if v == nil {
			delete(ch.Variable, k)
		} else {
			ch.Variable[k] = fmt.Sprint(v)
		}
	})
	_ = obj.Set("getVariable", func(k string) string { return ch.Variable[k] })
	_ = obj.Set("update", func() {})

	syncBack := func() {
		if v := obj.Get("title"); v != nil && !goja.IsUndefined(v) && !goja.IsNull(v) {
			ch.Title = v.String()
		}
		if v := obj.Get("url"); v != nil && !goja.IsUndefined(v) && !goja.IsNull(v) {
			ch.URL = v.String()
		}
	}
	return obj, syncBack
}

func buildStrResponseJS(vm *goja.Runtime, resp *StrResponse) *goja.Object {
	obj := vm.NewObject()
	_ = obj.Set("body", func() string { return resp.Body })
	_ = obj.Set("code", func() int { return resp.Code })
	_ = obj.Set("url", func() string { return resp.URL })
	_ = obj.Set("raw", func() string { return resp.Body })
	lookupHeaderVals := func(name string) []string {
		low := strings.ToLower(strings.TrimSpace(name))
		if resp.RawHeaders != nil {
			if vals, ok := resp.RawHeaders[low]; ok && len(vals) > 0 {
				return vals
			}
		}
		if low == "set-cookie" && len(resp.SetCookies) > 0 {
			return resp.SetCookies
		}
		if resp.Headers != nil {
			if v, ok := resp.Headers[low]; ok && v != "" {
				return []string{v}
			}
		}
		return []string{}
	}
	_ = obj.Set("headers", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) == 0 || goja.IsUndefined(call.Arguments[0]) || goja.IsNull(call.Arguments[0]) {
			return vm.ToValue(resp.Headers)
		}
		vals := lookupHeaderVals(call.Arguments[0].String())
		listObj := vm.NewObject()
		_ = listObj.Set("toArray", func() []string { return vals })
		_ = listObj.Set("size", func() int { return len(vals) })
		_ = listObj.Set("get", func(i int) string {
			if i >= 0 && i < len(vals) {
				return vals[i]
			}
			return ""
		})
		_ = listObj.Set("toString", func() string { return strings.Join(vals, ", ") })
		return listObj
	})
	_ = obj.Set("header", func(k string) string {
		vals := lookupHeaderVals(k)
		if len(vals) > 0 {
			return vals[0]
		}
		return ""
	})
	_ = obj.Set("isSuccess", func() bool { return resp.Code >= 200 && resp.Code < 300 })
	_ = obj.Set("__strResponse", resp)
	return obj
}

func parseJSHeaderArg(v any) map[string]string {
	out := make(map[string]string)
	if v == nil {
		return out
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if val != nil {
				out[k] = fmt.Sprint(val)
			}
		}
	case string:
		var m map[string]any
		if json.Unmarshal([]byte(x), &m) == nil {
			for k, val := range m {
				if val != nil {
					out[k] = fmt.Sprint(val)
				}
			}
		}
	}
	return out
}

func (s *JSSession) doScriptHTTP(method, rawURL, body string, hdrArg any, skipSourceHeader bool) (*StrResponse, error) {
	if s.Ctx != nil {
		if ctxErr := s.Ctx.Err(); ctxErr != nil {
			s.RecordFetchError(ctxErr)
			s.interruptActiveIfCancelled()
			return nil, ctxErr
		}
	}
	au, err := newAnalyzeURL(s, rawURL, s.Source.BookSourceURL, "", 1, skipSourceHeader)
	if err != nil {
		s.RecordFetchError(err)
		return nil, err
	}
	if method != "" {
		au.Method = method
	}
	if body != "" {
		au.Body = body
	}
	for k, v := range parseJSHeaderArg(hdrArg) {
		au.Headers[k] = v
	}
	resp, err := au.Fetch()
	if err != nil {
		s.RecordFetchError(err)
		s.interruptActiveIfCancelled()
		return nil, err
	}
	return resp, nil
}

func randomHex8() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func parseDataHTMLURL(rawURL string) (string, bool) {
	trimmed := strings.TrimSpace(rawURL)
	low := strings.ToLower(trimmed)
	if !strings.HasPrefix(low, "data:text/html") {
		return "", false
	}
	comma := strings.IndexByte(trimmed, ',')
	if comma < 0 {
		return "", false
	}
	meta := strings.ToLower(trimmed[5:comma])
	payload := trimmed[comma+1:]
	if strings.Contains(meta, ";base64") {
		cleaned := strings.TrimSpace(payload)
		if dec, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
			return string(dec), true
		}
		if dec, err := base64.RawStdEncoding.DecodeString(cleaned); err == nil {
			return string(dec), true
		}
		return payload, true
	}
	if unesc, err := url.QueryUnescape(payload); err == nil {
		return unesc, true
	}
	return payload, true
}

func (s *JSSession) invokeBrowser(vm *goja.Runtime, rawURL, title string, isAwait bool) *goja.Object {
	htmlContent, isDataHTML := parseDataHTMLURL(rawURL)
	req := BrowserRequest{
		URL:        rawURL,
		Title:      strings.TrimSpace(title),
		HTML:       htmlContent,
		IsDataHTML: isDataHTML,
		IsAwait:    isAwait,
	}
	if req.Title == "" {
		req.Title = "书源交互页面"
	}
	if s.BrowserHandler == nil {
		s.Log("浏览器交互在非交互模式下已跳过: " + req.Title)
		return buildStrResponseJS(vm, &StrResponse{URL: rawURL, Code: 200, Headers: map[string]string{}, RawHeaders: map[string][]string{}})
	}
	s.pauseWatchdog()
	resp, err := s.BrowserHandler(s.Ctx, req)
	s.resumeWatchdog()
	if err != nil {
		s.Log("浏览器交互中断 (" + req.Title + "): " + err.Error())
		return buildStrResponseJS(vm, &StrResponse{URL: rawURL, Code: 499, Headers: map[string]string{}, RawHeaders: map[string][]string{}})
	}
	if resp == nil {
		resp = &StrResponse{URL: rawURL, Code: 200, Headers: map[string]string{}, RawHeaders: map[string][]string{}}
	}
	for dom, val := range resp.Cookies {
		if strings.TrimSpace(dom) != "" && strings.TrimSpace(val) != "" {
			s.CookieJar.SetCookie(dom, val)
		}
	}
	return buildStrResponseJS(vm, resp)
}

func (s *JSSession) buildJavaObject(pvm *pooledVM, javaLangObj, javaUtilObj *goja.Object) *goja.Object {
	vm := pvm.vm
	obj := vm.NewObject()

	_ = obj.Set("ajax", func(u string) string {
		resp, err := s.doScriptHTTP("", u, "", nil, pvm.inHeaderEval)
		if err != nil {
			s.Log("java.ajax 失败: " + err.Error())
			return ""
		}
		return resp.Body
	})
	_ = obj.Set("ajaxAll", func(urls []string) []*goja.Object {
		if len(urls) == 0 {
			return []*goja.Object{}
		}
		if len(urls) == 1 {
			resp, err := s.doScriptHTTP("", urls[0], "", nil, pvm.inHeaderEval)
			if err != nil {
				return []*goja.Object{buildStrResponseJS(vm, &StrResponse{URL: urls[0], Code: 500, Body: err.Error(), Headers: map[string]string{}})}
			}
			return []*goja.Object{buildStrResponseJS(vm, resp)}
		}
		type ajaxRes struct {
			resp *StrResponse
			err  error
		}
		results := make([]ajaxRes, len(urls))
		limit := 6
		if len(urls) < limit {
			limit = len(urls)
		}
		sem := make(chan struct{}, limit)
		var wg sync.WaitGroup
		skipHdr := pvm.inHeaderEval
		for i, u := range urls {
			wg.Add(1)
			go func(idx int, target string) {
				defer wg.Done()
				if s.Ctx != nil {
					select {
					case sem <- struct{}{}:
					case <-s.Ctx.Done():
						results[idx] = ajaxRes{err: s.Ctx.Err()}
						return
					}
				} else {
					sem <- struct{}{}
				}
				defer func() { <-sem }()
				resp, err := s.doScriptHTTP("", target, "", nil, skipHdr)
				results[idx] = ajaxRes{resp: resp, err: err}
			}(i, u)
		}
		wg.Wait()
		out := make([]*goja.Object, len(urls))
		for i, r := range results {
			if r.err != nil {
				out[i] = buildStrResponseJS(vm, &StrResponse{URL: urls[i], Code: 500, Body: r.err.Error(), Headers: map[string]string{}})
			} else {
				out[i] = buildStrResponseJS(vm, r.resp)
			}
		}
		return out
	})
	_ = obj.Set("connect", func(u string, hdr ...any) *goja.Object {
		var h any
		if len(hdr) > 0 {
			h = hdr[0]
		}
		resp, err := s.doScriptHTTP("", u, "", h, pvm.inHeaderEval)
		if err != nil {
			return buildStrResponseJS(vm, &StrResponse{URL: u, Code: 500, Body: err.Error(), Headers: map[string]string{}})
		}
		return buildStrResponseJS(vm, resp)
	})
	_ = obj.Set("post", func(u, body string, hdr ...any) *goja.Object {
		var h any
		if len(hdr) > 0 {
			h = hdr[0]
		}
		resp, err := s.doScriptHTTP(http.MethodPost, u, body, h, pvm.inHeaderEval)
		if err != nil {
			return buildStrResponseJS(vm, &StrResponse{URL: u, Code: 500, Body: err.Error(), Headers: map[string]string{}})
		}
		return buildStrResponseJS(vm, resp)
	})
	_ = obj.Set("head", func(u string, hdr ...any) *goja.Object {
		var h any
		if len(hdr) > 0 {
			h = hdr[0]
		}
		resp, err := s.doScriptHTTP(http.MethodHead, u, "", h, pvm.inHeaderEval)
		if err != nil {
			return buildStrResponseJS(vm, &StrResponse{URL: u, Code: 500, Body: err.Error(), Headers: map[string]string{}})
		}
		return buildStrResponseJS(vm, resp)
	})
	_ = obj.Set("get", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) == 0 {
			return vm.ToValue("")
		}
		if len(call.Arguments) >= 2 {
			u := call.Arguments[0].String()
			resp, err := s.doScriptHTTP(http.MethodGet, u, "", call.Arguments[1].Export(), pvm.inHeaderEval)
			if err != nil {
				return buildStrResponseJS(vm, &StrResponse{URL: u, Code: 500, Body: err.Error(), Headers: map[string]string{}})
			}
			return buildStrResponseJS(vm, resp)
		}
		key := call.Arguments[0].String()
		rc := pvm.rc
		if rc != nil && rc.Chapter != nil && rc.Chapter.Variable[key] != "" {
			return vm.ToValue(rc.Chapter.Variable[key])
		}
		if rc != nil && rc.Book != nil && rc.Book.Variable[key] != "" {
			return vm.ToValue(rc.Book.Variable[key])
		}
		s.mu.Lock()
		v, ok := s.vars[key]
		s.mu.Unlock()
		if ok {
			return vm.ToValue(v)
		}
		if v, ok := s.KV.Get("v_" + s.Source.BookSourceURL + "_" + key); ok {
			return vm.ToValue(v)
		}
		return vm.ToValue("")
	})
	_ = obj.Set("put", func(k string, v any) string {
		str := fmt.Sprint(v)
		s.mu.Lock()
		s.vars[k] = str
		s.mu.Unlock()
		rc := pvm.rc
		if rc != nil && rc.Chapter != nil {
			if rc.Chapter.Variable == nil {
				rc.Chapter.Variable = make(map[string]string)
			}
			rc.Chapter.Variable[k] = str
		} else if rc != nil && rc.Book != nil {
			if rc.Book.Variable == nil {
				rc.Book.Variable = make(map[string]string)
			}
			rc.Book.Variable[k] = str
		}
		return str
	})
	_ = obj.Set("setContent", func(content any, base ...string) {
		pvm.currentContent = content
		if pvm.rc != nil {
			pvm.rc.Content = content
			if len(base) > 0 && base[0] != "" {
				pvm.rc.BaseURL = base[0]
			}
		}
	})
	_ = obj.Set("getString", func(rule string, isURL ...bool) string {
		ctx := pvm.rc
		if ctx == nil {
			ctx = NewRuleContext(s, pvm.currentContent, s.Source.BookSourceURL, nil, nil)
		} else {
			ctx = ctx.CloneWithContent(pvm.currentContent)
		}
		return ctx.GetString(rule, len(isURL) > 0 && isURL[0])
	})
	_ = obj.Set("getStringList", func(rule string, isURL ...bool) []string {
		ctx := pvm.rc
		if ctx == nil {
			ctx = NewRuleContext(s, pvm.currentContent, s.Source.BookSourceURL, nil, nil)
		} else {
			ctx = ctx.CloneWithContent(pvm.currentContent)
		}
		return ctx.GetStringList(rule, len(isURL) > 0 && isURL[0])
	})
	_ = obj.Set("getElements", func(rule string) []any {
		ctx := pvm.rc
		if ctx == nil {
			ctx = NewRuleContext(s, pvm.currentContent, s.Source.BookSourceURL, nil, nil)
		} else {
			ctx = ctx.CloneWithContent(pvm.currentContent)
		}
		return ctx.GetElements(rule)
	})
	_ = obj.Set("base64Encode", func(str string) string { return base64.StdEncoding.EncodeToString([]byte(str)) })
	_ = obj.Set("base64Decode", func(str string) string {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(str))
		if err != nil {
			dec, _ = base64.RawStdEncoding.DecodeString(strings.TrimSpace(str))
		}
		return string(dec)
	})
	_ = obj.Set("base64DecodeToByteArray", func(str string) goja.Value {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(str))
		if err != nil {
			dec, _ = base64.RawStdEncoding.DecodeString(strings.TrimSpace(str))
		}
		return bytesToJSUint8Array(vm, dec)
	})
	_ = obj.Set("hexEncodeToString", func(str string) string { return hex.EncodeToString([]byte(str)) })
	_ = obj.Set("hexDecodeToString", func(h string) string { b, _ := hex.DecodeString(strings.TrimSpace(h)); return string(b) })
	_ = obj.Set("md5Encode", func(str string) string { sum := md5.Sum([]byte(str)); return hex.EncodeToString(sum[:]) })
	_ = obj.Set("md5Encode16", func(str string) string { sum := md5.Sum([]byte(str)); return hex.EncodeToString(sum[:])[8:24] })
	_ = obj.Set("sha256Encode", func(str string) string { sum := sha256.Sum256([]byte(str)); return hex.EncodeToString(sum[:]) })
	_ = obj.Set("HMacHex", func(data, alg, key string) string {
		return hex.EncodeToString(computeHMAC([]byte(data), alg, []byte(key)))
	})
	_ = obj.Set("HMacBase64", func(data, alg, key string) string {
		return base64.StdEncoding.EncodeToString(computeHMAC([]byte(data), alg, []byte(key)))
	})
	_ = obj.Set("createSymmetricCrypto", func(transformation string, key any, iv ...any) *goja.Object {
		var ivArg any
		if len(iv) > 0 {
			ivArg = iv[0]
		}
		return buildSymmetricCryptoJS(vm, transformation, toBytes(key), toBytes(ivArg))
	})
	_ = obj.Set("encodeURI", func(str string, enc ...string) string {
		cs := "utf-8"
		if len(enc) > 0 && enc[0] != "" {
			cs = enc[0]
		}
		return encodeURIComponentWithCharset(str, cs)
	})
	_ = obj.Set("decodeURI", func(str string) string {
		if u, err := url.QueryUnescape(str); err == nil {
			return u
		}
		return str
	})
	_ = obj.Set("timeFormat", func(ts int64) string {
		if ts > 1e12 {
			return time.UnixMilli(ts).Format("2006-01-02 15:04:05")
		}
		return time.Unix(ts, 0).Format("2006-01-02 15:04:05")
	})
	_ = obj.Set("randomUUID", func() string {
		var b [16]byte
		_, _ = rand.Read(b[:])
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	})
	_ = obj.Set("androidId", func() string {
		if s.DeviceID != "" {
			return s.DeviceID
		}
		return randomHex8()
	})
	_ = obj.Set("deviceID", func() string { return s.DeviceID })
	_ = obj.Set("getWebViewUA", func() string { return DefaultUserAgent })
	_ = obj.Set("t2s", func(str string) string { return str })
	_ = obj.Set("s2t", func(str string) string { return str })
	_ = obj.Set("toURL", func(raw string, base ...string) map[string]any {
		b := s.Source.BookSourceURL
		if len(base) > 0 && base[0] != "" {
			b = base[0]
		}
		abs := resolveAbsoluteURL(raw, b)
		u, _ := url.Parse(abs)
		if u == nil {
			u = &url.URL{}
		}
		return map[string]any{
			"href": abs, "protocol": u.Scheme, "host": u.Host,
			"hostname": u.Hostname(), "pathname": u.Path, "search": u.RawQuery,
			"toString": func() string { return abs },
		}
	})
	_ = obj.Set("singleFlight", func(_ string, fn goja.Callable) goja.Value {
		if fn == nil {
			return goja.Undefined()
		}
		res, _ := fn(goja.Undefined())
		return res
	})
	_ = obj.Set("lock", func(_ string, fn goja.Callable) goja.Value {
		if fn == nil {
			return goja.Undefined()
		}
		res, _ := fn(goja.Undefined())
		return res
	})
	_ = obj.Set("tick", func(name string) int {
		s.mu.Lock()
		cur := s.tickCounters[name]
		s.tickCounters[name] = cur + 1
		s.mu.Unlock()
		return cur
	})
	_ = obj.Set("log", func(v any) any { s.Log(toString(v)); return v })
	_ = obj.Set("logType", func(v any) { s.Log(fmt.Sprintf("%T", v)) })
	_ = obj.Set("toast", func(v any) { s.AddToast(toString(v)) })
	_ = obj.Set("longToast", func(v any) { s.AddToast(toString(v)) })
	_ = obj.Set("replaceFont", func(str string) string { return str })
	_ = obj.Set("startBrowserAwait", func(call goja.FunctionCall) goja.Value {
		rawURL := ""
		title := ""
		if len(call.Arguments) >= 1 && !goja.IsUndefined(call.Arguments[0]) && !goja.IsNull(call.Arguments[0]) {
			rawURL = call.Arguments[0].String()
		}
		if len(call.Arguments) >= 2 && !goja.IsUndefined(call.Arguments[1]) && !goja.IsNull(call.Arguments[1]) {
			title = call.Arguments[1].String()
		}
		return s.invokeBrowser(vm, rawURL, title, true)
	})
	_ = obj.Set("startBrowser", func(call goja.FunctionCall) goja.Value {
		rawURL := ""
		title := ""
		if len(call.Arguments) >= 1 && !goja.IsUndefined(call.Arguments[0]) && !goja.IsNull(call.Arguments[0]) {
			rawURL = call.Arguments[0].String()
		}
		if len(call.Arguments) >= 2 && !goja.IsUndefined(call.Arguments[1]) && !goja.IsNull(call.Arguments[1]) {
			title = call.Arguments[1].String()
		}
		return s.invokeBrowser(vm, rawURL, title, false)
	})
	_ = obj.Set("showBrowser", func(call goja.FunctionCall) goja.Value {
		rawURL := ""
		if len(call.Arguments) >= 1 && !goja.IsUndefined(call.Arguments[0]) && !goja.IsNull(call.Arguments[0]) {
			rawURL = call.Arguments[0].String()
		}
		return s.invokeBrowser(vm, rawURL, "浏览器视图", false)
	})
	_ = obj.Set("refreshExplore", func() {
		s.RefreshExplore = true
		s.Log("已请求刷新发现分类缓存")
	})
	_ = obj.Set("searchBook", func(key string) {
		s.Log("searchBook(" + key + ")")
	})
	_ = obj.Set("open", func(args ...any) {
		s.Log("open(" + fmt.Sprint(args...) + ")")
	})
	_ = obj.Set("lang", javaLangObj)
	_ = obj.Set("util", javaUtilObj)
	return obj
}

func (s *JSSession) buildSourceObject(vm *goja.Runtime) *goja.Object {
	obj := vm.NewObject()
	key := s.Source.BookSourceURL
	_ = obj.Set("bookSourceUrl", key)
	_ = obj.Set("bookSourceName", s.Source.BookSourceName)
	_ = obj.Set("getKey", func() string { return key })
	_ = obj.Set("getTag", func() string { return s.Source.BookSourceName })
	_ = obj.Set("getHeaderMap", func() map[string]string { return s.SourceHeaderMap() })
	_ = obj.Set("getVariable", func() string { v, _ := s.KV.Get("sourceVariable_" + key); return v })
	_ = obj.Set("setVariable", func(v any) {
		if v == nil {
			s.KV.Delete("sourceVariable_" + key)
		} else {
			s.KV.Put("sourceVariable_"+key, fmt.Sprint(v), 0)
		}
	})
	_ = obj.Set("putVariable", func(v any) {
		if v == nil {
			s.KV.Delete("sourceVariable_" + key)
		} else {
			s.KV.Put("sourceVariable_"+key, fmt.Sprint(v), 0)
		}
	})
	_ = obj.Set("get", func(k string) string { v, _ := s.KV.Get("v_" + key + "_" + k); return v })
	_ = obj.Set("put", func(k string, v any) string { str := fmt.Sprint(v); s.KV.Put("v_"+key+"_"+k, str, 0); return str })
	_ = obj.Set("getLoginInfo", func() string { v, _ := s.KV.Get("userInfo_" + key); return v })
	_ = obj.Set("getLoginInfoMap", func() *goja.Object {
		raw, ok := s.KV.Get("userInfo_" + key)
		if !ok || strings.TrimSpace(raw) == "" {
			return nil
		}
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) != nil {
			return nil
		}
		o := vm.NewObject()
		for k, v := range m {
			_ = o.Set(k, v)
		}
		_ = o.Set("get", func(k string) string {
			if val, exists := m[k]; exists && val != nil {
				return fmt.Sprint(val)
			}
			return ""
		})
		return o
	})
	_ = obj.Set("putLoginInfo", func(info string) bool { s.KV.Put("userInfo_"+key, info, 0); return true })
	_ = obj.Set("removeLoginInfo", func() { s.KV.Delete("userInfo_" + key) })
	_ = obj.Set("getLoginHeader", func() string { v, _ := s.KV.Get("loginHeader_" + key); return v })
	_ = obj.Set("getLoginHeaderMap", func() map[string]string { return s.LoginHeaderMap() })
	_ = obj.Set("putLoginHeader", func(h string) { s.KV.Put("loginHeader_"+key, h, 0) })
	_ = obj.Set("removeLoginHeader", func() { s.KV.Delete("loginHeader_" + key) })
	return obj
}

func (s *JSSession) buildCookieObject(vm *goja.Runtime) *goja.Object {
	obj := vm.NewObject()
	_ = obj.Set("getCookie", func(u string) string { return s.CookieJar.GetCookie(u) })
	_ = obj.Set("setCookie", func(u, ck string) { s.CookieJar.SetCookie(u, ck) })
	_ = obj.Set("removeCookie", func(u string) { s.CookieJar.RemoveCookie(u) })
	_ = obj.Set("getKey", func(u, k string) string { return s.CookieJar.GetKey(u, k) })
	_ = obj.Set("mergeCookies", func(a, b string) string {
		m := parseCookieMap(a)
		for k, v := range parseCookieMap(b) {
			m[k] = v
		}
		return formatCookieMap(m)
	})
	return obj
}

func (s *JSSession) buildCacheObject(vm *goja.Runtime) *goja.Object {
	obj := vm.NewObject()
	_ = obj.Set("get", func(k string) any {
		if v, ok := s.KV.Get(k); ok {
			return v
		}
		return nil
	})
	_ = obj.Set("put", func(k string, v any, saveSec ...int64) {
		var sec int64
		if len(saveSec) > 0 {
			sec = saveSec[0]
		}
		s.KV.Put(k, fmt.Sprint(v), sec)
	})
	_ = obj.Set("delete", func(k string) { s.KV.Delete(k) })
	_ = obj.Set("getFile", func(k string) any {
		if v, ok := s.KV.Get("file_" + k); ok {
			return v
		}
		return nil
	})
	_ = obj.Set("putFile", func(k string, v any, saveSec ...int64) {
		var sec int64
		if len(saveSec) > 0 {
			sec = saveSec[0]
		}
		s.KV.Put("file_"+k, fmt.Sprint(v), sec)
	})
	_ = obj.Set("getFromMemory", func(k string) any { return s.KV.GetMemory(k) })
	_ = obj.Set("putMemory", func(k string, v any) { s.KV.PutMemory(k, v) })
	_ = obj.Set("deleteMemory", func(k string) { s.KV.DeleteMemory(k) })
	return obj
}

func wrapSelectionJS(vm *goja.Runtime, sel *goquery.Selection) *goja.Object {
	obj := vm.NewObject()
	_ = obj.Set("select", func(q string) *goja.Object { return wrapSelectionJS(vm, sel.Find(q)) })
	_ = obj.Set("text", func() string { return normalizeWhitespace(sel.Text()) })
	_ = obj.Set("html", func() string { h, _ := sel.Html(); return h })
	_ = obj.Set("outerHtml", func() string { h, _ := goquery.OuterHtml(sel); return h })
	_ = obj.Set("attr", func(k string) string { v, _ := sel.Attr(k); return v })
	_ = obj.Set("size", func() int { return sel.Length() })
	_ = obj.Set("first", func() *goja.Object { return wrapSelectionJS(vm, sel.First()) })
	_ = obj.Set("last", func() *goja.Object { return wrapSelectionJS(vm, sel.Last()) })
	_ = obj.Set("get", func(i int) *goja.Object { return wrapSelectionJS(vm, sel.Eq(i)) })
	_ = obj.Set("toArray", func() []*goja.Object {
		out := make([]*goja.Object, 0, sel.Length())
		sel.Each(func(_ int, s *goquery.Selection) { out = append(out, wrapSelectionJS(vm, s)) })
		return out
	})
	return obj
}

func buildJsoupObject(vm *goja.Runtime) *goja.Object {
	obj := vm.NewObject()
	_ = obj.Set("parse", func(raw string) *goja.Object {
		doc, err := goquery.NewDocumentFromReader(bytes.NewBufferString(wrapHTMLFragment(raw)))
		if err != nil {
			return wrapSelectionJS(vm, &goquery.Selection{})
		}
		return wrapSelectionJS(vm, doc.Selection)
	})
	return obj
}

func (s *JSSession) buildPackagesObject(vm *goja.Runtime) (*goja.Object, *goja.Object, *goja.Object) {
	javaLang := vm.NewObject()
	javaStringCtor := func(call goja.ConstructorCall) *goja.Object {
		var strVal string
		if len(call.Arguments) >= 1 && !goja.IsUndefined(call.Arguments[0]) && !goja.IsNull(call.Arguments[0]) {
			charset := ""
			if len(call.Arguments) >= 2 && !goja.IsUndefined(call.Arguments[1]) && !goja.IsNull(call.Arguments[1]) {
				charset = call.Arguments[1].String()
			}
			if raw, ok := extractLiveByteSlice(vm, call.Arguments[0]); ok {
				strVal = DecodeResponseBody(raw, "", charset)
			} else if _, isArr := call.Arguments[0].Export().([]any); isArr {
				strVal = DecodeResponseBody(jsValToBytes(vm, call.Arguments[0]), "", charset)
			} else {
				strVal = call.Arguments[0].String()
			}
		}
		inst := vm.NewObject()
		_ = inst.Set("toString", func() string { return strVal })
		_ = inst.Set("valueOf", func() string { return strVal })
		_ = inst.Set("length", func() int { return len([]rune(strVal)) })
		_ = inst.Set("getBytes", func(enc ...string) goja.Value {
			return bytesToJSUint8Array(vm, []byte(strVal))
		})
		return inst
	}
	_ = javaLang.Set("String", javaStringCtor)

	javaSystem := vm.NewObject()
	_ = javaSystem.Set("currentTimeMillis", func() int64 { return time.Now().UnixMilli() })
	_ = javaSystem.Set("arraycopy", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 5 {
			return goja.Undefined()
		}
		srcBytes := jsValToBytes(vm, call.Arguments[0])
		srcPos := int(call.Arguments[1].ToInteger())
		dstVal := call.Arguments[2]
		dstPos := int(call.Arguments[3].ToInteger())
		length := int(call.Arguments[4].ToInteger())
		if srcPos < 0 || dstPos < 0 || length <= 0 || srcPos >= len(srcBytes) {
			return goja.Undefined()
		}
		if srcPos+length > len(srcBytes) {
			length = len(srcBytes) - srcPos
		}
		if dstLive, ok := extractLiveByteSlice(vm, dstVal); ok {
			if dstPos < len(dstLive) {
				copy(dstLive[dstPos:], srcBytes[srcPos:srcPos+length])
			}
			return goja.Undefined()
		}
		if dstObj := dstVal.ToObject(vm); dstObj != nil {
			for i := 0; i < length; i++ {
				_ = dstObj.Set(strconv.Itoa(dstPos+i), int(srcBytes[srcPos+i]))
			}
		}
		return goja.Undefined()
	})
	_ = javaLang.Set("System", javaSystem)

	javaThread := vm.NewObject()
	_ = javaThread.Set("sleep", func(ms int64) {
		if ms <= 0 {
			return
		}
		if ms > 10000 {
			ms = 10000
		}
		t := time.NewTimer(time.Duration(ms) * time.Millisecond)
		defer t.Stop()
		select {
		case <-t.C:
		case <-s.Ctx.Done():
		}
	})
	_ = javaLang.Set("Thread", javaThread)

	javaUtil := vm.NewObject()
	javaArrays := vm.NewObject()
	_ = javaArrays.Set("copyOf", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 2 {
			return bytesToJSUint8Array(vm, nil)
		}
		src := jsValToBytes(vm, call.Arguments[0])
		newLen := int(call.Arguments[1].ToInteger())
		if newLen < 0 {
			newLen = 0
		}
		out := make([]byte, newLen)
		copy(out, src)
		return bytesToJSUint8Array(vm, out)
	})
	_ = javaArrays.Set("copyOfRange", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 3 {
			return bytesToJSUint8Array(vm, nil)
		}
		src := jsValToBytes(vm, call.Arguments[0])
		from := int(call.Arguments[1].ToInteger())
		to := int(call.Arguments[2].ToInteger())
		if from < 0 {
			from = 0
		}
		if to < from {
			to = from
		}
		out := make([]byte, to-from)
		if from < len(src) {
			copy(out, src[from:])
		}
		return bytesToJSUint8Array(vm, out)
	})
	_ = javaUtil.Set("Arrays", javaArrays)
	_ = javaUtil.Set("Base64", map[string]any{
		"getEncoder": func() map[string]any {
			return map[string]any{
				"encodeToString": func(v goja.Value) string {
					return base64.StdEncoding.EncodeToString(jsValToBytes(vm, v))
				},
			}
		},
		"getDecoder": func() map[string]any {
			return map[string]any{
				"decode": func(str string) goja.Value {
					b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(str))
					return bytesToJSUint8Array(vm, b)
				},
			}
		},
	})

	javaNet := map[string]any{
		"URLEncoder": map[string]any{
			"encode": func(str string, enc ...string) string {
				cs := "utf-8"
				if len(enc) > 0 && enc[0] != "" {
					cs = enc[0]
				}
				return encodeURIComponentWithCharset(str, cs)
			},
		},
		"URLDecoder": map[string]any{
			"decode": func(str string) string {
				if u, err := url.QueryUnescape(str); err == nil {
					return u
				}
				return str
			},
		},
	}

	javaPkg := vm.NewObject()
	_ = javaPkg.Set("lang", javaLang)
	_ = javaPkg.Set("util", javaUtil)
	_ = javaPkg.Set("net", javaNet)

	javaxPkg := vm.NewObject()
	_ = javaxPkg.Set("crypto", buildJavaxCryptoPackage(vm))

	obj := vm.NewObject()
	_ = obj.Set("org", map[string]any{"jsoup": map[string]any{"Jsoup": buildJsoupObject(vm)}})
	_ = obj.Set("java", javaPkg)
	_ = obj.Set("javax", javaxPkg)
	return obj, javaLang, javaUtil
}

var jsBoolTrueRe = regexp.MustCompile(`^(?i:1|true|yes|on)$`)

func isLegadoTruthy(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" || strings.EqualFold(s, "false") || strings.EqualFold(s, "null") || strings.EqualFold(s, "undefined") {
		return false
	}
	return jsBoolTrueRe.MatchString(s) || true
}

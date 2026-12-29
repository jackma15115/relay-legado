package admin

import (
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jackma15115/relay-legado/internal/config"
	"github.com/jackma15115/relay-legado/internal/legado"
	"github.com/jackma15115/relay-legado/internal/netx"
	"github.com/jackma15115/relay-legado/internal/runner"
	"github.com/jackma15115/relay-legado/internal/store"
)

const (
	CookieName = "relay_admin"
	cookieTTL  = 7 * 24 * time.Hour
)

//go:embed assets/login.html
var loginHTMLTemplate string

//go:embed assets/panel.html
var panelHTML string

// Handler 负责 /admin/* 管理页面与 /admin/api/* 管理接口。
// 管理端点永不输出跨站 CORS 响应头，且所有写操作均强制同源 CSRF 校验。
type Handler struct {
	cfg          *config.Config
	store        *store.Store
	stats        *store.Stats
	runner       *runner.Runner
	interactions *interactionStore
}

func New(cfg *config.Config, st *store.Store, stats *store.Stats, r *runner.Runner) *Handler {
	return &Handler{
		cfg:          cfg,
		store:        st,
		stats:        stats,
		runner:       r,
		interactions: newInteractionStore(),
	}
}

func (h *Handler) signSession(ts int64) string {
	mac := hmac.New(sha256.New, []byte(h.cfg.AdminToken))
	mac.Write([]byte("relay-admin:" + strconv.FormatInt(ts, 10)))
	return fmt.Sprintf("%d.%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

func (h *Handler) verifySession(val string) bool {
	if strings.TrimSpace(h.cfg.AdminToken) == "" || val == "" {
		return false
	}
	parts := strings.SplitN(val, ".", 2)
	if len(parts) != 2 {
		return false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	now := time.Now().Unix()
	if now-ts > int64(cookieTTL.Seconds()) || ts-now > 300 {
		return false
	}
	expected := h.signSession(ts)
	return config.SubtleEqual(val, expected)
}

func (h *Handler) IsAuthed(r *http.Request) bool {
	if strings.TrimSpace(h.cfg.AdminToken) == "" {
		return false
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if config.SubtleEqual(tok, h.cfg.AdminToken) {
			return true
		}
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Admin-Token")); tok != "" {
		if config.SubtleEqual(tok, h.cfg.AdminToken) {
			return true
		}
	}
	if c, err := r.Cookie(CookieName); err == nil && c != nil {
		return h.verifySession(c.Value)
	}
	return false
}

func isSameOrigin(r *http.Request) bool {
	reqHost := strings.ToLower(strings.TrimSpace(r.Host))
	if reqHost == "" {
		return false
	}
	check := func(raw string) bool {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return false
		}
		return strings.EqualFold(u.Host, reqHost)
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		return check(origin)
	}
	if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
		return check(referer)
	}
	// 非浏览器脚本直调管理接口（携 Bearer/X-Admin-Token）允许无 Origin/Referer；
	// 若使用浏览器 Cookie 鉴权，则要求必须携带同源 Origin 或 Referer。
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" || strings.TrimSpace(r.Header.Get("X-Admin-Token")) != "" {
		return true
	}
	return false
}

func setAdminSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Cache-Control", "no-store")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	setAdminSecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func readJSONBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, config.MaxClientBodyBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > config.MaxClientBodyBytes {
		return errors.New("请求体超过大小限制")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func (h *Handler) resolvePublicBaseURL(r *http.Request) string {
	if h.cfg.PublicURL != "" {
		return strings.TrimRight(h.cfg.PublicURL, "/")
	}
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	return scheme + "://" + host
}

func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}

func sanitizeSettingsView(s config.Settings) map[string]any {
	return map[string]any{
		"deviceId":           s.DeviceID,
		"requireClientAuth":  s.RequireClientAuth,
		"hasClientApiKey":    s.ClientAPIKey != "",
		"clientApiKeyMasked": maskSecret(s.ClientAPIKey),
		"corsOrigins":        s.CORSOrigins,
		"defaultIntervalMs":  s.DefaultIntervalMS,
		"cacheTtl":           s.CacheTTL,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/admin" || p == "/admin/":
		h.handleRoot(w, r)
	case p == "/admin/login" && r.Method == http.MethodPost:
		h.handleLogin(w, r)
	case p == "/admin/logout" && r.Method == http.MethodPost:
		h.handleLogout(w, r)
	case strings.HasPrefix(p, "/admin/api/"):
		h.handleAPI(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "管理路径不存在"})
	}
}

func (h *Handler) renderLoginPage(w http.ResponseWriter, status int, alertMsg string) {
	setAdminSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	alertHTML := ""
	if alertMsg != "" {
		alertHTML = `<div class="alert">` + html.EscapeString(alertMsg) + `</div>`
	}
	inputAttr := ""
	btnAttr := ""
	if strings.TrimSpace(h.cfg.AdminToken) == "" {
		alertHTML = `<div class="alert">服务端尚未配置环境变量 RELAY_ADMIN_TOKEN，管理面板处于锁定状态。请在启动配置中设置 RELAY_ADMIN_TOKEN 后重启。</div>`
		inputAttr = "disabled"
		btnAttr = "disabled"
	}
	body := strings.NewReplacer(
		"{{ALERT}}", alertHTML,
		"{{INPUT_ATTR}}", inputAttr,
		"{{BTN_ATTR}}", btnAttr,
	).Replace(loginHTMLTemplate)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (h *Handler) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "Method Not Allowed"})
		return
	}
	if !h.IsAuthed(r) {
		h.renderLoginPage(w, http.StatusOK, "")
		return
	}
	setAdminSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, panelHTML)
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(h.cfg.AdminToken) == "" {
		h.renderLoginPage(w, http.StatusServiceUnavailable, "服务端未配置 RELAY_ADMIN_TOKEN")
		return
	}
	if r.Header.Get("Origin") != "" || r.Header.Get("Referer") != "" {
		if !isSameOrigin(r) {
			h.renderLoginPage(w, http.StatusForbidden, "拒绝跨站登录提交")
			return
		}
	}
	if err := r.ParseForm(); err != nil {
		h.renderLoginPage(w, http.StatusBadRequest, "表单解析失败")
		return
	}
	tok := strings.TrimSpace(r.FormValue("token"))
	if !config.SubtleEqual(tok, h.cfg.AdminToken) {
		h.stats.Log("admin", "管理面板登录口令错误")
		h.renderLoginPage(w, http.StatusUnauthorized, "管理口令不正确，请重试。")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    h.signSession(time.Now().Unix()),
		Path:     "/admin",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(cookieTTL.Seconds()),
	})
	h.stats.Log("admin", "管理员已登录面板")
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !isSameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "拒绝跨站请求"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/admin",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
}

func (h *Handler) handleAPI(w http.ResponseWriter, r *http.Request) {
	if !h.IsAuthed(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "请先登录管理面板"})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if !isSameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "拒绝跨站写操作（CSRF 防护）"})
			return
		}
	}

	sub := strings.TrimPrefix(r.URL.Path, "/admin/api/")
	switch {
	case sub == "overview" && r.Method == http.MethodGet:
		h.apiOverview(w, r)
	case sub == "sources" && r.Method == http.MethodGet:
		h.apiListSources(w, r)
	case sub == "sources/import" && r.Method == http.MethodPost:
		h.apiImportSources(w, r)
	case strings.HasPrefix(sub, "sources/"):
		h.apiSourceItem(w, r, strings.TrimPrefix(sub, "sources/"))
	case strings.HasPrefix(sub, "interactions/"):
		h.apiInteraction(w, r, strings.TrimPrefix(sub, "interactions/"))
	case sub == "settings" && r.Method == http.MethodGet:
		h.apiGetSettings(w, r)
	case sub == "settings" && (r.Method == http.MethodPatch || r.Method == http.MethodPost):
		h.apiPatchSettings(w, r)
	case sub == "cache/clear" && r.Method == http.MethodPost:
		h.apiClearCache(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "未知管理接口"})
	}
}

func (h *Handler) apiOverview(w http.ResponseWriter, r *http.Request) {
	sources := h.store.ListSources()
	enabled := 0
	for _, s := range sources {
		if s.Enabled {
			enabled++
		}
	}
	respCache := h.store.ResponseCache.Stats()
	kindsCache := h.store.ExploreKindsCache.Stats()
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	heapAllocMB := float64(int(float64(memStats.HeapAlloc)/(1024*1024)*10+0.5)) / 10
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"stats":               h.stats.Snapshot(),
		"settings":            sanitizeSettingsView(h.cfg.Snapshot()),
		"sourcesCount":        len(sources),
		"enabledCount":        enabled,
		"publicBaseUrl":       h.resolvePublicBaseURL(r),
		"adminProtected":      strings.TrimSpace(h.cfg.AdminToken) != "",
		"allowPrivateNets":    h.cfg.AllowPrivateNets,
		"allowedPrivateHosts": h.cfg.AllowedPrivateHosts,
		"events":              h.stats.Events(),
		"cacheSizes": map[string]any{
			"response":     respCache.Entries,
			"exploreKinds": kindsCache.Entries,
			"diskBytes":    respCache.DiskBytes + kindsCache.DiskBytes,
			"diskMaxBytes": respCache.DiskMaxBytes + kindsCache.DiskMaxBytes,
			"memBytes":     respCache.MemBytes + kindsCache.MemBytes,
			"memMaxBytes":  respCache.MemMaxBytes + kindsCache.MemMaxBytes,
			"heapAllocMB":  heapAllocMB,
			"memLimitMB":   h.cfg.MemLimitMB,
		},
	})
}

func (h *Handler) formatManagedSource(m store.ManagedSource) map[string]any {
	src := m.Source
	authOwnerName := ""
	if m.AuthSourceID != nil && strings.TrimSpace(*m.AuthSourceID) != "" {
		if owner, ok := h.store.GetSource(strings.TrimSpace(*m.AuthSourceID)); ok {
			authOwnerName = owner.PublicName()
		}
	}
	sourceHasExplore := strings.TrimSpace(src.ExploreURL) != "" || src.IsJSBookSource()
	exploreOn := m.ExploreEnabled()
	return map[string]any{
		"id":               m.ID,
		"enabled":          m.Enabled,
		"enabledExplore":   exploreOn,
		"sourceHasExplore": sourceHasExplore,
		"displayName":      m.DisplayName,
		"displayGroup":     m.DisplayGroup,
		"displayType":      m.DisplayType,
		"authSourceId":     m.AuthSourceID,
		"authSourceName":   authOwnerName,
		"publicName":       m.PublicName(),
		"publicGroup":      m.PublicGroup(),
		"publicType":       m.PublicType(),
		"minIntervalMs":    m.MinIntervalMS,
		"deviceId":         m.DeviceID,
		"createdAt":        m.CreatedAt,
		"updatedAt":        m.UpdatedAt,
		"bookSourceName":   src.BookSourceName,
		"bookSourceUrl":    src.BookSourceURL,
		"bookSourceGroup":  src.BookSourceGroup,
		"bookSourceType":   src.BookSourceType,
		"hasSearch":        strings.TrimSpace(src.SearchURL) != "" || src.IsJSBookSource(),
		"hasExplore":       exploreOn && sourceHasExplore,
		"isJsSource":       src.IsJSBookSource(),
		"hasLoginUi":       strings.TrimSpace(src.LoginUI) != "",
		"hasLoginUrl":      strings.TrimSpace(src.LoginURL) != "",
		"loginUi":          legado.ParseLoginUI(src.LoginUI),
		"state":            h.store.SummarizeSourceState(m.ID, src.BookSourceURL),
		"source":           src,
	}
}

func (h *Handler) apiListSources(w http.ResponseWriter, _ *http.Request) {
	list := h.store.ListSources()
	items := make([]map[string]any, 0, len(list))
	for _, m := range list {
		items = append(items, h.formatManagedSource(m))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sources": items})
}

func (h *Handler) apiImportSources(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text      string `json:"text"`
		URL       string `json:"url"`
		Overwrite *bool  `json:"overwrite"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	overwrite := true
	if body.Overwrite != nil {
		overwrite = *body.Overwrite
	}

	policy := h.runner.SSRFPolicy()
	var incoming []legado.BookSource
	var fetchURLs []string

	if rawURL := strings.TrimSpace(body.URL); rawURL != "" {
		fetchURLs = append(fetchURLs, rawURL)
	}
	if rawText := strings.TrimSpace(body.Text); rawText != "" {
		parsed, err := legado.ParseBookSourceText(rawText)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		incoming = append(incoming, parsed.Sources...)
		fetchURLs = append(fetchURLs, parsed.URLs...)
	}

	if len(fetchURLs) > 10 {
		fetchURLs = fetchURLs[:10]
	}
	for _, u := range fetchURLs {
		resp, err := netx.Fetch(r.Context(), netx.Request{
			URL:             u,
			Method:          http.MethodGet,
			FollowRedirects: true,
		}, policy)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "拉取远程书源失败 (" + u + "): " + err.Error()})
			return
		}
		parsed, err := legado.ParseBookSourceText(string(resp.Body))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "解析远程书源失败 (" + u + "): " + err.Error()})
			return
		}
		incoming = append(incoming, parsed.Sources...)
	}

	if len(incoming) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "未解析到任何有效书源"})
		return
	}

	summary, err := h.store.UpsertSources(incoming, overwrite)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	h.stats.Log("source", fmt.Sprintf("导入书源：新增 %d，更新 %d，跳过 %d", summary.Added, summary.Updated, summary.Skipped))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "summary": summary})
}

func (h *Handler) apiSourceItem(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.SplitN(rest, "/", 2)
	id, err := url.PathUnescape(parts[0])
	if err != nil || strings.TrimSpace(id) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "无效的书源 ID"})
		return
	}
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}

	managed, ok := h.store.GetSource(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "书源不存在"})
		return
	}

	switch {
	case action == "" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "source": h.formatManagedSource(managed)})

	case action == "" && (r.Method == http.MethodPatch || r.Method == http.MethodPut):
		var patch struct {
			Enabled           *bool              `json:"enabled"`
			EnabledExplore    *bool              `json:"enabledExplore"`
			DisplayName       *string            `json:"displayName"`
			ClearDisplayName  bool               `json:"clearDisplayName"`
			DisplayGroup      *string            `json:"displayGroup"`
			ClearDisplayGroup bool               `json:"clearDisplayGroup"`
			DisplayType       *int               `json:"displayType"`
			ClearDisplayType  bool               `json:"clearDisplayType"`
			AuthSourceID      *string            `json:"authSourceId"`
			ClearAuthSource   bool               `json:"clearAuthSource"`
			MinIntervalMS     *int64             `json:"minIntervalMs"`
			ClearInterval     bool               `json:"clearInterval"`
			DeviceID          *string            `json:"deviceId"`
			ClearDevice       bool               `json:"clearDevice"`
			Source            *legado.BookSource `json:"source"`
		}
		if err := readJSONBody(r, &patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		updated, found, err := h.store.UpdateSourceMeta(id, store.SourceMetaPatch{
			Enabled:           patch.Enabled,
			EnabledExplore:    patch.EnabledExplore,
			DisplayName:       patch.DisplayName,
			ClearDisplayName:  patch.ClearDisplayName,
			DisplayGroup:      patch.DisplayGroup,
			ClearDisplayGroup: patch.ClearDisplayGroup,
			DisplayType:       patch.DisplayType,
			ClearDisplayType:  patch.ClearDisplayType,
			AuthSourceID:      patch.AuthSourceID,
			ClearAuthSource:   patch.ClearAuthSource,
			MinIntervalMS:     patch.MinIntervalMS,
			ClearInterval:     patch.ClearInterval,
			DeviceID:          patch.DeviceID,
			ClearDevice:       patch.ClearDevice,
			RawSource:         patch.Source,
		})
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "书源不存在"})
			return
		}
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrInvalidSourceConfig) {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		h.stats.Log("source", "更新书源配置: "+updated.PublicName())
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "source": h.formatManagedSource(updated)})

	case action == "clone" && r.Method == http.MethodPost:
		var body struct {
			DisplayName    string `json:"displayName"`
			DisplayGroup   string `json:"displayGroup"`
			DisplayType    *int   `json:"displayType"`
			ShareAuth      *bool  `json:"shareAuth"`
			CopyState      *bool  `json:"copyState"`
			Enabled        *bool  `json:"enabled"`
			EnabledExplore *bool  `json:"enabledExplore"`
		}
		if err := readJSONBody(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		shareAuth := false
		copyState := false
		switch {
		case body.ShareAuth != nil:
			shareAuth = *body.ShareAuth
			if !shareAuth && body.CopyState != nil {
				copyState = *body.CopyState
			}
		case body.CopyState != nil:
			copyState = *body.CopyState
		default:
			shareAuth = true
		}
		cloned, found, err := h.store.CloneSource(id, store.CloneSourceOptions{
			DisplayName:    body.DisplayName,
			DisplayGroup:   body.DisplayGroup,
			DisplayType:    body.DisplayType,
			ShareAuth:      shareAuth,
			CopyState:      copyState,
			Enabled:        body.Enabled,
			EnabledExplore: body.EnabledExplore,
		})
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "书源不存在"})
			return
		}
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrInvalidSourceConfig) {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		h.stats.Log("source", fmt.Sprintf("克隆书源实例: %s -> %s (%s)", managed.PublicName(), cloned.PublicName(), cloned.ID))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "source": h.formatManagedSource(cloned)})

	case action == "" && r.Method == http.MethodDelete:
		_, err := h.store.DeleteSource(id)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		h.stats.Log("source", "删除书源: "+managed.Source.BookSourceName)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case action == "state" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    true,
			"state": h.store.SummarizeSourceState(managed.ID, managed.Source.BookSourceURL),
		})

	case action == "state" && (r.Method == http.MethodPatch || r.Method == http.MethodPost):
		var patch store.ManualStatePatch
		if err := readJSONBody(r, &patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		st, err := h.store.PatchSourceManualState(managed.ID, managed.Source.BookSourceURL, patch)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		h.stats.Log("auth", "更新书源手动状态: "+managed.Source.BookSourceName)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": st})

	case action == "login" && r.Method == http.MethodPost:
		var payload legado.LoginActionPayload
		if err := readJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		h.startInteractiveLoginAction(w, r, managed, payload)

	case action == "debug" && r.Method == http.MethodPost:
		var body struct {
			Key string `json:"key"`
		}
		if err := readJSONBody(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		key := strings.TrimSpace(body.Key)
		if key == "" {
			key = "凡人"
		}
		debugTimeout := h.cfg.ExecTimeout * 2
		if debugTimeout < 90*time.Second {
			debugTimeout = 90 * time.Second
		}
		res, err := runner.RunTaskWithOptions(r.Context(), h.runner, managed, runner.TaskOptions{
			ContextTimeout: debugTimeout,
		}, func(session *legado.JSSession) (*legado.ExecutionResult[legado.DebugOutcome], error) {
			return legado.ExecDebugSource(session, key), nil
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		h.stats.Log("debug", fmt.Sprintf("联调书源 %s (%s): ok=%v", managed.Source.BookSourceName, key, res.Data.OK))
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    res.Data.OK,
			"error": res.Data.Error,
			"logs":  res.Logs,
			"state": h.store.SummarizeSourceState(managed.ID, managed.Source.BookSourceURL),
		})

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "未知书源操作"})
	}
}

func (h *Handler) apiGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"settings":            sanitizeSettingsView(h.cfg.Snapshot()),
		"publicBaseUrl":       h.resolvePublicBaseURL(r),
		"allowPrivateNets":    h.cfg.AllowPrivateNets,
		"allowedPrivateHosts": h.cfg.AllowedPrivateHosts,
	})
}

func (h *Handler) apiPatchSettings(w http.ResponseWriter, r *http.Request) {
	var patch config.SettingsPatch
	if err := readJSONBody(r, &patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	next, generatedKey, err := h.cfg.Apply(patch)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, config.ErrInvalidConfig) {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	h.stats.Log("config", "运行设置已更新")
	resp := map[string]any{
		"ok":       true,
		"settings": sanitizeSettingsView(next),
	}
	if generatedKey != "" {
		resp["generatedClientApiKey"] = generatedKey
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) apiClearCache(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SourceID string `json:"sourceId"`
	}
	_ = readJSONBody(r, &body)
	if id := strings.TrimSpace(body.SourceID); id != "" {
		h.store.InvalidateSourceCaches(id)
		h.stats.Log("cache", "清空单源缓存: "+id)
	} else {
		h.store.ResponseCache.Clear()
		h.store.ExploreKindsCache.Clear()
		h.stats.Log("cache", "清空全部响应缓存")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

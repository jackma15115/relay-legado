package tests

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"

	"github.com/jackma15115/relay-legado/internal/admin"
	"github.com/jackma15115/relay-legado/internal/api"
	"github.com/jackma15115/relay-legado/internal/config"
	"github.com/jackma15115/relay-legado/internal/legado"
	"github.com/jackma15115/relay-legado/internal/netx"
)

func toGBK(t *testing.T, s string) []byte {
	t.Helper()
	b, _, err := transform.Bytes(simplifiedchinese.GBK.NewEncoder(), []byte(s))
	if err != nil {
		t.Fatalf("gbk encode failed: %v", err)
	}
	return b
}

func encryptAESCBCBase64(t *testing.T, plaintext, key, iv string) string {
	t.Helper()
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		t.Fatalf("aes cipher: %v", err)
	}
	raw := []byte(plaintext)
	padLen := aes.BlockSize - (len(raw) % aes.BlockSize)
	padded := append(raw, bytes.Repeat([]byte{byte(padLen)}, padLen)...)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, []byte(iv)).CryptBlocks(out, padded)
	return base64.StdEncoding.EncodeToString(out)
}

func newTestRelayServer(t *testing.T, dataDir string, execTimeout time.Duration) (*httptest.Server, *api.Server) {
	t.Helper()
	allowPriv := true
	zero := int64(0)
	if execTimeout <= 0 {
		execTimeout = 10 * time.Second
	}
	cfg := config.Load(&config.Options{
		DataDir:           dataDir,
		AdminToken:        "test-admin-secret-token",
		CORSOrigins:       `https://reader.example.com, /^https:\/\/preview-[a-z0-9]+\.pages\.dev$/`,
		AllowPrivateNets:  &allowPriv,
		DefaultIntervalMS: &zero,
		ExecTimeout:       execTimeout,
	})
	srv := api.NewServer(cfg)
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts, srv
}

func adminLoginCookie(t *testing.T, baseURL, token string) *http.Cookie {
	t.Helper()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	form := url.Values{"token": {token}}
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/admin/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", baseURL)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("admin login request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 on admin login, got %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == admin.CookieName {
			return c
		}
	}
	t.Fatalf("missing %s cookie after login", admin.CookieName)
	return nil
}

func adminJSON(t *testing.T, baseURL string, cookie *http.Cookie, method, path string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, baseURL+path, reader)
	req.Header.Set("Origin", baseURL)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("admin api %s %s failed: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp, out
}

func getJSON(t *testing.T, rawURL string, headers map[string]string) (*http.Response, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s failed: %v", rawURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp, out
}

func TestAdminSecurityAndCORS(t *testing.T) {
	ts, _ := newTestRelayServer(t, t.TempDir(), 0)

	// 1. 未登录访问管理接口应返回 401 且绝无 CORS 头
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/admin/api/overview", nil)
	req.Header.Set("Origin", "https://reader.example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("admin endpoint must NEVER return CORS header, got %q", got)
	}

	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")

	// 2. 跨站 Origin 发起写操作必须被 CSRF 拦截（403）
	csrfReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/admin/api/cache/clear", strings.NewReader(`{}`))
	csrfReq.AddCookie(cookie)
	csrfReq.Header.Set("Origin", "https://evil.example.net")
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	if err != nil {
		t.Fatal(err)
	}
	csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin CSRF, got %d", csrfResp.StatusCode)
	}

	// 3. 公开 API 应正确匹配 RE2 正则 CORS 与拒绝非法源
	preOK, _ := http.NewRequest(http.MethodOptions, ts.URL+"/api/v1/sources", nil)
	preOK.Header.Set("Origin", "https://preview-abc123.pages.dev")
	r1, err := http.DefaultClient.Do(preOK)
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusNoContent || r1.Header.Get("Access-Control-Allow-Origin") != "https://preview-abc123.pages.dev" {
		t.Fatalf("expected RE2 CORS match, status=%d acao=%q", r1.StatusCode, r1.Header.Get("Access-Control-Allow-Origin"))
	}

	preDeny, _ := http.NewRequest(http.MethodOptions, ts.URL+"/api/v1/sources", nil)
	preDeny.Header.Set("Origin", "https://not-allowed.example.com")
	r2, err := http.DefaultClient.Do(preDeny)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed preflight origin, got %d", r2.StatusCode)
	}

	// 4. 提交非法 CORS 正则应返回 400
	badResp, _ := adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/settings", map[string]any{
		"corsOrigins": "/[unclosed/",
	})
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid CORS regex, got %d", badResp.StatusCode)
	}
}

func TestHTMLGBKCookieLoginAndRestartPersistence(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			_ = r.ParseForm()
			if r.FormValue("user") == "alice" && r.FormValue("pass") == "pw123" {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "gbk-session-ok", Path: "/"})
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("OK"))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/search":
			w.Header().Set("Content-Type", "text/html; charset=gbk")
			html := `<html><body><div class="item"><a class="title" href="/book/100">青云志</a><span class="author">测试作者</span></div></body></html>`
			_, _ = w.Write(toGBK(t, html))
		case "/book/100":
			w.Header().Set("Content-Type", "text/html; charset=gbk")
			html := `<html><body><h1>青云志</h1><div class="intro">一部用于验证 GBK 与 Cookie 持久化的样本小说。</div><a class="toc" href="/toc/100">目录</a></body></html>`
			_, _ = w.Write(toGBK(t, html))
		case "/toc/100":
			w.Header().Set("Content-Type", "text/html; charset=gbk")
			html := `<html><body><ul id="list"><li><a href="/ch/1">第一章 初入山门</a></li></ul></body></html>`
			_, _ = w.Write(toGBK(t, html))
		case "/ch/1":
			ck, err := r.Cookie("sid")
			if err != nil || ck.Value != "gbk-session-ok" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte("need login"))
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=gbk")
			html := `<html><body><div id="content"><p>山风拂面，星河万里。</p><p>登录态已成功跨重启复用。</p></div></body></html>`
			_, _ = w.Write(toGBK(t, html))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	dataDir := t.TempDir()
	ts1, _ := newTestRelayServer(t, dataDir, 0)
	cookie1 := adminLoginCookie(t, ts1.URL, "test-admin-secret-token")

	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "GBK 站点样本",
		"loginUrl": `@js:
function login() {
  var body = "user=" + result.get("user") + "&pass=" + result.get("pass");
  java.post(source.getKey() + "/login", body, {"Content-Type": "application/x-www-form-urlencoded"});
  java.log("logged in");
}`,
		"searchUrl": upstream.URL + `/search?q={{key}},{"charset":"gbk"}`,
		"ruleSearch": map[string]any{
			"bookList": ".item",
			"name":     ".title@text",
			"author":   ".author@text",
			"bookUrl":  ".title@href",
		},
		"ruleBookInfo": map[string]any{
			"name":   "h1@text",
			"intro":  ".intro@text",
			"tocUrl": ".toc@href",
		},
		"ruleToc": map[string]any{
			"chapterList": "#list li a",
			"chapterName": "@text",
			"chapterUrl":  "@href",
		},
		"ruleContent": map[string]any{
			"content": "#content@html",
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts1.URL, cookie1, http.MethodPost, "/admin/api/sources/import", map[string]any{
		"text": string(rawSrc),
	})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d %v", impResp.StatusCode, impBody)
	}
	summary := impBody["summary"].(map[string]any)
	sourceID := summary["ids"].([]any)[0].(string)

	// 在 ts1 上执行登录脚本，持久化 Cookie 到 source-state/<id>.json
	loginResp, loginBody := adminJSON(t, ts1.URL, cookie1, http.MethodPost, "/admin/api/sources/"+sourceID+"/login", map[string]any{
		"mode": "v1-login",
		"form": map[string]string{"user": "alice", "pass": "pw123"},
	})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("source login failed: %d %v", loginResp.StatusCode, loginBody)
	}
	ts1.Close()

	// 模拟进程重启：用同一 dataDir 启动全新 Relay 实例，不再重新登录，直接全链路联调
	ts2, _ := newTestRelayServer(t, dataDir, 0)
	cookie2 := adminLoginCookie(t, ts2.URL, "test-admin-secret-token")

	dbgResp, dbgBody := adminJSON(t, ts2.URL, cookie2, http.MethodPost, "/admin/api/sources/"+sourceID+"/debug", map[string]any{
		"key": "青云",
	})
	if dbgResp.StatusCode != http.StatusOK || dbgBody["ok"] != true {
		t.Fatalf("expected persisted cookie debug pass after restart, got %d %v", dbgResp.StatusCode, dbgBody)
	}
}

func TestEncryptedJSONWithJSLibDeviceIDAndThinSourceRoundTrip(t *testing.T) {
	const aesKey = "0123456789abcdef"
	const aesIV = "fedcba9876543210"
	var seenDeviceID string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenDeviceID = r.Header.Get("X-Device-Id")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/api/search":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"id":     "bk-42",
					"title":  "星际加密档案",
					"author": "宇航员",
					"token":  "book-var-xyz",
				}},
			})
		case "/api/book":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"title": "星际加密档案",
				"intro": "来自加密上游 JSON 接口。",
				"toc":   "/api/toc?id=bk-42",
			})
		case "/api/toc":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"chapters": []map[string]any{{
					"cid":   "ch-1",
					"title": "第 1 章 密码本",
					"sig":   "chap-sig-99",
				}},
			})
		case "/api/content":
			if r.URL.Query().Get("bvar") != "book-var-xyz" || r.URL.Query().Get("cvar") != "chap-sig-99" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"missing variables"}`))
				return
			}
			enc := encryptAESCBCBase64(t, "解密后的正文内容：Hello Legado Go Engine!", aesKey, aesIV)
			_ = json.NewEncoder(w).Encode(map[string]any{"cipher": enc})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	ts, srv := newTestRelayServer(t, t.TempDir(), 0)
	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")

	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "加密 JSON 样本源",
		"jsLib":          `function decryptChapter(b64) { return java.createSymmetricCrypto("AES/CBC/PKCS5Padding", "` + aesKey + `", "` + aesIV + `").decryptStr(b64); }`,
		"header":         `@js:JSON.stringify({"X-Device-Id": java.deviceID()})`,
		"exploreUrl":     `推荐::/api/search?q=hot`,
		"searchUrl":      upstream.URL + `/api/search?q={{key}}`,
		"ruleSearch": map[string]any{
			"bookList": "$.items[*]",
			"name":     "$.title",
			"author":   "$.author",
			"bookUrl":  `@js:book.putVariable("bv", result.token); "/api/book?id=" + result.id`,
		},
		"ruleBookInfo": map[string]any{
			"name":   "$.title",
			"intro":  "$.intro",
			"tocUrl": "$.toc",
		},
		"ruleToc": map[string]any{
			"chapterList": "$.chapters[*]",
			"chapterName": "$.title",
			"chapterUrl":  `@js:chapter.putVariable("cv", result.sig); "/api/content?cid=" + result.cid + "&bvar=" + book.getVariable("bv") + "&cvar=" + chapter.getVariable("cv")`,
		},
		"ruleContent": map[string]any{
			"content": "$.cipher\n@js:decryptChapter(result)",
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, _ := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d", impResp.StatusCode)
	}

	// 1. 拉取 Relay 生成的零 JS 薄书源 JSON，并用 legado 执行器直接执行整个阅读闭环！
	thinResp, err := http.Get(ts.URL + "/api/v1/legado-source")
	if err != nil {
		t.Fatal(err)
	}
	defer thinResp.Body.Close()
	var thinSources []legado.BookSource
	if err := json.NewDecoder(thinResp.Body).Decode(&thinSources); err != nil {
		t.Fatalf("decode thin sources: %v", err)
	}
	if len(thinSources) != 1 {
		t.Fatalf("expected 1 thin source, got %d", len(thinSources))
	}
	thin := thinSources[0]
	if strings.Contains(thin.RuleContent.Content, "@js:") || thin.JSLib != "" || thin.MainJS != "" {
		t.Fatalf("thin book source must be 100%% zero-JS")
	}

	policy := netx.SSRFPolicy{AllowPrivateNets: true, DefaultTimeout: 10 * time.Second, MaxResponseBytes: 4 << 20}
	fetcher := func(ctx context.Context, req netx.Request) (*netx.Response, error) {
		return netx.Fetch(ctx, req, policy)
	}
	session := legado.NewJSSession(
		context.Background(), 10*time.Second, thin,
		legado.NewMemoryCookieJar(nil), legado.NewMemoryKVStore(nil), "client-dev", fetcher,
	)

	sRes, err := legado.ExecSearch(session, "星际", 1)
	if err != nil || len(sRes.Data) != 1 {
		t.Fatalf("thin search failed: err=%v data=%+v", err, sRes)
	}
	if seenDeviceID != srv.Cfg.Snapshot().DeviceID || len(seenDeviceID) != 16 {
		t.Fatalf("expected persisted 16-hex deviceId header, got %q", seenDeviceID)
	}

	bCtx := legado.BookContext{BookURL: sRes.Data[0].BookURL, Origin: thin.BookSourceURL}
	bRes, err := legado.ExecBookInfo(session, bCtx)
	if err != nil || bRes.Data.TocURL == "" {
		t.Fatalf("thin bookInfo failed: err=%v", err)
	}
	tRes, err := legado.ExecChapterList(session, bRes.Data)
	if err != nil || len(tRes.Data) != 1 {
		t.Fatalf("thin toc failed: err=%v", err)
	}
	cRes, err := legado.ExecContent(session, bRes.Data, tRes.Data[0], "")
	if err != nil || !strings.Contains(cRes.Data, "Hello Legado Go Engine!") {
		t.Fatalf("thin content decryption failed: err=%v res=%+v", err, cRes)
	}
}

func TestPureJSSourceClientAuthAndInfiniteLoopTimeout(t *testing.T) {
	ts, _ := newTestRelayServer(t, t.TempDir(), 400*time.Millisecond)
	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")

	// 1. 导入纯 JS 书源（mainJs）与死循环书源
	jsSrc := map[string]any{
		"bookSourceUrl":  "js://demo-pure-js",
		"bookSourceName": "纯 JS 书源",
		"mainJs": `
function search(key, page) {
  return [{ name: "JS书-" + key, author: "脚本作者", bookUrl: "js://demo-pure-js/b1" }];
}
function getBookInfo(book) {
  return { name: book.name, author: book.author, intro: "JS 简介", tocUrl: "js://demo-pure-js/toc1" };
}
function getChapterList(book) {
  return [{ title: "JS 第一章", url: "js://demo-pure-js/c1" }];
}
function getContent(book, chapter) {
  return "JS 生成正文：" + chapter.title;
}`,
	}
	loopSrc := map[string]any{
		"bookSourceUrl":  "js://infinite-loop",
		"bookSourceName": "超时中断测试源",
		"mainJs":         `function search(key, page) { while (true) {} }`,
	}
	raw, _ := json.Marshal([]any{jsSrc, loopSrc})
	impResp, impBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(raw)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d", impResp.StatusCode)
	}
	ids := impBody["summary"].(map[string]any)["ids"].([]any)
	jsID := ids[0].(string)
	loopID := ids[1].(string)

	// 2. 开启下游客户端 API Key 鉴权
	setResp, _ := adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/settings", map[string]any{
		"requireClientAuth": true,
		"clientApiKey":      "client-secret-key-999",
	})
	if setResp.StatusCode != http.StatusOK {
		t.Fatalf("enable client auth failed: %d", setResp.StatusCode)
	}

	// 未携带 Key 应返回 401
	unauthResp, _ := getJSON(t, ts.URL+"/api/v1/search?source="+jsID+"&q=测试", nil)
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without client key, got %d", unauthResp.StatusCode)
	}

	// 携带 Bearer Key 应成功跑通纯 JS 书源搜索
	okResp, okBody := getJSON(t, ts.URL+"/api/v1/search?source="+jsID+"&q=星辰", map[string]string{
		"Authorization": "Bearer client-secret-key-999",
	})
	if okResp.StatusCode != http.StatusOK || okBody["ok"] != true {
		t.Fatalf("expected 200 for authed JS source search, got %d %v", okResp.StatusCode, okBody)
	}
	items := okBody["data"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "JS书-星辰" {
		t.Fatalf("unexpected JS search result: %+v", items)
	}

	// 3. 死循环脚本必须在 ExecTimeout 内被 goja.Interrupt 强制终止
	start := time.Now()
	loopResp, _ := getJSON(t, ts.URL+"/api/v1/search?source="+loopID+"&q=hang", map[string]string{
		"X-API-Key": "client-secret-key-999",
	})
	elapsed := time.Since(start)
	if loopResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on infinite loop timeout, got %d", loopResp.StatusCode)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("infinite loop was not interrupted promptly: took %v", elapsed)
	}
}

func encryptAESGCMBase64(t *testing.T, plaintext, key string, iv []byte) (dataB64, ivB64, tagB64 string) {
	t.Helper()
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		t.Fatalf("aes cipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	sealed := gcm.Seal(nil, iv, []byte(plaintext), nil)
	ct := sealed[:len(sealed)-16]
	tag := sealed[len(sealed)-16:]
	return base64.StdEncoding.EncodeToString(ct),
		base64.StdEncoding.EncodeToString(iv),
		base64.StdEncoding.EncodeToString(tag)
}

func TestAdvancedLegadoFeaturesAndInteractiveBrowserAwait(t *testing.T) {
	const gcmKey = "0123456789abcdef0123456789abcdef" // 32 bytes AES-256
	iv := []byte("1234567890ab")                      // 12 bytes nonce

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cookies":
			http.SetCookie(w, &http.Cookie{Name: "a", Value: "1", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "b", Value: "2", Path: "/"})
			_, _ = w.Write([]byte("ok"))
		case "/search":
			dataB64, ivB64, tagB64 := encryptAESGCMBase64(t, `{"items":[{"id":"99","title":"GCM密文书","author":"密码学者"}]}`, gcmKey, iv)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"alg": "aes-256-gcm", "data": dataB64, "iv": ivB64, "tag": tagB64,
			})
		case "/detail":
			raw, _ := io.ReadAll(r.Body)
			var req map[string]any
			_ = json.Unmarshal(raw, &req)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"title":  "GCM密文书",
					"author": "密码学者",
					"intro":  "模式=" + req["mode"].(string),
					"id":     req["id"],
				},
			})
		case "/toc":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"cid": "c1", "title": "第一章 密文解密"}},
			})
		case "/content":
			dataB64, ivB64, tagB64 := encryptAESGCMBase64(t, `{"content":"AES-GCM 正文解密成功！(本章完)"}`, gcmKey, iv)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"alg": "aes-256-gcm", "data": dataB64, "iv": ivB64, "tag": tagB64,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	ts, _ := newTestRelayServer(t, t.TempDir(), 0)
	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")

	jsLib := `
function decryptGCM(payload) {
  let obj = JSON.parse(payload);
  if (!obj || obj.alg !== 'aes-256-gcm') return payload;
  let C = Packages.javax.crypto.Cipher;
  let K = Packages.javax.crypto.spec.SecretKeySpec;
  let G = Packages.javax.crypto.spec.GCMParameterSpec;
  let S = Packages.java.lang.String;
  let A = Packages.java.util.Arrays;
  let Sys = Packages.java.lang.System;
  let keyBytes = new S("` + gcmKey + `").getBytes("UTF-8");
  let ivBytes = java.base64DecodeToByteArray(obj.iv);
  let tagBytes = java.base64DecodeToByteArray(obj.tag);
  let dataBytes = java.base64DecodeToByteArray(obj.data);
  let combined = A.copyOf(dataBytes, dataBytes.length + tagBytes.length);
  Sys.arraycopy(tagBytes, 0, combined, dataBytes.length, tagBytes.length);
  let cipher = C.getInstance("AES/GCM/NoPadding");
  cipher.init(C.DECRYPT_MODE, new K(keyBytes, "AES"), new G(128, ivBytes));
  return new S(cipher.doFinal(combined), "UTF-8").toString();
}
function openSubMenu() {
  let html = '<html><body><div id="result-output">default</div></body></html>';
  let res = java.startBrowserAwait('data:text/html;base64,' + java.base64Encode(html), '参数设置', false);
  if (!res || !res.body()) { java.toast('已取消'); return; }
  let m = res.body().match(/<div id="result-output"[^>]*>([^<]*)<\/div>/);
  let picked = (m && m[1]) ? m[1].trim() : 'default';
  source.setVariable(JSON.stringify({ mode: picked }));
  java.refreshExplore();
  java.toast('设置已更新: ' + picked);
}
function checkHeadersAndSleep() {
  java.lang.Thread.sleep(5);
  let r = java.get(source.getKey() + '/cookies', { 'User-Agent': java.getWebViewUA() });
  let arr = r.headers('set-cookie').toArray();
  java.toast('cookies=' + arr.length);
}
`
	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "高级特性综合样本源",
		"jsLib":          jsLib,
		"loginUi":        `[{"name":"参数设置","type":"button","action":"openSubMenu()"},{"name":"检测头","type":"button","action":"checkHeadersAndSleep()"}]`,
		"searchUrl":      upstream.URL + `/search?q={{key}}`,
		"ruleSearch": map[string]any{
			"bookList": "<js>result = decryptGCM(result);</js>\n$.items",
			"name":     "$.title",
			"author":   "$.author",
			"bookUrl":  `<js>let u = java.base64Encode(JSON.stringify({id: result.id})); result = 'data:detailsUrl;base64,' + u + ',{"type":"hexmode"}';</js>`,
		},
		"ruleBookInfo": map[string]any{
			"init":   `<js>let p = JSON.parse(java.hexDecodeToString(result)); let cfg = JSON.parse(source.getVariable() || '{"mode":"default"}'); p.mode = cfg.mode; result = java.ajax(source.getKey() + '/detail,' + JSON.stringify({method:'POST', body: JSON.stringify(p)}));</js>` + "\n$.data",
			"name":   "$.title",
			"author": "$.author",
			"intro":  "$.intro",
			"tocUrl": `<js>let u = java.base64Encode(JSON.stringify({id: result.id})); result = 'data:tocUrl;base64,' + u + ',{"type":"hexmode"}';</js>`,
		},
		"ruleToc": map[string]any{
			"chapterList": `<js>let p = JSON.parse(java.hexDecodeToString(result)); result = java.ajax(source.getKey() + '/toc?id=' + p.id);</js>` + "\n$.data",
			"chapterName": "$.title",
			"chapterUrl":  `<js>let u = java.base64Encode(JSON.stringify({cid: result.cid})); result = 'data:contentUrl;base64,' + u + ',{"type":"hexmode"}';</js>`,
		},
		"ruleContent": map[string]any{
			"content":      `<js>let p = JSON.parse(java.hexDecodeToString(result)); let dec = JSON.parse(decryptGCM(java.ajax(source.getKey() + '/content?cid=' + p.cid))); result = dec.content;</js>`,
			"replaceRegex": `##\(本章完\)##`,
		},
	}

	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d %v", impResp.StatusCode, impBody)
	}
	sourceID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)

	// 1. 测试 startBrowserAwait 交互式子菜单完整闭环
	step1Resp, step1 := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/"+sourceID+"/login", map[string]any{
		"mode":       "v1-action",
		"actionCode": "openSubMenu()",
	})
	if step1Resp.StatusCode != http.StatusOK || step1["status"] != "browser_prompt" {
		t.Fatalf("expected browser_prompt, got %d %v", step1Resp.StatusCode, step1)
	}
	ixID := step1["interactionId"].(string)
	prompt := step1["prompt"].(map[string]any)
	if prompt["isDataHtml"] != true || !strings.Contains(prompt["html"].(string), "result-output") {
		t.Fatalf("unexpected prompt payload: %+v", prompt)
	}

	step2Resp, step2 := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/interactions/"+ixID+"/submit", map[string]any{
		"html": `<html><body><div id="result-output">full-mode</div></body></html>`,
	})
	if step2Resp.StatusCode != http.StatusOK || step2["status"] != "done" {
		t.Fatalf("expected done after submit, got %d %v", step2Resp.StatusCode, step2)
	}
	toasts := step2["toasts"].([]any)
	if len(toasts) == 0 || !strings.Contains(toasts[0].(string), "full-mode") {
		t.Fatalf("expected toast with full-mode, got %v", toasts)
	}

	// 2. 测试 res.headers('set-cookie').toArray() 与 java.lang.Thread.sleep
	hdrResp, hdrBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/"+sourceID+"/login", map[string]any{
		"mode":       "v1-action",
		"actionCode": "checkHeadersAndSleep()",
	})
	if hdrResp.StatusCode != http.StatusOK || hdrBody["status"] != "done" {
		t.Fatalf("checkHeadersAndSleep failed: %d %v", hdrResp.StatusCode, hdrBody)
	}
	if !strings.Contains(hdrBody["toasts"].([]any)[0].(string), "cookies=2") {
		t.Fatalf("expected 2 set-cookie headers, got %v", hdrBody["toasts"])
	}

	// 3. 测试 4 步全链路：AES-GCM 解密 + data: hex 传递 + 刚才子菜单保存的 full-mode 变量 + replaceRegex
	dbgResp, dbgBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/"+sourceID+"/debug", map[string]any{
		"key": "测试",
	})
	if dbgResp.StatusCode != http.StatusOK || dbgBody["ok"] != true {
		t.Fatalf("4-step debug failed: %d %v", dbgResp.StatusCode, dbgBody)
	}
	logsRaw, _ := json.Marshal(dbgBody["logs"])
	if !strings.Contains(string(logsRaw), "AES-GCM 正文解密成功！") || strings.Contains(string(logsRaw), "(本章完)") {
		t.Fatalf("expected decrypted and regex-cleaned content in debug logs, got %s", string(logsRaw))
	}
}

func TestAbortedBookFetchAndTransientEmptyTOCDoNotPoisonCache(t *testing.T) {
	var detailCalls atomic.Int32
	var tocCalls atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/search":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{"id": "b1", "title": "抗缓存污染测试书", "author": "测试者"}},
			})
		case "/detail":
			n := detailCalls.Add(1)
			if n == 1 {
				time.Sleep(300 * time.Millisecond)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"title": "抗缓存污染测试书", "intro": "正常简介", "id": "b1"},
			})
		case "/toc":
			n := tocCalls.Add(1)
			if n == 1 {
				// 首次上游短暂返回空目录，Relay 绝不可缓存该空列表
				_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"cid": "1", "title": "第一章 恢复正常"},
					{"cid": "2", "title": "第二章 缓存生效"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	ts, _ := newTestRelayServer(t, t.TempDir(), 0)
	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")

	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "防缓存污染样本源",
		"searchUrl":      upstream.URL + "/search?q={{key}}",
		"ruleSearch": map[string]any{
			"bookList": "$.items",
			"name":     "$.title",
			"author":   "$.author",
			"bookUrl":  `<js>let u = java.base64Encode(JSON.stringify({id: result.id})); result = 'data:detailsUrl;base64,' + u + ',{"type":"hexmode"}';</js>`,
		},
		"ruleBookInfo": map[string]any{
			"init":   `<js>let p = JSON.parse(java.hexDecodeToString(result)); result = java.ajax(source.getKey() + '/detail?id=' + p.id);</js>` + "\n$.data",
			"name":   "$.title",
			"intro":  "$.intro",
			"tocUrl": `<js>let u = java.base64Encode(JSON.stringify({id: result.id})); result = 'data:catalogUrl;base64,' + u + ',{"type":"hexmode"}';</js>`,
		},
		"ruleToc": map[string]any{
			"chapterList": `<js>let p = JSON.parse(java.hexDecodeToString(result)); result = java.ajax(source.getKey() + '/toc?id=' + p.id);</js>` + "\n$.data",
			"chapterName": "$.title",
			"chapterUrl":  "$.cid",
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d %v", impResp.StatusCode, impBody)
	}
	sourceID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)

	_, sBody := getJSON(t, ts.URL+"/api/v1/search?source="+sourceID+"&q=test", nil)
	bookAPIURL := sBody["data"].([]any)[0].(map[string]any)["bookApiUrl"].(string)

	// 1. 模拟前端秒点「立即试读」中止在途 /api/v1/book 请求
	abortCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	abortReq, _ := http.NewRequestWithContext(abortCtx, http.MethodGet, bookAPIURL, nil)
	_, _ = http.DefaultClient.Do(abortReq)
	time.Sleep(80 * time.Millisecond)

	// 2. 紧接着再次请求 /api/v1/book，绝不能命中被污染缓存，必须返回正确的 catalogUrl
	bResp, bBody := getJSON(t, bookAPIURL, nil)
	if bResp.StatusCode != http.StatusOK || bBody["ok"] != true {
		t.Fatalf("expected second /book to succeed cleanly, got %d %v", bResp.StatusCode, bBody)
	}
	bData := bBody["data"].(map[string]any)
	if !strings.Contains(bData["tocUrl"].(string), "data:catalogUrl;base64,") || strings.Contains(bData["tocUrl"].(string), "e30=") {
		t.Fatalf("book cache was poisoned with bad tocUrl: %q", bData["tocUrl"])
	}

	// 3. 首次 /api/v1/toc 上游返回空列表，不应缓存；第二次重试必须返回真实 2 章
	tocAPIURL := bData["tocApiUrl"].(string)
	tResp1, tBody1 := getJSON(t, tocAPIURL, nil)
	if tResp1.StatusCode != http.StatusOK || len(tBody1["data"].([]any)) != 0 {
		t.Fatalf("expected transient empty toc on first attempt, got %d %v", tResp1.StatusCode, tBody1)
	}
	tResp2, tBody2 := getJSON(t, tocAPIURL, nil)
	if tResp2.StatusCode != http.StatusOK || len(tBody2["data"].([]any)) != 2 {
		t.Fatalf("empty toc was wrongly cached! expected 2 chapters on retry, got %d %v", tResp2.StatusCode, tBody2)
	}
}

func TestSiblingAbortEmptyAndRestartResilience(t *testing.T) {
	var kindsCalls atomic.Int32
	var searchCalls atomic.Int32
	var exploreCalls atomic.Int32
	var detailCalls atomic.Int32
	var contentCalls atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/kinds":
			if kindsCalls.Add(1) == 1 {
				time.Sleep(250 * time.Millisecond)
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"title": "热门榜", "url": "/explore?k=hot"},
			})
		case "/search":
			if searchCalls.Add(1) == 1 {
				time.Sleep(250 * time.Millisecond)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{"id": "b9", "title": "同类抗压书", "author": "作者"}},
			})
		case "/explore":
			if exploreCalls.Add(1) == 1 {
				time.Sleep(250 * time.Millisecond)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{"id": "b9", "title": "同类抗压书", "author": "作者"}},
			})
		case "/detail":
			if detailCalls.Add(1) == 1 {
				// 首次上游返回 HTTP 200 但无 data（模拟限流/下架 JSON）
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 429, "msg": "rate limited"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"title": "同类抗压书", "intro": "恢复后的正常简介", "id": "b9"},
			})
		case "/toc":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"cid": "c9", "title": "第 1 章 抗压正文"}},
			})
		case "/content":
			if contentCalls.Add(1) == 1 {
				// 首次上游短暂返回空正文
				_ = json.NewEncoder(w).Encode(map[string]any{"content": ""})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"content": "重试后成功拉取到的完整正文内容。"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	dataDir := t.TempDir()
	ts1, _ := newTestRelayServer(t, dataDir, 0)
	cookie1 := adminLoginCookie(t, ts1.URL, "test-admin-secret-token")

	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "全链路同类问题抗压源",
		"exploreUrl":     `@js: java.ajax(source.getKey() + '/kinds') || '[]'`,
		"searchUrl":      upstream.URL + "/search?q={{key}}",
		"ruleSearch": map[string]any{
			"bookList": "$.items",
			"name":     "$.title",
			"author":   "$.author",
			"bookUrl":  `<js>let u = java.base64Encode(JSON.stringify({id: result.id})); result = 'data:detailsUrl;base64,' + u + ',{"type":"hexmode"}';</js>`,
		},
		"ruleExplore": map[string]any{
			"bookList": "$.items",
			"name":     "$.title",
			"author":   "$.author",
			"bookUrl":  `<js>let u = java.base64Encode(JSON.stringify({id: result.id})); result = 'data:detailsUrl;base64,' + u + ',{"type":"hexmode"}';</js>`,
		},
		"ruleBookInfo": map[string]any{
			"init":   `<js>let p = JSON.parse(java.hexDecodeToString(result)); result = java.ajax(source.getKey() + '/detail?id=' + p.id);</js>` + "\n$.data",
			"name":   "$.title",
			"intro":  "$.intro",
			"tocUrl": `<js>let u = java.base64Encode(JSON.stringify({id: result.id})); result = 'data:catalogUrl;base64,' + u + ',{"type":"hexmode"}';</js>`,
		},
		"ruleToc": map[string]any{
			"chapterList": `<js>let p = JSON.parse(java.hexDecodeToString(result)); result = java.ajax(source.getKey() + '/toc?id=' + p.id);</js>` + "\n$.data",
			"chapterName": "$.title",
			"chapterUrl":  `<js>let u = java.base64Encode(JSON.stringify({cid: result.cid})); result = 'data:contentUrl;base64,' + u + ',{"type":"hexmode"}';</js>`,
		},
		"ruleContent": map[string]any{
			"content": `<js>let p = JSON.parse(java.hexDecodeToString(result)); let d = JSON.parse(java.ajax(source.getKey() + '/content?cid=' + p.cid)); result = d.content;</js>`,
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts1.URL, cookie1, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d", impResp.StatusCode)
	}
	sourceID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)

	abortGet := func(rawURL string) {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		_, _ = http.DefaultClient.Do(req)
		time.Sleep(60 * time.Millisecond)
	}

	// 1. 中止 explore/kinds 绝不缓存空分类
	kindsURL := ts1.URL + "/api/v1/explore/kinds?source=" + sourceID
	abortGet(kindsURL)
	kResp, kBody := getJSON(t, kindsURL, nil)
	if kResp.StatusCode != http.StatusOK || len(kBody["data"].([]any)) != 1 {
		t.Fatalf("aborted explore/kinds poisoned cache: %d %v", kResp.StatusCode, kBody)
	}

	// 2. 中止 search 与 explore 绝不缓存空书单
	searchURL := ts1.URL + "/api/v1/search?source=" + sourceID + "&q=stress"
	abortGet(searchURL)
	sResp, sBody := getJSON(t, searchURL, nil)
	if sResp.StatusCode != http.StatusOK || len(sBody["data"].([]any)) != 1 {
		t.Fatalf("aborted search poisoned cache: %d %v", sResp.StatusCode, sBody)
	}

	exploreURL := ts1.URL + "/api/v1/explore?source=" + sourceID + "&url=" + url.QueryEscape("/explore?k=hot")
	abortGet(exploreURL)
	eResp, eBody := getJSON(t, exploreURL, nil)
	if eResp.StatusCode != http.StatusOK || len(eBody["data"].([]any)) != 1 {
		t.Fatalf("aborted explore poisoned cache: %d %v", eResp.StatusCode, eBody)
	}

	// 3. 上游 HTTP 200 返回无 data 错包时 /api/v1/book 应返回 502（绝不返回 e30= 也不缓存），重试即恢复
	bookAPIURL := sBody["data"].([]any)[0].(map[string]any)["bookApiUrl"].(string)
	bErrResp, _ := getJSON(t, bookAPIURL, nil)
	if bErrResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when ruleBookInfo.init returns nil, got %d", bErrResp.StatusCode)
	}
	bOKResp, bOKBody := getJSON(t, bookAPIURL, nil)
	if bOKResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /book retry to succeed, got %d %v", bOKResp.StatusCode, bOKBody)
	}
	tocAPIURL := bOKBody["data"].(map[string]any)["tocApiUrl"].(string)

	// 4. 拉取目录与正文：首次空正文应返回 502 且不缓存，第二次重试应返回完整正文
	tResp, tBody := getJSON(t, tocAPIURL, nil)
	if tResp.StatusCode != http.StatusOK || len(tBody["data"].([]any)) != 1 {
		t.Fatalf("expected 1 chapter, got %d %v", tResp.StatusCode, tBody)
	}
	contentAPIURL := tBody["data"].([]any)[0].(map[string]any)["contentApiUrl"].(string)

	cErrResp, _ := getJSON(t, contentAPIURL, nil)
	if cErrResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on empty chapter content, got %d", cErrResp.StatusCode)
	}
	cOKResp, cOKBody := getJSON(t, contentAPIURL, nil)
	if cOKResp.StatusCode != http.StatusOK || !strings.Contains(cOKBody["data"].(map[string]any)["content"].(string), "完整正文内容") {
		t.Fatalf("empty content was cached or retry failed: %d %v", cOKResp.StatusCode, cOKBody)
	}

	// 5. 模拟 Relay 进程重启（内存 Contexts 清空）：使用重启前持有的 tocApiUrl / contentApiUrl 依然能正常读取
	ts1.Close()
	ts2, _ := newTestRelayServer(t, dataDir, 0)
	reTocURL := strings.Replace(tocAPIURL, ts1.URL, ts2.URL, 1)
	reContentURL := strings.Replace(contentAPIURL, ts1.URL, ts2.URL, 1)

	rtResp, rtBody := getJSON(t, reTocURL, nil)
	if rtResp.StatusCode != http.StatusOK || len(rtBody["data"].([]any)) != 1 {
		t.Fatalf("toc failed after relay restart with cold Contexts: %d %v", rtResp.StatusCode, rtBody)
	}
	rcResp, rcBody := getJSON(t, reContentURL, nil)
	if rcResp.StatusCode != http.StatusOK || !strings.Contains(rcBody["data"].(map[string]any)["content"].(string), "完整正文内容") {
		t.Fatalf("content failed after relay restart with cold Contexts: %d %v", rcResp.StatusCode, rcBody)
	}
}

func TestCustomDisplayNameHidesUpstreamName(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/search":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{"id": "1", "title": "测试书", "author": "作者"}},
			})
		case "/book":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"title": "测试书", "intro": "简介", "toc": "/toc",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	dataDir := t.TempDir()
	ts1, _ := newTestRelayServer(t, dataDir, 0)
	cookie := adminLoginCookie(t, ts1.URL, "test-admin-secret-token")

	const secretOrigName = "PRIVATE_UPSTREAM_BRAND"
	const secretOrigGroup = "PRIVATE_UPSTREAM_GROUP"

	src := map[string]any{
		"bookSourceUrl":   upstream.URL,
		"bookSourceName":  secretOrigName,
		"bookSourceGroup": secretOrigGroup,
		"searchUrl":       upstream.URL + "/search?q={{key}}",
		"ruleSearch": map[string]any{
			"bookList": "$.items",
			"name":     "$.title",
			"author":   "$.author",
			"bookUrl":  `@js: source.getKey() + "/book"`,
		},
		"ruleBookInfo": map[string]any{
			"name":   "$.title",
			"intro":  "$.intro",
			"tocUrl": "$.toc",
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts1.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d", impResp.StatusCode)
	}
	sourceID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)

	// 1. 仅设置自定义对外名称（不设置分组）——原名与原分组均不得泄露到下游！
	patchResp, _ := adminJSON(t, ts1.URL, cookie, http.MethodPatch, "/admin/api/sources/"+sourceID, map[string]any{
		"displayName": "云端书库 A",
	})
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("patch displayName failed: %d", patchResp.StatusCode)
	}

	checkNoLeak := func(baseURL, expectedName, expectedGroup string) {
		t.Helper()
		// /api/v1/sources
		_, srcs := getJSON(t, baseURL+"/api/v1/sources", nil)
		sRaw, _ := json.Marshal(srcs)
		if strings.Contains(string(sRaw), secretOrigName) || strings.Contains(string(sRaw), secretOrigGroup) {
			t.Fatalf("/api/v1/sources leaked upstream name/group: %s", string(sRaw))
		}
		first := srcs["data"].([]any)[0].(map[string]any)
		if first["name"] != expectedName || first["group"] != expectedGroup {
			t.Fatalf("unexpected /api/v1/sources name/group: %+v", first)
		}

		// /api/v1/legado-source
		resp, err := http.Get(baseURL + "/api/v1/legado-source")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		rawThin, _ := io.ReadAll(resp.Body)
		if strings.Contains(string(rawThin), secretOrigName) || strings.Contains(string(rawThin), secretOrigGroup) {
			t.Fatalf("/api/v1/legado-source leaked upstream name/group: %s", string(rawThin))
		}
		var thin []legado.BookSource
		if err := json.Unmarshal(rawThin, &thin); err != nil || len(thin) != 1 {
			t.Fatalf("invalid thin source: %v %s", err, string(rawThin))
		}
		if thin[0].BookSourceName != expectedName || thin[0].BookSourceGroup != expectedGroup {
			t.Fatalf("unexpected thin name/group: got %q / %q", thin[0].BookSourceName, thin[0].BookSourceGroup)
		}

		// /api/v1/search & /api/v1/book
		_, sr := getJSON(t, baseURL+"/api/v1/search?source="+sourceID+"&q=x", nil)
		srRaw, _ := json.Marshal(sr)
		if strings.Contains(string(srRaw), secretOrigName) {
			t.Fatalf("/api/v1/search leaked upstream name: %s", string(srRaw))
		}
		bookAPI := sr["data"].([]any)[0].(map[string]any)["bookApiUrl"].(string)
		_, br := getJSON(t, bookAPI, nil)
		brRaw, _ := json.Marshal(br)
		if strings.Contains(string(brRaw), secretOrigName) {
			t.Fatalf("/api/v1/book leaked upstream name: %s", string(brRaw))
		}
	}

	checkNoLeak(ts1.URL, "云端书库 A", "Relay")

	// 2. 同时自定义对外分组，并验证跨重启持久化
	patchResp2, _ := adminJSON(t, ts1.URL, cookie, http.MethodPatch, "/admin/api/sources/"+sourceID, map[string]any{
		"displayName":  "精选小说",
		"displayGroup": "精选,自建",
	})
	if patchResp2.StatusCode != http.StatusOK {
		t.Fatalf("patch displayGroup failed: %d", patchResp2.StatusCode)
	}
	ts1.Close()

	ts2, _ := newTestRelayServer(t, dataDir, 0)
	checkNoLeak(ts2.URL, "精选小说", "精选,自建")
}

func TestConcurrencySingleflightVMReuseAndAjaxAll(t *testing.T) {
	var coalesceCalls atomic.Int32
	var cancelSafeCalls atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/search":
			items := make([]map[string]any, 0, 350)
			for i := 0; i < 350; i++ {
				title := fmt.Sprintf("高并发测试书 %d", i)
				if i == 349 {
					title = "bench"
				}
				items = append(items, map[string]any{
					"id":     fmt.Sprintf("bk-%d", i),
					"title":  title,
					"author": "测试作者",
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		case "/ch/slow":
			time.Sleep(350 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{"content": "慢速章节内容"})
		case "/ch/fast1", "/ch/fast2":
			time.Sleep(15 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{"content": "快速章节-" + r.URL.Path})
		case "/ch/coalesce":
			coalesceCalls.Add(1)
			time.Sleep(180 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{"content": "单飞合并正文"})
		case "/ch/cancel-safe":
			cancelSafeCalls.Add(1)
			time.Sleep(180 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{"content": "部分取消安全正文"})
		case "/part":
			time.Sleep(110 * time.Millisecond)
			_, _ = w.Write([]byte("P" + r.URL.Query().Get("n")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	ts, _ := newTestRelayServer(t, t.TempDir(), 0)
	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")

	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "并发与VM复用测试源",
		"jsLib":          `const LIB_PREFIX = "pfx_"; function wrapId(x) { return LIB_PREFIX + x; }`,
		"header":         `@js:JSON.stringify({"X-Test-Header": wrapId("hdr")})`,
		"searchUrl":      upstream.URL + "/search?q={{key}}",
		"ruleSearch": map[string]any{
			"bookList": "$.items",
			"name":     "$.title",
			"author":   "$.author",
			// 刻意在每条循环中使用 let / const，验证复用 Goja VM 时不会发生 Identifier already declared
			"bookUrl": `<js>let a = result.id; const b = wrapId(a); result = source.getKey() + "/book/" + b;</js>`,
		},
		"ruleContent": map[string]any{
			"content": `<js>
let u = String(baseUrl || "");
if (u.indexOf("/ch/multi") >= 0) {
  let urls = [
    source.getKey() + "/part?n=1",
    source.getKey() + "/part?n=2",
    source.getKey() + "/part?n=3",
    source.getKey() + "/part?n=4"
  ];
  let list = java.ajaxAll(urls);
  let out = [];
  for (let i = 0; i < list.length; i++) { out.push(list[i].body()); }
  result = out.join("-");
} else {
  let obj = JSON.parse(result);
  result = obj.content;
}
</js>`,
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d %v", impResp.StatusCode, impBody)
	}
	sourceID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)

	// 1. 验证默认搜索上限（300 条 + 精准命中优先不被截断）、?limit=25 切片、?limit=350 完整 350 条 VM 复用与 gzip 压缩
	gzClient := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	gzReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/search?source="+sourceID+"&q=bench", nil)
	gzReq.Header.Set("Accept-Encoding", "gzip")
	gzResp, err := gzClient.Do(gzReq)
	if err != nil {
		t.Fatalf("gzip search req failed: %v", err)
	}
	gzRaw, _ := io.ReadAll(gzResp.Body)
	gzResp.Body.Close()
	if gzResp.StatusCode != http.StatusOK || gzResp.Header.Get("Content-Encoding") != "gzip" || len(gzRaw) == 0 {
		t.Fatalf("expected gzipped /api/v1/search response, status=%d ce=%q bytes=%d", gzResp.StatusCode, gzResp.Header.Get("Content-Encoding"), len(gzRaw))
	}

	defResp, defBody := getJSON(t, ts.URL+"/api/v1/search?source="+sourceID+"&q=bench", nil)
	if defResp.StatusCode != http.StatusOK {
		t.Fatalf("default search failed: %d %v", defResp.StatusCode, defBody)
	}
	defItems := defBody["data"].([]any)
	if len(defItems) != 300 {
		t.Fatalf("expected default search limit 300, got %d", len(defItems))
	}
	if defItems[0].(map[string]any)["name"] != "bench" {
		t.Fatalf("expected exact-match book ranked first before truncation, got %v", defItems[0].(map[string]any)["name"])
	}

	lim25Resp, lim25Body := getJSON(t, ts.URL+"/api/v1/search?source="+sourceID+"&q=bench&limit=25", nil)
	if lim25Resp.StatusCode != http.StatusOK || len(lim25Body["data"].([]any)) != 25 {
		t.Fatalf("expected limit=25 to return 25 items, got %d %d", lim25Resp.StatusCode, len(lim25Body["data"].([]any)))
	}

	sResp, sBody := getJSON(t, ts.URL+"/api/v1/search?source="+sourceID+"&q=bench&limit=350", nil)
	if sResp.StatusCode != http.StatusOK {
		t.Fatalf("search limit=350 failed: %d %v", sResp.StatusCode, sBody)
	}
	items := sBody["data"].([]any)
	if len(items) != 350 {
		t.Fatalf("expected 350 books with limit=350, got %d", len(items))
	}
	firstURL := items[0].(map[string]any)["bookUrl"].(string)
	lastURL := items[349].(map[string]any)["bookUrl"].(string)
	if !strings.HasSuffix(firstURL, "/book/pfx_bk-0") || !strings.HasSuffix(lastURL, "/book/pfx_bk-349") {
		t.Fatalf("unexpected bookUrls from pooled VM: first=%q last=%q", firstURL, lastURL)
	}

	// 2. 验证同书源并发非阻塞：慢章节不会阻塞后发出的两个快章节
	var wg sync.WaitGroup
	var slowDur, fast1Dur, fast2Dur time.Duration
	var slowErr, fast1Err, fast2Err error
	wg.Add(3)
	go func() {
		defer wg.Done()
		st := time.Now()
		r, b := getJSON(t, ts.URL+"/api/v1/content?source="+sourceID+"&url="+url.QueryEscape(upstream.URL+"/ch/slow"), nil)
		slowDur = time.Since(st)
		if r.StatusCode != http.StatusOK || b["ok"] != true {
			slowErr = fmt.Errorf("slow failed: %d %v", r.StatusCode, b)
		}
	}()
	time.Sleep(25 * time.Millisecond)
	go func() {
		defer wg.Done()
		st := time.Now()
		r, b := getJSON(t, ts.URL+"/api/v1/content?source="+sourceID+"&url="+url.QueryEscape(upstream.URL+"/ch/fast1"), nil)
		fast1Dur = time.Since(st)
		if r.StatusCode != http.StatusOK || b["ok"] != true {
			fast1Err = fmt.Errorf("fast1 failed: %d %v", r.StatusCode, b)
		}
	}()
	go func() {
		defer wg.Done()
		st := time.Now()
		r, b := getJSON(t, ts.URL+"/api/v1/content?source="+sourceID+"&url="+url.QueryEscape(upstream.URL+"/ch/fast2"), nil)
		fast2Dur = time.Since(st)
		if r.StatusCode != http.StatusOK || b["ok"] != true {
			fast2Err = fmt.Errorf("fast2 failed: %d %v", r.StatusCode, b)
		}
	}()
	wg.Wait()
	if slowErr != nil || fast1Err != nil || fast2Err != nil {
		t.Fatalf("concurrent content errors: slow=%v fast1=%v fast2=%v", slowErr, fast1Err, fast2Err)
	}
	if fast1Dur >= 250*time.Millisecond || fast2Dur >= 250*time.Millisecond {
		t.Fatalf("head-of-line blocking detected: slow=%v fast1=%v fast2=%v", slowDur, fast1Dur, fast2Dur)
	}

	// 3. 验证 singleflight 并发去重合并：4 个相同冷请求只回源 1 次
	const nCoalesce = 4
	var cwg sync.WaitGroup
	cErrs := make([]error, nCoalesce)
	for i := 0; i < nCoalesce; i++ {
		cwg.Add(1)
		go func(idx int) {
			defer cwg.Done()
			r, b := getJSON(t, ts.URL+"/api/v1/content?source="+sourceID+"&url="+url.QueryEscape(upstream.URL+"/ch/coalesce"), nil)
			if r.StatusCode != http.StatusOK || b["data"].(map[string]any)["content"] != "单飞合并正文" {
				cErrs[idx] = fmt.Errorf("coalesce[%d] bad resp: %d %v", idx, r.StatusCode, b)
			}
		}(i)
	}
	cwg.Wait()
	for _, err := range cErrs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := coalesceCalls.Load(); got != 1 {
		t.Fatalf("expected singleflight to hit upstream once, got %d", got)
	}

	// 4. 验证 singleflight 部分取消安全：调用方 1 中途取消，不会打断同 key 的调用方 2
	var swg sync.WaitGroup
	var survivorOK bool
	swg.Add(2)
	go func() {
		defer swg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/content?source="+sourceID+"&url="+url.QueryEscape(upstream.URL+"/ch/cancel-safe"), nil)
		_, _ = http.DefaultClient.Do(req)
	}()
	time.Sleep(15 * time.Millisecond)
	go func() {
		defer swg.Done()
		r, b := getJSON(t, ts.URL+"/api/v1/content?source="+sourceID+"&url="+url.QueryEscape(upstream.URL+"/ch/cancel-safe"), nil)
		if r.StatusCode == http.StatusOK && b["data"].(map[string]any)["content"] == "部分取消安全正文" {
			survivorOK = true
		}
	}()
	swg.Wait()
	if !survivorOK {
		t.Fatal("surviving singleflight waiter failed after sibling cancelled")
	}
	if got := cancelSafeCalls.Load(); got != 1 {
		t.Fatalf("expected 1 upstream call for shared flight, got %d", got)
	}

	// 5. 验证 java.ajaxAll 并发执行与结果保序
	stMulti := time.Now()
	mResp, mBody := getJSON(t, ts.URL+"/api/v1/content?source="+sourceID+"&url="+url.QueryEscape("data:text/plain,/ch/multi"), nil)
	multiDur := time.Since(stMulti)
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("ajaxAll failed: %d %v", mResp.StatusCode, mBody)
	}
	if got := mBody["data"].(map[string]any)["content"].(string); got != "P1-P2-P3-P4" {
		t.Fatalf("ajaxAll order mismatch: got %q, want P1-P2-P3-P4", got)
	}
	if multiDur >= 340*time.Millisecond {
		t.Fatalf("ajaxAll did not run concurrently: 4x110ms took %v", multiDur)
	}
}

func TestDiskCacheSurvivesRestartAndClear(t *testing.T) {
	var searchCalls atomic.Int32
	var tocCalls atomic.Int32
	var contentCalls atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/search":
			searchCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{"id": "disk1", "title": "磁盘缓存测试书", "author": "作者"}},
			})
		case "/book":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"title": "磁盘缓存测试书", "intro": "简介", "toc": "/toc",
			})
		case "/toc":
			tocCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"chapters": []map[string]any{{"cid": "c1", "title": "第一章 磁盘命中"}},
			})
		case "/content":
			contentCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"content": "磁盘持久化正文内容"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	dataDir := t.TempDir()
	ts1, _ := newTestRelayServer(t, dataDir, 0)
	cookie1 := adminLoginCookie(t, ts1.URL, "test-admin-secret-token")

	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "磁盘缓存样本源",
		"searchUrl":      upstream.URL + "/search?q={{key}}",
		"ruleSearch": map[string]any{
			"bookList": "$.items",
			"name":     "$.title",
			"author":   "$.author",
			"bookUrl":  `@js: source.getKey() + "/book"`,
		},
		"ruleBookInfo": map[string]any{
			"name":   "$.title",
			"intro":  "$.intro",
			"tocUrl": "$.toc",
		},
		"ruleToc": map[string]any{
			"chapterList": "$.chapters",
			"chapterName": "$.title",
			"chapterUrl":  `@js: source.getKey() + "/content?cid=" + result.cid`,
		},
		"ruleContent": map[string]any{
			"content": "$.content",
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts1.URL, cookie1, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d", impResp.StatusCode)
	}
	sourceID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)

	// 1. 首次请求写入磁盘缓存
	_, sBody := getJSON(t, ts1.URL+"/api/v1/search?source="+sourceID+"&q=disk", nil)
	bookAPI := sBody["data"].([]any)[0].(map[string]any)["bookApiUrl"].(string)
	_, bBody := getJSON(t, bookAPI, nil)
	tocAPI := bBody["data"].(map[string]any)["tocApiUrl"].(string)
	_, tBody := getJSON(t, tocAPI, nil)
	contentAPI := tBody["data"].([]any)[0].(map[string]any)["contentApiUrl"].(string)
	cResp1, cBody1 := getJSON(t, contentAPI, nil)
	if cResp1.StatusCode != http.StatusOK || cBody1["data"].(map[string]any)["content"] != "磁盘持久化正文内容" {
		t.Fatalf("first content failed: %d %v", cResp1.StatusCode, cBody1)
	}
	if searchCalls.Load() != 1 || tocCalls.Load() != 1 || contentCalls.Load() != 1 {
		t.Fatalf("unexpected initial upstream calls: s=%d t=%d c=%d", searchCalls.Load(), tocCalls.Load(), contentCalls.Load())
	}

	// 2. 重启 Relay 实例（全新进程内存），相同请求必须直接命中磁盘缓存，零次新增回源！
	ts1.Close()
	ts2, _ := newTestRelayServer(t, dataDir, 0)
	cookie2 := adminLoginCookie(t, ts2.URL, "test-admin-secret-token")

	reSearchURL := ts2.URL + "/api/v1/search?source=" + sourceID + "&q=disk"
	reTocURL := strings.Replace(tocAPI, ts1.URL, ts2.URL, 1)
	reContentURL := strings.Replace(contentAPI, ts1.URL, ts2.URL, 1)

	if r, _ := getJSON(t, reSearchURL, nil); r.StatusCode != http.StatusOK {
		t.Fatalf("restart search failed: %d", r.StatusCode)
	}
	if r, _ := getJSON(t, reTocURL, nil); r.StatusCode != http.StatusOK {
		t.Fatalf("restart toc failed: %d", r.StatusCode)
	}
	r2, b2 := getJSON(t, reContentURL, nil)
	if r2.StatusCode != http.StatusOK || b2["data"].(map[string]any)["content"] != "磁盘持久化正文内容" {
		t.Fatalf("restart content failed: %d %v", r2.StatusCode, b2)
	}
	if searchCalls.Load() != 1 || tocCalls.Load() != 1 || contentCalls.Load() != 1 {
		t.Fatalf("disk cache did not survive restart: s=%d t=%d c=%d", searchCalls.Load(), tocCalls.Load(), contentCalls.Load())
	}

	// 3. 验证管理面板概览接口返回 diskBytes / memBytes / memLimitMB 指标
	ovResp, ovBody := adminJSON(t, ts2.URL, cookie2, http.MethodGet, "/admin/api/overview", nil)
	if ovResp.StatusCode != http.StatusOK {
		t.Fatalf("overview failed: %d", ovResp.StatusCode)
	}
	cs := ovBody["cacheSizes"].(map[string]any)
	if cs["diskBytes"].(float64) <= 0 || cs["memLimitMB"].(float64) != 100 {
		t.Fatalf("unexpected overview cacheSizes: %+v", cs)
	}

	// 4. 清空缓存应同步清空磁盘文件，后续请求重新回源
	clrResp, _ := adminJSON(t, ts2.URL, cookie2, http.MethodPost, "/admin/api/cache/clear", map[string]any{})
	if clrResp.StatusCode != http.StatusOK {
		t.Fatalf("clear cache failed: %d", clrResp.StatusCode)
	}
	if r3, _ := getJSON(t, reContentURL, nil); r3.StatusCode != http.StatusOK {
		t.Fatalf("post-clear content failed: %d", r3.StatusCode)
	}
	if contentCalls.Load() != 2 {
		t.Fatalf("expected upstream re-fetch after cache clear, got contentCalls=%d", contentCalls.Load())
	}
}

func TestSearchErrorDiagnosticsAndVolumeToc(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/search":
			switch r.URL.Query().Get("q") {
			case "toast-empty":
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 40001, "message": "没有可用的书源（tab=download）", "items": []any{}})
			case "http-401":
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 40102, "message": "非法请求，请先登录"})
			case "js-boom":
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "boom": true})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "items": []any{}})
			}
		case "/toc":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"chapters": []map[string]any{
					{"title": "第一卷 序幕", "url": "", "isVolume": true},
					{"title": "第一章 开端", "url": "/ch/1", "isVolume": false},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	ts, _ := newTestRelayServer(t, t.TempDir(), 0)
	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")

	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "诊断样本源",
		"searchUrl":      upstream.URL + "/search?q={{key}}",
		"ruleSearch": map[string]any{
			"bookList": `<js>
let obj = JSON.parse(result);
if (obj.boom) { throw new Error("mock rule boom"); }
if (obj.code && obj.code !== 0 && obj.message) { java.toast(obj.message); }
result = JSON.stringify(obj);
</js>
$.items`,
			"name":    "$.title",
			"bookUrl": "$.url",
		},
		"ruleToc": map[string]any{
			"chapterList": "$.chapters",
			"chapterName": "$.title",
			"chapterUrl":  "$.url",
			"isVolume":    "$.isVolume",
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d %v", impResp.StatusCode, impBody)
	}
	sourceID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)

	// 1. 合法空结果（HTTP 200、无 toast、无 JS 错误）仍返回 HTTP 200 且不含 toasts
	okResp, okBody := getJSON(t, ts.URL+"/api/v1/search?source="+sourceID+"&q=normal-empty", nil)
	if okResp.StatusCode != http.StatusOK || len(okBody["data"].([]any)) != 0 {
		t.Fatalf("expected 200 empty data, got %d %v", okResp.StatusCode, okBody)
	}
	if _, hasToasts := okBody["toasts"]; hasToasts {
		t.Fatalf("did not expect toasts on normal empty search: %v", okBody)
	}

	// 2. HTTP 200 业务空结果带 toast：透出 toasts 并记录到管理面板事件日志
	toastResp, toastBody := getJSON(t, ts.URL+"/api/v1/search?source="+sourceID+"&q=toast-empty", nil)
	if toastResp.StatusCode != http.StatusOK || len(toastBody["data"].([]any)) != 0 {
		t.Fatalf("expected 200 with toasts, got %d %v", toastResp.StatusCode, toastBody)
	}
	toasts, ok := toastBody["toasts"].([]any)
	if !ok || len(toasts) == 0 || !strings.Contains(fmt.Sprint(toasts[0]), "tab=download") {
		t.Fatalf("expected toast message in search response, got %v", toastBody)
	}

	// 3. 上游 HTTP 401 且解析为空：返回 502 并携带状态码与 toast 原因
	err401Resp, err401Body := getJSON(t, ts.URL+"/api/v1/search?source="+sourceID+"&q=http-401", nil)
	if err401Resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream 401 empty search, got %d %v", err401Resp.StatusCode, err401Body)
	}
	if errMsg := fmt.Sprint(err401Body["error"]); !strings.Contains(errMsg, "401") || !strings.Contains(errMsg, "请先登录") {
		t.Fatalf("unexpected 401 error message: %q", errMsg)
	}

	// 4. 搜索规则 JS 抛错导致为空：返回 502 而非静默空数组
	jsResp, jsBody := getJSON(t, ts.URL+"/api/v1/search?source="+sourceID+"&q=js-boom", nil)
	if jsResp.StatusCode != http.StatusBadGateway || !strings.Contains(fmt.Sprint(jsBody["error"]), "mock rule boom") {
		t.Fatalf("expected 502 on JS search error, got %d %v", jsResp.StatusCode, jsBody)
	}

	// 5. 管理面板事件日志应包含告警与错误记录
	ovResp, ovBody := adminJSON(t, ts.URL, cookie, http.MethodGet, "/admin/api/overview", nil)
	if ovResp.StatusCode != http.StatusOK {
		t.Fatalf("overview failed: %d", ovResp.StatusCode)
	}
	evRaw, _ := json.Marshal(ovBody["events"])
	if !strings.Contains(string(evRaw), "tab=download") || !strings.Contains(string(evRaw), "401") {
		t.Fatalf("expected search warning and error in admin events, got %s", string(evRaw))
	}

	// 6. 目录卷标（isVolume=true 且 url 为空）不应生成无效的 /api/v1/content?...&url= 链接
	tocResp, tocBody := getJSON(t, ts.URL+"/api/v1/toc?source="+sourceID+"&url="+url.QueryEscape(upstream.URL+"/toc"), nil)
	if tocResp.StatusCode != http.StatusOK {
		t.Fatalf("toc failed: %d %v", tocResp.StatusCode, tocBody)
	}
	chs := tocBody["data"].([]any)
	if len(chs) != 2 {
		t.Fatalf("expected 2 toc items, got %d", len(chs))
	}
	vol := chs[0].(map[string]any)
	ch1 := chs[1].(map[string]any)
	if vol["isVolume"] != true || vol["contentApiUrl"] != "" {
		t.Fatalf("expected volume divider to have empty contentApiUrl, got %+v", vol)
	}
	if !strings.Contains(fmt.Sprint(ch1["contentApiUrl"]), "/api/v1/content") {
		t.Fatalf("expected real chapter to have contentApiUrl, got %+v", ch1)
	}
}

func TestComicKeepImgSignedAssetProxyAndImageDecode(t *testing.T) {
	// 合法 1x1 PNG 字节并做 XOR 0x42 混淆模拟加密漫画图
	plainPNG := []byte{
		0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
		0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
		0xDE,
	}
	encryptedPNG := make([]byte, len(plainPNG))
	for i, b := range plainPNG {
		encryptedPNG[i] = b ^ 0x42
	}

	var upstreamURL string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><body><div class="item"><a class="name" href="/comic/1">星海漫画</a><span class="author">画师甲</span></div></body></html>`))
		case "/comic/1":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><body><h1>星海漫画</h1><div class="toc"><a href="/ch/1">第1话 启程</a></div></body></html>`))
		case "/ch/1":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprintf(w, `<html><body><div id="pages"><img data-original="%s/img/1.enc,{&quot;headers&quot;:{&quot;Referer&quot;:&quot;https://custom-ref.example&quot;}}" /></div></body></html>`, upstreamURL)
		case "/img/1.enc":
			if r.Header.Get("Referer") != "https://custom-ref.example" {
				http.Error(w, "hotlink forbidden: "+r.Header.Get("Referer"), http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(encryptedPNG)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	upstreamURL = upstream.URL

	dataDir := t.TempDir()
	ts, srv := newTestRelayServer(t, dataDir, 0)
	// 开启客户端鉴权，验证 /api/v1/asset 走 HMAC 签名且不暴露明文 API Key
	reqAuth := true
	clientKey := "comic-client-key-secret"
	if _, _, err := srv.Cfg.Apply(config.SettingsPatch{
		RequireClientAuth: &reqAuth,
		ClientAPIKey:      &clientKey,
	}); err != nil {
		t.Fatalf("apply client auth config failed: %v", err)
	}

	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")
	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "加密漫画源测试",
		"bookSourceType": legado.BookSourceTypeImage,
		"searchUrl":      upstream.URL + "/search?q={{key}}",
		"ruleSearch": map[string]any{
			"bookList": ".item",
			"name":     "a.name@text",
			"author":   ".author@text",
			"bookUrl":  "a.name@href",
		},
		"ruleBookInfo": map[string]any{
			"name": "h1@text",
		},
		"ruleToc": map[string]any{
			"chapterList": ".toc a",
			"chapterName": "text",
			"chapterUrl":  "href",
		},
		"ruleContent": map[string]any{
			"content":    "#pages@html",
			"imageStyle": "FULL",
			"imageDecode": `
				var out = new Uint8Array(result.length);
				for (var i = 0; i < result.length; i++) out[i] = result[i] ^ 0x42;
				out;
			`,
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import comic source failed: %d", impResp.StatusCode)
	}
	sourceID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)
	authHdr := map[string]string{"Authorization": "Bearer " + clientKey}

	// 1. 搜索返回 type=64 (BookTypeImage)
	sResp, sBody := getJSON(t, ts.URL+"/api/v1/search?source="+sourceID+"&q=星海", authHdr)
	if sResp.StatusCode != http.StatusOK {
		t.Fatalf("comic search failed: %d %v", sResp.StatusCode, sBody)
	}
	book0 := sBody["data"].([]any)[0].(map[string]any)
	if int(book0["type"].(float64)) != legado.BookTypeImage {
		t.Fatalf("expected BookTypeImage (64), got %v", book0["type"])
	}

	// 2. 拉取章节正文：应保留 <img> 并自动重写为带 HMAC 签名的 /api/v1/asset 地址（不含明文 clientKey）
	cResp, cBody := getJSON(t, ts.URL+"/api/v1/content?source="+sourceID+"&url="+url.QueryEscape(upstream.URL+"/ch/1"), authHdr)
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("comic content failed: %d %v", cResp.StatusCode, cBody)
	}
	contentStr := cBody["data"].(map[string]any)["content"].(string)
	if !strings.Contains(contentStr, "/api/v1/asset?") || !strings.Contains(contentStr, "sig=") {
		t.Fatalf("expected rewritten signed /api/v1/asset url in content, got: %s", contentStr)
	}
	if strings.Contains(contentStr, clientKey) {
		t.Fatalf("asset url must not leak plaintext client API key: %s", contentStr)
	}

	// 提取重写后的图片 URL
	start := strings.Index(contentStr, `src="`) + 5
	end := strings.Index(contentStr[start:], `"`)
	assetURL := contentStr[start : start+end]

	// 3. 浏览器裸请求签名后的 /api/v1/asset（不带 Authorization 头）应成功透传 Referer、执行 imageDecode 并返回 PNG
	imgRes, err := http.Get(assetURL)
	if err != nil {
		t.Fatalf("fetch signed asset failed: %v", err)
	}
	imgBytes, _ := io.ReadAll(imgRes.Body)
	_ = imgRes.Body.Close()
	if imgRes.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for signed comic asset, got %d: %s", imgRes.StatusCode, string(imgBytes))
	}
	if !strings.HasPrefix(imgRes.Header.Get("Content-Type"), "image/png") {
		t.Fatalf("expected image/png after decode, got %q", imgRes.Header.Get("Content-Type"))
	}
	if !bytes.Equal(imgBytes, plainPNG) {
		t.Fatalf("decoded png mismatch: got %x want %x", imgBytes, plainPNG)
	}

	// 4. 篡改签名必须被 401 拦截
	tamperedRes, err := http.Get(assetURL + "deadbeef")
	if err != nil {
		t.Fatalf("fetch tampered asset failed: %v", err)
	}
	_ = tamperedRes.Body.Close()
	if tamperedRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on tampered sig, got %d", tamperedRes.StatusCode)
	}
}

func TestCloneSourceIsolationAndDisplayTypeOverride(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "sid=shared-session" {
			http.Error(w, "missing session cookie: "+r.Header.Get("Cookie"), http.StatusUnauthorized)
			return
		}
		mode := r.URL.Query().Get("mode")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/search":
			if mode == "comic" {
				_, _ = w.Write([]byte(`{"list":[{"name":"星海漫画","author":"画师甲","bookUrl":"/book/comic1"}]}`))
			} else {
				_, _ = w.Write([]byte(`{"list":[{"name":"星海小说","author":"作家乙","bookUrl":"/book/novel1"}]}`))
			}
		case "/book/comic1":
			_, _ = w.Write([]byte(`{"name":"星海漫画","author":"画师甲","tocUrl":"/toc/comic1"}`))
		case "/book/novel1":
			_, _ = w.Write([]byte(`{"name":"星海小说","author":"作家乙","tocUrl":"/toc/novel1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	dataDir := t.TempDir()
	ts, _ := newTestRelayServer(t, dataDir, 0)
	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")

	// 1. 导入一个综合源（原类型 0），根据 source.getVariable() 决定搜索模式
	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "综合上游源",
		"bookSourceType": legado.BookSourceTypeText,
		"searchUrl":      upstream.URL + `/search?q={{key}}&mode={{source.getVariable() || "novel"}}`,
		"ruleSearch": map[string]any{
			"bookList": "$.list",
			"name":     "$.name",
			"author":   "$.author",
			"bookUrl":  "$.bookUrl",
		},
		"ruleBookInfo": map[string]any{
			"name":   "$.name",
			"author": "$.author",
			"tocUrl": "$.tocUrl",
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d", impResp.StatusCode)
	}
	origID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)

	// 2. 给原实例写入登录 Cookie 与 sourceVariable="novel"
	uParsed, _ := url.Parse(upstream.URL)
	stResp, _ := adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/sources/"+origID+"/state", map[string]any{
		"cookieDomain": uParsed.Hostname(),
		"cookieValue":  "sid=shared-session",
		"variable":     "novel",
	})
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("patch state failed: %d", stResp.StatusCode)
	}

	// 3. 克隆独立实例：复制登录态，设置对外名 "独立漫画源"、分组 "漫画"、下发类型覆盖 2（漫画）
	cloneResp, cloneBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/"+origID+"/clone", map[string]any{
		"displayName":  "独立漫画源",
		"displayGroup": "漫画",
		"displayType":  legado.BookSourceTypeImage,
		"copyState":    true,
	})
	if cloneResp.StatusCode != http.StatusOK {
		t.Fatalf("clone failed: %d %v", cloneResp.StatusCode, cloneBody)
	}
	cloneSrc := cloneBody["source"].(map[string]any)
	cloneID := cloneSrc["id"].(string)
	if cloneID == "" || cloneID == origID {
		t.Fatalf("expected unique clone ID, got %q (orig=%q)", cloneID, origID)
	}
	if int(cloneSrc["publicType"].(float64)) != legado.BookSourceTypeImage {
		t.Fatalf("expected clone publicType=2, got %v", cloneSrc["publicType"])
	}

	// 4. 仅将克隆实例的 sourceVariable 改为 "comic"；确认原实例仍保持 "novel"（完全状态隔离）
	cstResp, _ := adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/sources/"+cloneID+"/state", map[string]any{
		"variable": "comic",
	})
	if cstResp.StatusCode != http.StatusOK {
		t.Fatalf("patch clone state failed: %d", cstResp.StatusCode)
	}
	origStResp, origStBody := adminJSON(t, ts.URL, cookie, http.MethodGet, "/admin/api/sources/"+origID+"/state", nil)
	if origStResp.StatusCode != http.StatusOK {
		t.Fatalf("get orig state failed: %d", origStResp.StatusCode)
	}
	if origStBody["state"].(map[string]any)["variable"] != "novel" {
		t.Fatalf("orig variable polluted by clone: %+v", origStBody)
	}

	// 5. 验证 /api/v1/sources 与 /api/v1/legado-source 正确输出不同 type 与 imageStyle="FULL"
	_, srcsBody := getJSON(t, ts.URL+"/api/v1/sources", nil)
	pubList := srcsBody["data"].([]any)
	if len(pubList) != 2 {
		t.Fatalf("expected 2 public sources, got %d", len(pubList))
	}
	typeByID := map[string]int{}
	for _, raw := range pubList {
		m := raw.(map[string]any)
		typeByID[m["id"].(string)] = int(m["type"].(float64))
	}
	if typeByID[origID] != legado.BookSourceTypeText || typeByID[cloneID] != legado.BookSourceTypeImage {
		t.Fatalf("unexpected public source types: %+v", typeByID)
	}

	thinRes, err := http.Get(ts.URL + "/api/v1/legado-source?source=" + cloneID)
	if err != nil {
		t.Fatalf("fetch thin source failed: %v", err)
	}
	var thinArr []legado.BookSource
	_ = json.NewDecoder(thinRes.Body).Decode(&thinArr)
	_ = thinRes.Body.Close()
	if len(thinArr) != 1 || thinArr[0].BookSourceType != legado.BookSourceTypeImage || thinArr[0].RuleContent == nil || thinArr[0].RuleContent.ImageStyle != "FULL" {
		t.Fatalf("expected clone thin source type=2 with FULL imageStyle, got %+v", thinArr)
	}

	// 6. 分别搜索原实例与克隆实例：两者均复用复制后的登录 Cookie，但原实例出小说(type=8)、克隆实例出漫画(type=64)
	osResp, osBody := getJSON(t, ts.URL+"/api/v1/search?source="+origID+"&q=星海", nil)
	if osResp.StatusCode != http.StatusOK {
		t.Fatalf("orig search failed: %d %v", osResp.StatusCode, osBody)
	}
	origBook := osBody["data"].([]any)[0].(map[string]any)
	if origBook["name"] != "星海小说" || int(origBook["type"].(float64)) != legado.BookTypeText {
		t.Fatalf("unexpected orig search item: %+v", origBook)
	}

	csResp, csBody := getJSON(t, ts.URL+"/api/v1/search?source="+cloneID+"&q=星海", nil)
	if csResp.StatusCode != http.StatusOK {
		t.Fatalf("clone search failed: %d %v", csResp.StatusCode, csBody)
	}
	cloneBook := csBody["data"].([]any)[0].(map[string]any)
	if cloneBook["name"] != "星海漫画" || int(cloneBook["type"].(float64)) != legado.BookTypeImage {
		t.Fatalf("unexpected clone search item: %+v", cloneBook)
	}

	// 验证 /api/v1/book 也透传覆盖后的 BookTypeImage (64)
	cbResp, cbBody := getJSON(t, cloneBook["bookApiUrl"].(string), nil)
	if cbResp.StatusCode != http.StatusOK {
		t.Fatalf("clone book detail failed: %d %v", cbResp.StatusCode, cbBody)
	}
	if int(cbBody["data"].(map[string]any)["type"].(float64)) != legado.BookTypeImage {
		t.Fatalf("expected clone book detail type=64, got %+v", cbBody["data"])
	}

	// 7. 非法 displayType 返回 400；clearDisplayType=true 恢复原类型
	badResp, _ := adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/sources/"+cloneID, map[string]any{
		"displayType": 99,
	})
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid displayType, got %d", badResp.StatusCode)
	}
	clrResp, clrBody := adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/sources/"+cloneID, map[string]any{
		"clearDisplayType": true,
	})
	if clrResp.StatusCode != http.StatusOK || int(clrBody["source"].(map[string]any)["publicType"].(float64)) != legado.BookSourceTypeText {
		t.Fatalf("expected clearDisplayType to restore 0, got %d %+v", clrResp.StatusCode, clrBody)
	}
}

func TestCloneSourceSharedAuthLiveSyncAndSafeDelete(t *testing.T) {
	var rotated bool
	var lastCookieSeen, lastDeviceSeen, lastAuthSeen string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastCookieSeen = r.Header.Get("Cookie")
		lastDeviceSeen = r.URL.Query().Get("dev")
		lastAuthSeen = r.Header.Get("X-Session")
		mode := r.URL.Query().Get("mode")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if r.URL.Query().Get("rotate") == "1" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "v2", Path: "/"})
			rotated = true
		}
		if mode == "comic" {
			_, _ = w.Write([]byte(`{"list":[{"name":"共享会话漫画","author":"画师","bookUrl":"/c/1"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"list":[{"name":"共享会话小说","author":"作者","bookUrl":"/n/1"}]}`))
	}))
	defer upstream.Close()

	dataDir := t.TempDir()
	ts, _ := newTestRelayServer(t, dataDir, 0)
	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")

	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "单设备限制源",
		"bookSourceType": legado.BookSourceTypeText,
		"searchUrl":      upstream.URL + `/search?q={{key}}&mode={{source.getVariable() || "novel"}}&dev={{java.deviceID()}}&rotate={{key == "renew" ? "1" : "0"}}`,
		"ruleSearch": map[string]any{
			"bookList": "$.list",
			"name":     "$.name",
			"author":   "$.author",
			"bookUrl":  "$.bookUrl",
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	_, impBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	origID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)

	// 1. 为主实例设置固定 DeviceID、初始 Cookie 与 novel 变量
	const pinnedDev = "11223344aabbccdd"
	_, _ = adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/sources/"+origID, map[string]any{
		"deviceId": pinnedDev,
	})
	uParsed, _ := url.Parse(upstream.URL)
	_, _ = adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/sources/"+origID+"/state", map[string]any{
		"cookieDomain": uParsed.Hostname(),
		"cookieValue":  "sid=v1",
		"variable":     "novel",
	})

	// 2. 以默认 shareAuth=true 克隆出漫画实例
	cloneResp, cloneBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/"+origID+"/clone", map[string]any{
		"displayName": "单设备漫画实例",
		"displayType": legado.BookSourceTypeImage,
		"shareAuth":   true,
	})
	if cloneResp.StatusCode != http.StatusOK {
		t.Fatalf("shared-auth clone failed: %d %v", cloneResp.StatusCode, cloneBody)
	}
	cloneSrc := cloneBody["source"].(map[string]any)
	cloneID := cloneSrc["id"].(string)
	if cloneSrc["authSourceId"] != origID {
		t.Fatalf("expected authSourceId=%q, got %v", origID, cloneSrc["authSourceId"])
	}

	// 将克隆实例的 sourceVariable 切为 comic；主实例仍保持 novel
	_, _ = adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/sources/"+cloneID+"/state", map[string]any{
		"variable": "comic",
	})

	// 3. 在主实例触发 Set-Cookie 轮换（sid=v1 -> sid=v2）
	r1, _ := getJSON(t, ts.URL+"/api/v1/search?source="+origID+"&q=renew", nil)
	if r1.StatusCode != http.StatusOK || !rotated {
		t.Fatalf("expected orig renew request 200 + rotated, got %d rotated=%v", r1.StatusCode, rotated)
	}

	// 4. 立即用克隆漫画实例发起搜索：必须实时拿到新 Cookie sid=v2 与完全一致的 DeviceID，且返回漫画结果
	r2, b2 := getJSON(t, ts.URL+"/api/v1/search?source="+cloneID+"&q=check", nil)
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("clone search failed: %d %v", r2.StatusCode, b2)
	}
	if lastCookieSeen != "sid=v2" {
		t.Fatalf("expected clone to live-share rotated cookie sid=v2, got %q", lastCookieSeen)
	}
	if lastDeviceSeen != pinnedDev {
		t.Fatalf("expected clone to share primary deviceId %q, got %q", pinnedDev, lastDeviceSeen)
	}
	if b2["data"].([]any)[0].(map[string]any)["name"] != "共享会话漫画" {
		t.Fatalf("expected comic result from clone, got %+v", b2)
	}

	// 5. 通过克隆实例更新 loginHeader，验证主实例立即同步看到
	_, _ = adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/sources/"+cloneID+"/state", map[string]any{
		"loginHeader": `{"X-Session":"tok-999"}`,
	})
	r3, b3 := getJSON(t, ts.URL+"/api/v1/search?source="+origID+"&q=after-hdr", nil)
	if r3.StatusCode != http.StatusOK || lastAuthSeen != "tok-999" {
		t.Fatalf("expected primary to see loginHeader updated via clone, status=%d X-Session=%q", r3.StatusCode, lastAuthSeen)
	}
	if b3["data"].([]any)[0].(map[string]any)["name"] != "共享会话小说" {
		t.Fatalf("expected primary to stay in novel mode, got %+v", b3)
	}

	// 6. 删除原主实例：克隆实例必须自动继承共享 Cookie、loginHeader 与 DeviceID，无缝继续工作
	delResp, _ := adminJSON(t, ts.URL, cookie, http.MethodDelete, "/admin/api/sources/"+origID, nil)
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("delete orig failed: %d", delResp.StatusCode)
	}
	getCloneResp, getCloneBody := adminJSON(t, ts.URL, cookie, http.MethodGet, "/admin/api/sources/"+cloneID, nil)
	if getCloneResp.StatusCode != http.StatusOK {
		t.Fatalf("get surviving clone failed: %d", getCloneResp.StatusCode)
	}
	if getCloneBody["source"].(map[string]any)["authSourceId"] != nil {
		t.Fatalf("expected surviving clone authSourceId cleared after promotion, got %v", getCloneBody["source"].(map[string]any)["authSourceId"])
	}
	r4, b4 := getJSON(t, ts.URL+"/api/v1/search?source="+cloneID+"&q=after-del", nil)
	if r4.StatusCode != http.StatusOK || lastCookieSeen != "sid=v2" || lastAuthSeen != "tok-999" || lastDeviceSeen != pinnedDev {
		t.Fatalf("surviving clone lost inherited auth after orig delete: status=%d ck=%q auth=%q dev=%q", r4.StatusCode, lastCookieSeen, lastAuthSeen, lastDeviceSeen)
	}
	if b4["data"].([]any)[0].(map[string]any)["name"] != "共享会话漫画" {
		t.Fatalf("surviving clone lost its own comic variable: %+v", b4)
	}
}

func TestAudioStreamingRangeProxyAndSignedURL(t *testing.T) {
	// 构造 64 KiB 伪音频负载用于精确验证 Range 206 切片与 HEAD 长度透传
	audioPayload := make([]byte, 64*1024)
	for i := range audioPayload {
		audioPayload[i] = byte((i*31 + 7) & 0xff)
	}

	var upstreamURL string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write([]byte(`{"list":[{"name":"星海有声书","author":"播音员甲","bookUrl":"/book/1"}]}`))
		case "/book/1":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write([]byte(`{"name":"星海有声书","tocUrl":"/toc/1"}`))
		case "/toc/1":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write([]byte(`{"list":[{"title":"第1集 启航","url":"/ep/1"}]}`))
		case "/ep/1":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			audioRef := upstreamURL + `/media/ep1.mp3,{"headers":{"Referer":"https://audio-ref.example"}}`
			raw, _ := json.Marshal(map[string]any{"url": audioRef})
			_, _ = w.Write(raw)
		case "/media/ep1.mp3":
			if r.Header.Get("Referer") != "https://audio-ref.example" {
				http.Error(w, "hotlink blocked", http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "audio/mpeg")
			http.ServeContent(w, r, "ep1.mp3", time.Unix(1700000000, 0), bytes.NewReader(audioPayload))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	upstreamURL = upstream.URL

	dataDir := t.TempDir()
	ts, srv := newTestRelayServer(t, dataDir, 0)
	reqAuth := true
	clientKey := "audio-client-secret-key"
	if _, _, err := srv.Cfg.Apply(config.SettingsPatch{
		RequireClientAuth: &reqAuth,
		ClientAPIKey:      &clientKey,
	}); err != nil {
		t.Fatalf("apply client auth failed: %v", err)
	}

	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")
	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "有声听书测试源",
		"bookSourceType": legado.BookSourceTypeAudio,
		"searchUrl":      upstream.URL + "/search?q={{key}}",
		"ruleSearch": map[string]any{
			"bookList": "$.list",
			"name":     "$.name",
			"author":   "$.author",
			"bookUrl":  "$.bookUrl",
		},
		"ruleBookInfo": map[string]any{
			"name":   "$.name",
			"tocUrl": "$.tocUrl",
		},
		"ruleToc": map[string]any{
			"chapterList": "$.list",
			"chapterName": "$.title",
			"chapterUrl":  "$.url",
		},
		"ruleContent": map[string]any{
			"content": "$.url",
		},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import audio source failed: %d", impResp.StatusCode)
	}
	sourceID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)
	authHdr := map[string]string{"Authorization": "Bearer " + clientKey}

	// 1. 搜索返回 BookTypeAudio (32)
	sResp, sBody := getJSON(t, ts.URL+"/api/v1/search?source="+sourceID+"&q=星海", authHdr)
	if sResp.StatusCode != http.StatusOK {
		t.Fatalf("audio search failed: %d %v", sResp.StatusCode, sBody)
	}
	book0 := sBody["data"].([]any)[0].(map[string]any)
	if int(book0["type"].(float64)) != legado.BookTypeAudio {
		t.Fatalf("expected BookTypeAudio (32), got %v", book0["type"])
	}

	// 2. 获取章节音频 URL：应自动改写为带 HMAC 签名与 kind=audio 的 /api/v1/asset 地址且不暴露明文 API Key
	cResp, cBody := getJSON(t, ts.URL+"/api/v1/content?source="+sourceID+"&url="+url.QueryEscape(upstream.URL+"/ep/1"), authHdr)
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("audio content failed: %d %v", cResp.StatusCode, cBody)
	}
	audioAssetURL := cBody["data"].(map[string]any)["content"].(string)
	if !strings.Contains(audioAssetURL, "/api/v1/asset?") || !strings.Contains(audioAssetURL, "kind=audio") || !strings.Contains(audioAssetURL, "sig=") {
		t.Fatalf("expected signed kind=audio asset url, got: %s", audioAssetURL)
	}
	if strings.Contains(audioAssetURL, clientKey) {
		t.Fatalf("audio asset url must not leak plaintext API key: %s", audioAssetURL)
	}

	// 3. 模拟浏览器 <audio> 发起 Range: bytes=1024-2047（不带 Authorization 头）
	reqRange, _ := http.NewRequest(http.MethodGet, audioAssetURL, nil)
	reqRange.Header.Set("Range", "bytes=1024-2047")
	rRes, err := http.DefaultClient.Do(reqRange)
	if err != nil {
		t.Fatalf("range request failed: %v", err)
	}
	chunk, _ := io.ReadAll(rRes.Body)
	_ = rRes.Body.Close()
	if rRes.StatusCode != http.StatusPartialContent {
		t.Fatalf("expected 206 Partial Content, got %d (%s)", rRes.StatusCode, string(chunk))
	}
	if rRes.Header.Get("Content-Range") != "bytes 1024-2047/65536" {
		t.Fatalf("unexpected Content-Range: %q", rRes.Header.Get("Content-Range"))
	}
	if !strings.HasPrefix(rRes.Header.Get("Content-Type"), "audio/mpeg") {
		t.Fatalf("unexpected Content-Type: %q", rRes.Header.Get("Content-Type"))
	}
	if !bytes.Equal(chunk, audioPayload[1024:2048]) {
		t.Fatalf("range payload mismatch: len=%d", len(chunk))
	}

	// 4. HEAD 探测返回 200 与完整 Content-Length
	reqHead, _ := http.NewRequest(http.MethodHead, audioAssetURL, nil)
	hRes, err := http.DefaultClient.Do(reqHead)
	if err != nil {
		t.Fatalf("head request failed: %v", err)
	}
	_ = hRes.Body.Close()
	if hRes.StatusCode != http.StatusOK || hRes.Header.Get("Content-Length") != "65536" {
		t.Fatalf("expected HEAD 200 Content-Length=65536, got %d len=%q", hRes.StatusCode, hRes.Header.Get("Content-Length"))
	}

	// 5. 篡改 kind 参数必须因 HMAC 校验失败被 401 拒绝
	tampered := strings.Replace(audioAssetURL, "kind=audio", "kind=image", 1)
	tRes, err := http.Get(tampered)
	if err != nil {
		t.Fatalf("tampered kind request failed: %v", err)
	}
	_ = tRes.Body.Close()
	if tRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on tampered kind, got %d", tRes.StatusCode)
	}
}

func TestEnabledExploreToggleAndTypeFilteredSearch(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/search":
			tab := r.URL.Query().Get("tab")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"list": []map[string]any{{
					"name":    "诡秘之主-" + tab,
					"author":  "乌贼",
					"bookUrl": "http://" + r.Host + "/book/" + tab,
				}},
			})
		case "/explore":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"list": []map[string]any{{
					"name":    "小说榜单书",
					"author":  "作者甲",
					"bookUrl": "http://" + r.Host + "/book/exp",
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	dataDir := t.TempDir()
	ts, _ := newTestRelayServer(t, dataDir, 0)
	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")

	src := map[string]any{
		"bookSourceUrl":  upstream.URL,
		"bookSourceName": "综合主源",
		"bookSourceType": 0,
		"searchUrl":      upstream.URL + `/search?q={{key}}&tab={{source.getVariable() || 'novel'}}`,
		"exploreUrl":     `[{"title":"热门小说","url":"` + upstream.URL + `/explore"}]`,
		"ruleSearch":     map[string]any{"bookList": "$.list", "name": "$.name", "author": "$.author", "bookUrl": "$.bookUrl"},
		"ruleExplore":    map[string]any{"bookList": "$.list", "name": "$.name", "author": "$.author", "bookUrl": "$.bookUrl"},
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d", impResp.StatusCode)
	}
	novelID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)

	// 1. 克隆听书与漫画实例，并显式关闭它们的发现/推荐
	audioResp, audioBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/"+novelID+"/clone", map[string]any{
		"displayName":    "听书频道",
		"displayType":    1,
		"shareAuth":      true,
		"enabledExplore": false,
	})
	if audioResp.StatusCode != http.StatusOK {
		t.Fatalf("clone audio failed: %d %v", audioResp.StatusCode, audioBody)
	}
	audioID := audioBody["source"].(map[string]any)["id"].(string)

	comicResp, comicBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/"+novelID+"/clone", map[string]any{
		"displayName":    "漫画频道",
		"displayType":    2,
		"shareAuth":      true,
		"enabledExplore": false,
	})
	if comicResp.StatusCode != http.StatusOK {
		t.Fatalf("clone comic failed: %d %v", comicResp.StatusCode, comicBody)
	}
	comicID := comicBody["source"].(map[string]any)["id"].(string)

	_, _ = adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/sources/"+audioID+"/state", map[string]any{"variable": "audio"})
	_, _ = adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/sources/"+comicID+"/state", map[string]any{"variable": "comic"})

	// 2. /api/v1/sources 仅主实例 hasExplore=true，听书与漫画克隆均 hasExplore=false
	srcsResp, srcsBody := getJSON(t, ts.URL+"/api/v1/sources", nil)
	if srcsResp.StatusCode != http.StatusOK {
		t.Fatalf("list sources failed: %d", srcsResp.StatusCode)
	}
	hasExploreByID := map[string]bool{}
	for _, raw := range srcsBody["data"].([]any) {
		m := raw.(map[string]any)
		hasExploreByID[m["id"].(string)] = m["hasExplore"].(bool)
	}
	if !hasExploreByID[novelID] || hasExploreByID[audioID] || hasExploreByID[comicID] {
		t.Fatalf("unexpected hasExplore map: %v", hasExploreByID)
	}

	// 3. 关闭发现的克隆调用 /api/v1/explore/kinds 与 /api/v1/explore 返回 403
	kResp, _ := getJSON(t, ts.URL+"/api/v1/explore/kinds?source="+audioID, nil)
	if kResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on disabled explore/kinds, got %d", kResp.StatusCode)
	}
	eResp, _ := getJSON(t, ts.URL+"/api/v1/explore?source="+comicID+"&url="+url.QueryEscape(upstream.URL+"/explore"), nil)
	if eResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on disabled explore, got %d", eResp.StatusCode)
	}

	// 4. /api/v1/legado-source 仅对主实例下发 exploreUrl，听书/漫画薄书源 enabledExplore=false 且无 exploreUrl
	thinRes, err := http.Get(ts.URL + "/api/v1/legado-source")
	if err != nil {
		t.Fatalf("legado-source failed: %v", err)
	}
	var thinList []map[string]any
	_ = json.NewDecoder(thinRes.Body).Decode(&thinList)
	_ = thinRes.Body.Close()
	for _, item := range thinList {
		u := item["bookSourceUrl"].(string)
		exOn, _ := item["enabledExplore"].(bool)
		exURL, _ := item["exploreUrl"].(string)
		if strings.HasSuffix(u, "/"+novelID) && (!exOn || exURL == "") {
			t.Fatalf("expected novel thin source explore enabled, got on=%v url=%q", exOn, exURL)
		}
		if (strings.HasSuffix(u, "/"+audioID) || strings.HasSuffix(u, "/"+comicID)) && (exOn || exURL != "") {
			t.Fatalf("expected cloned thin source explore disabled, got %s on=%v url=%q", u, exOn, exURL)
		}
	}

	// 5. /api/v1/search?source=all&type=audio|comic|text 按类型过滤目标源
	sAudResp, sAudBody := getJSON(t, ts.URL+"/api/v1/search?source=all&type=audio&q=诡秘", nil)
	if sAudResp.StatusCode != http.StatusOK {
		t.Fatalf("type=audio search failed: %d", sAudResp.StatusCode)
	}
	audItems := sAudBody["data"].([]any)
	if len(audItems) != 1 || audItems[0].(map[string]any)["name"].(string) != "诡秘之主-audio" {
		t.Fatalf("expected only audio result, got %v", audItems)
	}

	sComResp, sComBody := getJSON(t, ts.URL+"/api/v1/search?source=all&type=comic&q=诡秘", nil)
	if sComResp.StatusCode != http.StatusOK {
		t.Fatalf("type=comic search failed: %d", sComResp.StatusCode)
	}
	comItems := sComBody["data"].([]any)
	if len(comItems) != 1 || comItems[0].(map[string]any)["name"].(string) != "诡秘之主-comic" {
		t.Fatalf("expected only comic result, got %v", comItems)
	}

	// 6. 通过 PATCH 重新开启漫画实例发现后可正常返回分类
	patchResp, _ := adminJSON(t, ts.URL, cookie, http.MethodPatch, "/admin/api/sources/"+comicID, map[string]any{"enabledExplore": true})
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("re-enable explore patch failed: %d", patchResp.StatusCode)
	}
	kResp2, kBody2 := getJSON(t, ts.URL+"/api/v1/explore/kinds?source="+comicID, nil)
	if kResp2.StatusCode != http.StatusOK || len(kBody2["data"].([]any)) != 1 {
		t.Fatalf("expected re-enabled explore/kinds to succeed, got %d %v", kResp2.StatusCode, kBody2)
	}
}

func TestCrossSiteAssetNoForeignRefererAnd403Fallback(t *testing.T) {
	realPNG := []byte{
		0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
		0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
		0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41,
		0x54, 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
		0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D,
		0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
		0x44, 0xAE, 0x42, 0x60, 0x82,
	}
	fakePlaceholderPNG := append([]byte(nil), realPNG...)
	fakePlaceholderPNG = append(fakePlaceholderPNG, []byte("HOTLINK_PLACEHOLDER")...)

	var sawAuthOnThirdParty atomic.Bool
	// 第三方图床服务器（与书源 host 不同：127.0.0.1 vs https://source-origin.invalid）
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawAuthOnThirdParty.Store(true)
		}
		switch r.URL.Path {
		case "/baozi.png":
			// 模拟包子漫画图床：空 Referer 返回真图，任意外站 Referer 返回 200 盗链占位图
			w.Header().Set("Content-Type", "image/png")
			if r.Header.Get("Referer") != "" {
				_, _ = w.Write(fakePlaceholderPNG)
				return
			}
			_, _ = w.Write(realPNG)
		case "/explicit-ref.png":
			if r.Header.Get("Referer") != "https://m.kanman.com/ch/1" {
				http.Error(w, "bad referer", http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(realPNG)
		case "/need-source-ref.png":
			// 模拟极少数要求书源 Referer 的第三方图床：空 Referer 返回 403，带书源 Referer 放行
			if r.Header.Get("Referer") != "https://source-origin.invalid" {
				http.Error(w, "need source referer", http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(realPNG)
		default:
			http.NotFound(w, r)
		}
	}))
	defer cdn.Close()

	dataDir := t.TempDir()
	ts, _ := newTestRelayServer(t, dataDir, 0)
	cookie := adminLoginCookie(t, ts.URL, "test-admin-secret-token")

	src := map[string]any{
		"bookSourceUrl":  "https://source-origin.invalid",
		"bookSourceName": "跨站图床漫画源",
		"bookSourceType": 2,
		"header":         `{"Referer":"https://source-origin.invalid/","Authorization":"Bearer secret-should-not-leak"}`,
	}
	rawSrc, _ := json.Marshal([]any{src})
	impResp, impBody := adminJSON(t, ts.URL, cookie, http.MethodPost, "/admin/api/sources/import", map[string]any{"text": string(rawSrc)})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d", impResp.StatusCode)
	}
	sourceID := impBody["summary"].(map[string]any)["ids"].([]any)[0].(string)

	// 1. 第三方图床默认不带外站 Referer（避免触发 200 盗链占位图）
	res1, err := http.Get(ts.URL + "/api/v1/asset?source=" + sourceID + "&url=" + url.QueryEscape(cdn.URL+"/baozi.png"))
	if err != nil {
		t.Fatalf("baozi asset failed: %v", err)
	}
	body1, _ := io.ReadAll(res1.Body)
	_ = res1.Body.Close()
	if res1.StatusCode != http.StatusOK || !bytes.Equal(body1, realPNG) {
		t.Fatalf("expected real image without foreign referer, got status=%d len=%d (placeholder len=%d)", res1.StatusCode, len(body1), len(fakePlaceholderPNG))
	}

	// 2. 资源 URL 显式带 ,{"headers":{"Referer":...}} 时必须原样透传
	explicitURL := cdn.URL + `/explicit-ref.png,{"headers":{"Referer":"https://m.kanman.com/ch/1"}}`
	res2, err := http.Get(ts.URL + "/api/v1/asset?source=" + sourceID + "&url=" + url.QueryEscape(explicitURL))
	if err != nil {
		t.Fatalf("explicit referer asset failed: %v", err)
	}
	body2, _ := io.ReadAll(res2.Body)
	_ = res2.Body.Close()
	if res2.StatusCode != http.StatusOK || !bytes.Equal(body2, realPNG) {
		t.Fatalf("expected 200 with explicit URL Referer, got status=%d body=%s", res2.StatusCode, string(body2))
	}

	// 3. 第三方图床在空 Referer 下返回 403 时，自动带书源 Referer 重试并成功
	res3, err := http.Get(ts.URL + "/api/v1/asset?source=" + sourceID + "&url=" + url.QueryEscape(cdn.URL+"/need-source-ref.png"))
	if err != nil {
		t.Fatalf("fallback referer asset failed: %v", err)
	}
	body3, _ := io.ReadAll(res3.Body)
	_ = res3.Body.Close()
	if res3.StatusCode != http.StatusOK || !bytes.Equal(body3, realPNG) {
		t.Fatalf("expected 200 after 403 Referer fallback, got status=%d body=%s", res3.StatusCode, string(body3))
	}

	// 4. 绝不向跨站第三方图床泄露书源的 Authorization 凭据头
	if sawAuthOnThirdParty.Load() {
		t.Fatalf("Authorization header leaked to cross-site third-party CDN!")
	}
}

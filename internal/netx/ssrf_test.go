package netx

import (
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestSSRFIPBlockingAndRedirectCheck(t *testing.T) {
	for _, ip := range []string{
		"127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.10",
		"169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1",
	} {
		if !IsPrivateOrReservedIP(ip) {
			t.Fatalf("expected private/reserved IP: %s", ip)
		}
	}
	if IsPrivateOrReservedIP("93.184.216.34") {
		t.Fatal("public IPv4 should not be private")
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer ts.Close()

	if _, err := Fetch(context.Background(), Request{
		URL: ts.URL, Method: http.MethodGet, FollowRedirects: true,
	}, SSRFPolicy{AllowPrivateNets: false, MaxResponseBytes: 1 << 20, DefaultTimeout: 5 * time.Second}); err == nil {
		t.Fatal("expected SSRF block on direct 127.0.0.1")
	}

	if _, err := Fetch(context.Background(), Request{
		URL: ts.URL, Method: http.MethodGet, FollowRedirects: true,
	}, SSRFPolicy{
		AllowPrivateNets:    false,
		AllowedPrivateHosts: []string{"127.0.0.1"},
		MaxResponseBytes:    1 << 20,
		DefaultTimeout:      5 * time.Second,
	}); err == nil {
		t.Fatal("expected SSRF block on 302 redirect to metadata IP")
	}
}

func TestPooledKeepAliveConnectionReuse(t *testing.T) {
	var mu sync.Mutex
	seenAddrs := make(map[string]int)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenAddrs[r.RemoteAddr]++
		mu.Unlock()
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write([]byte("pooled-keepalive-ok"))
		_ = gz.Close()
	}))
	defer ts.Close()

	policy := SSRFPolicy{
		AllowPrivateNets: true,
		MaxResponseBytes: 1 << 20,
		DefaultTimeout:   5 * time.Second,
	}
	for i := 0; i < 5; i++ {
		resp, err := Fetch(context.Background(), Request{
			URL: ts.URL + "/ping", Method: http.MethodGet, FollowRedirects: true,
		}, policy)
		if err != nil {
			t.Fatalf("fetch %d failed: %v", i, err)
		}
		if string(resp.Body) != "pooled-keepalive-ok" {
			t.Fatalf("unexpected body: %q", string(resp.Body))
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenAddrs) != 1 {
		t.Fatalf("expected all 5 requests to reuse 1 keep-alive TCP connection, saw %d: %v", len(seenAddrs), seenAddrs)
	}
}

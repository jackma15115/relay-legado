package netx

import (
	"context"
	"net/http"
	"net/http/httptest"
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

package config

import (
	"regexp"
	"testing"
)

func TestCORSMatcher(t *testing.T) {
	m, err := CompileCORSMatcher(
		`https://exact.example.com, https://*.pages.dev, http://localhost:*, /^https:\/\/[a-z]{1,4}\.demo\.org$/, re:^https://sub\d+\.test\.io$`,
		true,
	)
	if err != nil {
		t.Fatalf("compile valid CORS failed: %v", err)
	}
	if ao, ok := m.Match("https://exact.example.com"); !ok || ao != "https://exact.example.com" {
		t.Fatalf("exact match failed: %q %v", ao, ok)
	}
	if _, ok := m.Match("https://foo.pages.dev"); !ok {
		t.Fatal("wildcard pages.dev should match")
	}
	if _, ok := m.Match("http://localhost:5173"); !ok {
		t.Fatal("wildcard localhost should match")
	}
	if _, ok := m.Match("https://ab.demo.org"); !ok {
		t.Fatal("regex {1,4} should match ab")
	}
	if _, ok := m.Match("https://abcde.demo.org"); ok {
		t.Fatal("regex {1,4} should reject abcde")
	}
	if _, ok := m.Match("https://sub42.test.io"); !ok {
		t.Fatal("re: prefix should match")
	}
	if _, ok := m.Match("https://evil.example.net"); ok {
		t.Fatal("unlisted origin should be rejected")
	}
	if _, err := CompileCORSMatcher("/[invalid/", true); err == nil {
		t.Fatal("invalid regex should return error")
	}
}

func TestAutoDeviceIDPersistence(t *testing.T) {
	dir := t.TempDir()
	c1 := Load(&Options{DataDir: dir})
	id1 := c1.Snapshot().DeviceID
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(id1) {
		t.Fatalf("expected 16-char lowercase hex deviceID, got %q", id1)
	}
	c2 := Load(&Options{DataDir: dir})
	if c2.Snapshot().DeviceID != id1 {
		t.Fatalf("expected persisted deviceID %q, got %q", id1, c2.Snapshot().DeviceID)
	}
}

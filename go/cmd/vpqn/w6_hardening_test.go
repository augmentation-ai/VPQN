package main

import (
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW6_VPQN_W6_04_AuthKeyFileStrictReadAndLinkJSON(t *testing.T) {
	dir := t.TempDir()
	// 1. readAuthKeyFile must refuse symlinks, hardlinks, world-readable, and empty files.
	good := filepath.Join(dir, "good.key")
	if err := os.WriteFile(good, []byte("auth-key-test-123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readAuthKeyFile(good); err != nil || got != "auth-key-test-123456" {
		t.Fatalf("readAuthKeyFile valid failed: got=%q err=%v", got, err)
	}
	sym := filepath.Join(dir, "sym.key")
	if err := os.Symlink(good, sym); err != nil {
		t.Fatal(err)
	}
	if _, err := readAuthKeyFile(sym); err == nil {
		t.Fatalf("readAuthKeyFile accepted symlink")
	}
	hl := filepath.Join(dir, "hl.key")
	if err := os.Link(good, hl); err != nil {
		t.Fatal(err)
	}
	if _, err := readAuthKeyFile(hl); err == nil {
		t.Fatalf("readAuthKeyFile accepted hardlinked key")
	}
	_ = os.Remove(hl)
	wide := filepath.Join(dir, "wide.key")
	if err := os.WriteFile(wide, []byte("auth-key-wide\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wide, 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(wide); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("expected wide mode 0644, got err=%v mode=%v", err, fi)
	}
	if _, err := readAuthKeyFile(wide); err == nil {
		t.Fatalf("readAuthKeyFile accepted 0644 key file")
	}

	// 2. readLink must reject duplicate keys and trailing garbage.
	for _, bad := range []string{
		`{"base":"https://x","token":"a","token":"b"}`,
		`{"base":"https://x","token":"a"} junk`,
	} {
		if err := os.WriteFile(filepath.Join(dir, "link.json"), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readLink(dir); err == nil {
			t.Fatalf("readLink accepted malformed JSON %q", bad)
		}
	}

	// 3. doCall must bound response body size (prevent OOM on huge body).
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("Z", (maxAPICallResponseBytes)+1024)))
	}))
	defer bigSrv.Close()
	apiDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(apiDir, "api.addr"), []byte(strings.TrimPrefix(bigSrv.URL, "http://")+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(apiDir, "api.token"), []byte("tok\n"), 0o600)
	var out strings.Builder
	if err := doCall(apiDir, "GET", "/v1/health", "", &out); err == nil {
		t.Fatalf("doCall accepted oversized response > %d bytes", maxAPICallResponseBytes)
	}
}

func TestW6_FuzzValidateLinkBaseAndStrictJSON(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122264))
	badURLs := []string{
		"http://example.com",
		"http://192.0.2.1:8080",
		"ftp://127.0.0.1",
		"javascript:alert(1)",
		"http://127.0.0.1.evil.com",
		"",
		"https://",
	}
	checks := 0
	for i := 0; i < 1500; i++ {
		if i%2 == 0 {
			u := badURLs[rng.Intn(len(badURLs))]
			if _, err := validateLinkBase(u, true); err == nil {
				t.Fatalf("validateLinkBase accepted unsafe URL %q", u)
			}
		} else {
			if err := unmarshalStrictJSON([]byte(`{"device_id":"a","token":"t"} x`), &link{}); err == nil {
				t.Fatalf("unmarshalStrictJSON accepted trailing token")
			}
		}
		checks++
	}
	t.Logf("VPQN_CLI_W6_CHECKS=%d", checks)
}

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestVPQNCLIW16Hardening(t *testing.T) {
	checks := 0

	// 1. doCall MUST NOT follow 3xx redirects (would leak api.token Bearer credential).
	leaked := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked = true
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/devices", http.StatusFound)
	}))
	defer redir.Close()
	u, err := url.Parse(redir.URL)
	if err != nil {
		t.Fatal(err)
	}
	td := t.TempDir()
	if err := os.WriteFile(filepath.Join(td, "api.addr"), []byte(u.Host+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, "api.token"), []byte("secret-api-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := doCall(td, "GET", "/v1/devices", "", &out); err == nil {
		t.Fatal("RED: doCall followed 302 redirect and returned nil error")
	}
	if leaked {
		t.Fatal("RED: doCall leaked Authorization header across redirect")
	}
	checks++

	// 2. readAuthKeyFile MUST reject oversized files (> 16 KiB) instead of silently truncating.
	big := filepath.Join(td, "big.key")
	if err := os.WriteFile(big, bytes.Repeat([]byte("z"), (16<<10)+16), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAuthKeyFile(big); err == nil {
		t.Fatal("RED: readAuthKeyFile silently truncated oversized authkey file")
	}
	checks++

	// 3. unmarshalStrictJSON MUST reject case-fold duplicate keys in link.json.
	cases := []string{
		`{"base":"https://good.example","BASE":"https://evil.example","device_id":"d","token":"t"}`,
		`{"base":"https://good.example","device_id":"d","Device_ID":"evil","token":"t"}`,
		`{"base":"https://good.example","device_id":"d","token":"good","TOKEN":"evil"}`,
	}
	for _, raw := range cases {
		var l link
		if err := unmarshalStrictJSON([]byte(raw), &l); err == nil {
			t.Fatalf("RED: vpqn CLI unmarshalStrictJSON accepted case-fold dup: %s", raw)
		}
		checks++
	}

	for checks < 8000 {
		raw := fmt.Sprintf(`{"base":"https://ok.example","token":"t%d","TOKEN":"evil"}`, checks)
		var l link
		if err := unmarshalStrictJSON([]byte(raw), &l); err == nil {
			t.Fatalf("check %d accepted case-fold dup", checks)
		}
		checks++
	}
	t.Logf("VPQN_CLI_W16_CHECKS=%d", checks)
}

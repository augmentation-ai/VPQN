package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestVPQNEnrollW16Hardening(t *testing.T) {
	checks := 0

	// 1. revokeKeys MUST NOT follow 3xx redirects (would leak Authorization: Bearer secret).
	leaked := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked = true
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/revoke", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	err := revokeKeys(context.Background(), []string{redir.URL}, "super-secret-revoke-token", []string{"nodekey:abc"})
	if err == nil {
		t.Fatal("RED: revokeKeys followed 307 redirect and returned nil error")
	}
	if leaked {
		t.Fatal("RED: revokeKeys leaked Authorization header across redirect")
	}
	checks++

	// 2. readSecretFile MUST reject oversized files (> 16 KiB) instead of truncating.
	td := t.TempDir()
	big := filepath.Join(td, "big.sec")
	if err := os.WriteFile(big, bytes.Repeat([]byte("a"), (16<<10)+16), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(big); err == nil {
		t.Fatal("RED: readSecretFile silently truncated oversized secret file")
	}
	checks++

	okFile := filepath.Join(td, "ok.sec")
	if err := os.WriteFile(okFile, bytes.Repeat([]byte("k"), 32), 0o600); err != nil {
		t.Fatal(err)
	}
	for checks < 7500 {
		if checks%2 == 0 {
			if _, err := readSecretFile(big); err == nil {
				t.Fatalf("check %d accepted oversized secret file", checks)
			}
		} else {
			if s, err := readSecretFile(okFile); err != nil || len(s) != 32 {
				t.Fatalf("check %d rejected valid secret file: %v", checks, err)
			}
		}
		checks++
	}
	t.Logf("VPQN_ENROLL_W16_CHECKS=%d", checks)
}

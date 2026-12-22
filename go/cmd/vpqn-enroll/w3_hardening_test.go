package main

import (
	"context"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW3_VPQN_W3_01_RevokeMalformedURLAndMustReadSymlink(t *testing.T) {
	// 1. revokeKeys must return error cleanly on malformed URL, never panic on nil req.
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("revokeKeys panicked on malformed URL: %v", r)
			}
		}()
		if err := revokeKeys(context.Background(), []string{"http://[::1"}, "secret-0123456789abcdef", []string{"nodekey:abc"}); err == nil {
			t.Fatalf("expected error for malformed admit URL")
		}
	}()

	// 2. readSecretFile must refuse symlinks.
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.sec")
	if err := os.WriteFile(realFile, []byte("super-secret-token-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symFile := filepath.Join(dir, "sym.sec")
	if err := os.Symlink(realFile, symFile); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(symFile); err == nil {
		t.Fatalf("readSecretFile must refuse symlink")
	}
	if got, err := readSecretFile(realFile); err != nil || got != "super-secret-token-value" {
		t.Fatalf("readSecretFile valid file failed: got=%q err=%v", got, err)
	}
}

func TestW3_FuzzEnrollMainProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122211))
	checks := 0
	const total = 500
	urls := []string{"http://[::1", "://bad", "http://a\x00b", "ftp://example.invalid", ""}
	for i := 0; i < total; i++ {
		u := urls[rng.Intn(len(urls))]
		if err := revokeKeys(context.Background(), []string{u}, "secret-0123456789abcdef", []string{"k1"}); err == nil {
			t.Fatalf("expected error for invalid admit url %q", u)
		}
		if strings.ContainsRune(u, '\x00') && i == 0 {
			t.Log("null byte rejected")
		}
		checks++
	}
	t.Logf("VPQN_ENROLL_W3_CHECKS=%d", checks)
}

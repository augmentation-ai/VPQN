package main

import (
	"context"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW2_VPQN_W2_01_PostInvalidURLAndWriteLinkSymlink(t *testing.T) {
	// 1. Malformed URL must return an error, never panic on nil req.
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("post() panicked on malformed URL: %v", r)
			}
		}()
		if _, err := post(context.Background(), "http://[::1", "tok", map[string]string{"a": "b"}); err == nil {
			t.Fatalf("expected error for malformed URL")
		}
	}()

	// 2. Unmarshalable body must return an error cleanly.
	if _, err := post(context.Background(), "http://127.0.0.1:1/x", "tok", make(chan int)); err == nil {
		t.Fatalf("expected error for unmarshalable body")
	}

	// 3. writeLink must refuse a symlink planted at link.json.tmp without clobbering the victim.
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("KEEP-ME"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "link.json.tmp")); err != nil {
		t.Fatal(err)
	}
	if err := writeLink(dir, link{Base: "https://example.invalid", DeviceID: "dev1", Token: "t1"}); err == nil {
		t.Fatalf("writeLink must refuse symlink link.json.tmp")
	}
	gotVictim, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotVictim) != "KEEP-ME" {
		t.Fatalf("writeLink clobbered symlink victim: got %q", string(gotVictim))
	}

	// 3b. writeLink must also refuse a hardlink planted at link.json.tmp.
	hlDir := t.TempDir()
	if err := os.Link(victim, filepath.Join(hlDir, "link.json.tmp")); err != nil {
		t.Fatal(err)
	}
	if err := writeLink(hlDir, link{Base: "https://example.invalid", DeviceID: "dev1", Token: "t1"}); err == nil {
		t.Fatalf("writeLink must refuse hardlinked link.json.tmp")
	}
	gotVictim, err = os.ReadFile(victim)
	if err != nil || string(gotVictim) != "KEEP-ME" {
		t.Fatalf("writeLink clobbered hardlink victim: got=%q err=%v", string(gotVictim), err)
	}

	// 4. readLink must refuse a symlink at link.json.
	symDir := t.TempDir()
	target := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(target, []byte(`{"base":"https://example.invalid","device_id":"d","token":"t"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(symDir, "link.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := readLink(symDir); err == nil {
		t.Fatalf("readLink must refuse symlink link.json")
	}
}

func TestW2_FuzzMainCLIProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122201))
	checks := 0
	const total = 500
	schemes := []string{"http://", "https://", "ftp://", "ws://", "file://", ""}
	hosts := []string{"127.0.0.1:8080", "[::1]:9000", "localhost:8000", "127.0.0.2:80", "example.com", "192.0.2.1", "[::1", "bad host", ""}
	for i := 0; i < total; i++ {
		raw := schemes[rng.Intn(len(schemes))] + hosts[rng.Intn(len(hosts))]
		if rng.Intn(4) == 0 {
			raw += "/" + strings.Repeat("a", rng.Intn(12))
		}
		allow := rng.Intn(2) == 0
		got, err := validateLinkBase(raw, allow)
		if err == nil {
			low := strings.ToLower(got)
			if !strings.HasPrefix(low, "https://") {
				if !allow || !strings.HasPrefix(low, "http://") {
					t.Fatalf("unexpected non-https accepted: raw=%q allow=%v got=%q", raw, allow, got)
				}
			}
			if strings.HasSuffix(got, "/") {
				t.Fatalf("trailing slash not stripped: %q", got)
			}
		}
		checks++
	}
	t.Logf("MAIN_W2_CHECKS=%d", checks)
}

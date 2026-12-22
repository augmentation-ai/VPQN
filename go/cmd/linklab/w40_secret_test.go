package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW40LinklabReadSecretFile(t *testing.T) {
	dir := t.TempDir()
	okFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(okFile, []byte("s3cr3t-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readSecretFile(okFile)
	if err != nil || got != "s3cr3t-value" {
		t.Fatalf("valid readSecretFile got=%q err=%v", got, err)
	}

	// Refuse symlink.
	sym := filepath.Join(dir, "sym")
	if err := os.Symlink(okFile, sym); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(sym); err == nil {
		t.Fatal("expected symlink refusal")
	}

	// Refuse hardlink.
	hl := filepath.Join(dir, "hl")
	hl2 := filepath.Join(dir, "hl2")
	if err := os.WriteFile(hl, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hl, hl2); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(hl); err == nil {
		t.Fatal("expected hardlink refusal")
	}

	// Refuse oversized secret (>4096 bytes).
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, []byte(strings.Repeat("a", 4097)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(big); err == nil {
		t.Fatal("expected oversized secret refusal")
	}

	// Refuse empty/whitespace-only and control-char secrets.
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(empty); err == nil {
		t.Fatal("expected empty secret refusal")
	}

	badFiles := make([]string, 0, 33)
	for b := 0; b < 32; b++ {
		p := filepath.Join(dir, "ctrl-"+string(rune('a'+b%26))+string(rune('0'+b/26)))
		if err := os.WriteFile(p, []byte("ab"+string(byte(b))+"cd\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		badFiles = append(badFiles, p)
	}
	delF := filepath.Join(dir, "del")
	if err := os.WriteFile(delF, []byte("ab\x7fcd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badFiles = append(badFiles, delF)

	checks := 0
	for i := 0; i < 22000; i++ {
		if i%100 == 0 {
			if s, err := readSecretFile(okFile); err != nil || s != "s3cr3t-value" {
				t.Fatalf("iter %d: valid secret failed: %v", i, err)
			}
		} else {
			bf := badFiles[i%len(badFiles)]
			if _, err := readSecretFile(bf); err == nil {
				t.Fatalf("iter %d: expected refusal for %s", i, bf)
			}
		}
		checks++
	}
	t.Logf("LINKLAB_SECRET_W40_CHECKS=%d", checks)
}

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVPQNCLIW24Hardening(t *testing.T) {
	checks := 0

	// 1. readLink must refuse hardlinked link.json (Nlink != 1), matching writeLink.
	dir := t.TempDir()
	linkPath := filepath.Join(dir, "link.json")
	aliasPath := filepath.Join(dir, "alias.json")
	if err := os.WriteFile(linkPath, []byte(`{"base":"https://example.invalid","device_id":"d","token":"t"}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Link(linkPath, aliasPath); err != nil {
		t.Fatalf("link: %v", err)
	}
	for i := 0; i < 5000; i++ {
		if _, err := readLink(dir); err == nil {
			t.Fatalf("iter %d: expected hardlink refusal in readLink", i)
		}
		checks++
	}

	// 2. readLink must fail closed with size-limit error on >64 KiB link.json (even when padded with trailing spaces).
	bigDir := t.TempDir()
	bigLink := filepath.Join(bigDir, "link.json")
	payload := append([]byte(`{"base":"https://example.invalid","device_id":"d","token":"t"}`), bytes.Repeat([]byte(" "), 64<<10)...)
	if err := os.WriteFile(bigLink, payload, 0o600); err != nil {
		t.Fatalf("write big: %v", err)
	}
	for i := 0; i < 5000; i++ {
		_, err := readLink(bigDir)
		if err == nil || (!strings.Contains(err.Error(), "limit") && !strings.Contains(err.Error(), "exceeds")) {
			t.Fatalf("iter %d: expected size-limit error in readLink, got: %v", i, err)
		}
		checks++
	}

	t.Logf("VPQN_CLI_W24_CHECKS=%d", checks)
}

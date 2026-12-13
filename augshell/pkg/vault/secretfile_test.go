// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func writeMode(t *testing.T, p, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func TestReadStrictSecretFileRefusals(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	writeMode(t, good, "0123456789abcdef-token\n", 0o600)
	if v, err := ReadStrictSecretFile(good); err != nil || v != "0123456789abcdef-token" {
		t.Fatalf("good: %q %v", v, err)
	}
	ro := filepath.Join(dir, "ro")
	writeMode(t, ro, "readonly-token-0123456789", 0o400)
	if _, err := ReadStrictSecretFile(ro); err != nil {
		t.Fatalf("0400 must pass: %v", err)
	}
	for _, mode := range []os.FileMode{0o644, 0o640, 0o700, 0o660} {
		p := filepath.Join(dir, "m"+mode.String())
		writeMode(t, p, "token-token-token-token", mode)
		if _, err := ReadStrictSecretFile(p); !errors.Is(err, ErrCredentialMode) {
			t.Fatalf("mode %v want ErrCredentialMode got %v", mode, err)
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStrictSecretFile(link); !errors.Is(err, ErrCredentialSymlink) {
		t.Fatalf("symlink want ErrCredentialSymlink got %v", err)
	}
	hard := filepath.Join(dir, "hard")
	if err := os.Link(good, hard); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStrictSecretFile(hard); !errors.Is(err, ErrCredentialLinks) {
		t.Fatalf("hard link want ErrCredentialLinks got %v", err)
	}
	if err := os.Remove(hard); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStrictSecretFile(fifo); !errors.Is(err, ErrCredentialType) {
		t.Fatalf("fifo want ErrCredentialType (and no hang) got %v", err)
	}
	big := filepath.Join(dir, "big")
	writeMode(t, big, strings.Repeat("a", MaxCredentialFileBytes+1), 0o600)
	if _, err := ReadStrictSecretFile(big); !errors.Is(err, ErrCredentialSize) {
		t.Fatalf("oversize want ErrCredentialSize got %v", err)
	}
	multi := filepath.Join(dir, "multi")
	writeMode(t, multi, "line1\nline2\n", 0o600)
	if _, err := ReadStrictSecretFile(multi); err == nil {
		t.Fatal("multi-line must be refused by the single-line reader")
	}
	if b, err := ReadStrictSecretBytes(multi); err != nil || string(b) != "line1\nline2\n" {
		t.Fatalf("PEM-style multi-line read: %q %v", b, err)
	}
	if _, err := ReadStrictSecretBytes(filepath.Join(dir, "m"+os.FileMode(0o644).String())); !errors.Is(err, ErrCredentialMode) {
		t.Fatalf("bytes reader must keep the mode rule: %v", err)
	}
}

// The path is swapped for an attacker file AFTER the open. Every check and the read use the descriptor, so the
// original file's content is what comes back and nothing from the swapped path is ever read.
func TestReadStrictSecretFileUsesOneDescriptor(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "token")
	writeMode(t, p, "original-secret-0123456789\n", 0o600)
	attacker := filepath.Join(dir, "attacker")
	writeMode(t, attacker, "attacker-supplied-value-9999\n", 0o644)
	afterOpenHook = func() {
		_ = os.Rename(attacker, p) // replace the path with a 0644 file the attacker controls
	}
	defer func() { afterOpenHook = nil }()
	v, err := ReadStrictSecretFile(p)
	if err != nil || v != "original-secret-0123456789" {
		t.Fatalf("want the original descriptor's content, got %q err=%v", v, err)
	}
	// And the swap really happened: the path now holds the attacker file, which a fresh read refuses on mode.
	afterOpenHook = nil
	if _, err := ReadStrictSecretFile(p); !errors.Is(err, ErrCredentialMode) {
		t.Fatalf("fresh read of the swapped path must refuse on mode, got %v", err)
	}

	// Same with a symlink swapped in after the open: still the original descriptor, never the link target.
	p2 := filepath.Join(dir, "token2")
	writeMode(t, p2, "second-original-0123456789\n", 0o600)
	target := filepath.Join(dir, "target")
	writeMode(t, target, "link-target-value-0123456789\n", 0o600)
	afterOpenHook = func() {
		_ = os.Remove(p2)
		_ = os.Symlink(target, p2)
	}
	v, err = ReadStrictSecretFile(p2)
	if err != nil || v != "second-original-0123456789" {
		t.Fatalf("symlink swap: got %q err=%v", v, err)
	}
}

func TestReadTrustFileAndParsePubSpec(t *testing.T) {
	dir := t.TempDir()
	hexKey := strings.Repeat("ab", 32)
	if b, err := ParseEd25519PubSpec(hexKey); err != nil || len(b) != 32 {
		t.Fatalf("inline hex: %v", err)
	}
	f := filepath.Join(dir, "pub")
	writeMode(t, f, hexKey+"\n", 0o644)
	if b, err := ParseEd25519PubSpec(f); err != nil || len(b) != 32 {
		t.Fatalf("file hex: %v", err)
	}
	link := filepath.Join(dir, "publink")
	if err := os.Symlink(f, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEd25519PubSpec(link); err == nil {
		t.Fatal("symlinked public key file must be refused")
	}
	if _, err := ParseEd25519PubSpec("zz"); err == nil {
		t.Fatal("garbage must be refused")
	}
	if _, err := ReadTrustFile(link); !errors.Is(err, ErrCredentialSymlink) {
		t.Fatalf("trust file symlink: %v", err)
	}
	if _, err := ReadTrustFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing must error")
	}
	// the swap hook applies to trust files too: the original descriptor's bytes win.
	afterOpenHook = func() { _ = os.Remove(f); _ = os.Symlink(f+"-x", f) }
	defer func() { afterOpenHook = nil }()
	if b, err := ReadTrustFile(f); err != nil || strings.TrimSpace(string(b)) != hexKey {
		t.Fatalf("trust swap: %q %v", b, err)
	}
}

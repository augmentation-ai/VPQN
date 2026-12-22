// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestW3_FuzzVaultSecretFileAndPubSpec(t *testing.T) {
	dir := t.TempDir()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	goodHex := hex.EncodeToString(pub)
	goodFile := filepath.Join(dir, "good.sec")
	if err := os.WriteFile(goodFile, []byte("secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	looseFile := filepath.Join(dir, "loose.sec")
	if err := os.WriteFile(looseFile, []byte("secret-value\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(looseFile); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("expected looseFile mode 0644, got err=%v mode=%v", err, fi)
	}
	symFile := filepath.Join(dir, "sym.sec")
	if err := os.Symlink(goodFile, symFile); err != nil {
		t.Fatal(err)
	}
	fifoFile := filepath.Join(dir, "trap.fifo")
	if err := syscall.Mkfifo(fifoFile, 0o600); err != nil {
		t.Fatal(err)
	}
	hlSrc := filepath.Join(dir, "hl_src.sec")
	if err := os.WriteFile(hlSrc, []byte("hl-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hlDst := filepath.Join(dir, "hl_dst.sec")
	if err := os.Link(hlSrc, hlDst); err != nil {
		t.Fatal(err)
	}

	checks := 0
	const total = 500
	rng := mathrand.New(mathrand.NewPCG(2026122219, 1))
	for i := 0; i < total; i++ {
		switch rng.IntN(6) {
		case 0:
			got, err := ParseEd25519PubSpec(goodHex)
			if err != nil || len(got) != ed25519.PublicKeySize {
				t.Fatalf("valid pubspec rejected: %v", err)
			}
		case 1:
			if _, err := ParseEd25519PubSpec(goodHex[:len(goodHex)-2]); err == nil {
				t.Fatalf("truncated pubspec accepted")
			}
		case 2:
			if _, err := ReadStrictSecretFile(symFile); err == nil {
				t.Fatalf("ReadStrictSecretFile accepted symlink")
			}
		case 3:
			if _, err := ReadStrictSecretFile(looseFile); err == nil {
				t.Fatalf("ReadStrictSecretFile accepted 0644 file")
			}
		case 4:
			if _, err := ReadStrictSecretFile(fifoFile); err == nil {
				t.Fatalf("ReadStrictSecretFile accepted FIFO")
			}
		case 5:
			if _, err := ReadStrictSecretFile(hlDst); err == nil {
				t.Fatalf("ReadStrictSecretFile accepted hardlinked file")
			}
		}
		checks++
	}
	t.Logf("VAULT_W3_CHECKS=%d", checks)
}

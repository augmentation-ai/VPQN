// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	mrand "math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW6_VPQN_W6_06_SecretReCheckNlinkAndPubSpecNUL(t *testing.T) {
	dir := t.TempDir()
	sec := filepath.Join(dir, "sec.key")
	if err := os.WriteFile(sec, []byte("top-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Inject a hardlink creation right after open (before post-read fi2 check) via afterReadHook.
	hl := filepath.Join(dir, "sec.hl")
	afterReadHook = func() {
		_ = os.Link(sec, hl)
	}
	defer func() { afterReadHook = nil }()
	if _, err := ReadStrictSecretFile(sec); err == nil {
		t.Fatalf("ReadStrictSecretFile missed hardlink added during read")
	}
	_ = os.Remove(hl)
	afterReadHook = nil

	// ParseEd25519PubSpec must refuse NUL/control chars immediately.
	if _, err := ParseEd25519PubSpec("bad\x00key"); err == nil {
		t.Fatalf("ParseEd25519PubSpec accepted NUL byte")
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseEd25519PubSpec(hex.EncodeToString(pub)); err != nil || len(got) != 32 {
		t.Fatalf("ParseEd25519PubSpec rejected valid hex key: %v", err)
	}
}

func TestW6_FuzzVaultPubSpecAndSecrets(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122267))
	badSpecs := []string{"", "   ", "zz" + strings.Repeat("0", 62), "ab\x00cd", "short", strings.Repeat("a", 63), strings.Repeat("a", 65)}
	checks := 0
	for i := 0; i < 1500; i++ {
		if i%3 == 0 {
			var raw [32]byte
			for j := range raw {
				raw[j] = byte(rng.Intn(256))
			}
			h := hex.EncodeToString(raw[:])
			if got, err := ParseEd25519PubSpec(h); err != nil || len(got) != 32 {
				t.Fatalf("valid hex rejected: %v", err)
			}
		} else {
			spec := badSpecs[rng.Intn(len(badSpecs))]
			if _, err := ParseEd25519PubSpec(spec); err == nil {
				t.Fatalf("invalid spec %q accepted", spec)
			}
		}
		checks++
	}
	t.Logf("VAULT_W6_CHECKS=%d", checks)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package capability

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	mrand "math/rand"
	"testing"
	"time"
)

func TestW9_VPQN_W9_03_ControlCharsAndNonceHexValidation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_765_000_000, 0).UTC()
	// 1. Mint must reject control characters in principal/nodeID/targetNodeID.
	for _, tc := range [][3]string{
		{"op\nadmin", "a", "b"},
		{"op\x00x", "a", "b"},
		{"op", "a\r", "b"},
		{"op", "a", "b\t"},
	} {
		if _, err := Mint(priv, tc[0], tc[1], tc[2], []string{ScopeFSRead}, now, 5*time.Minute); err == nil {
			t.Fatalf("Mint accepted control char in %q", tc)
		}
	}
	// 2. Verify must reject control chars / bad nonce hex even if re-signed.
	tok, err := Mint(priv, "op", "a", "b", []string{ScopeFSRead}, now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tok.NonceHex = "not-valid-hex"
	tok.SignatureHex = fmt.Sprintf("%x", ed25519.Sign(priv, tok.canonicalBytes()))
	if err := tok.Verify(pub, now.Add(time.Second), "a", "b", ScopeFSRead); err == nil {
		t.Fatalf("Verify accepted invalid NonceHex")
	}
}

func TestW9_FuzzCapabilityControlAndNonce(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_765_000_000, 0).UTC()
	rng := mrand.New(mrand.NewSource(2026122293))
	checks := 0
	for i := 0; i < 3000; i++ {
		ctl := string(rune(rng.Intn(32)))
		if _, err := Mint(priv, "op"+ctl, "node-a", "node-b", []string{ScopeExecReadonly}, now, 5*time.Minute); err == nil {
			t.Fatalf("Mint accepted control char byte %d", ctl[0])
		}
		checks++
	}
	t.Logf("CAPABILITY_W9_CHECKS=%d", checks)
}

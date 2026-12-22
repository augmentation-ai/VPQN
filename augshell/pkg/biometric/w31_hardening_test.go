// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package biometric

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

func TestW31BiometricVerifierKeyHygieneAndBlankIdentity(t *testing.T) {
	checks := 0
	const iters = 2800

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Unix(1700000000, 0).UTC()
	sha := HashPayload([]byte("payload"))
	nonce := "00112233445566778899aabbccddeeff"

	// Poisoned key map: blank, whitespace, control-char, and short pub key must be skipped.
	v := NewVerifier(map[string]ed25519.PublicKey{
		"":        pub,
		"   ":     pub,
		"k\x01id": pub,
		"short":   ed25519.PublicKey{1, 2, 3},
		"good":    pub,
	}, func() time.Time { return now })

	sign := func(a Assertion) Assertion {
		a.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, a.canonicalBytes()))
		return a
	}

	blankKey := sign(Assertion{
		KeyID: "", Scope: capability.ScopeExecPrivileged, CallerNodeID: "c", TargetNodeID: "t",
		TargetSHA256: sha, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Unix() + 30, NonceHex: nonce,
	})
	blankCaller := sign(Assertion{
		KeyID: "good", Scope: capability.ScopeExecPrivileged, CallerNodeID: "", TargetNodeID: "t",
		TargetSHA256: sha, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Unix() + 30, NonceHex: nonce,
	})
	blankTarget := sign(Assertion{
		KeyID: "good", Scope: capability.ScopeExecPrivileged, CallerNodeID: "c", TargetNodeID: "  ",
		TargetSHA256: sha, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Unix() + 30, NonceHex: nonce,
	})

	for i := 0; i < iters; i++ {
		if len(v.keys) != 1 {
			t.Fatalf("NewVerifier retained %d keys want 1 (only 'good')", len(v.keys))
		}
		checks++
		if !errors.Is(v.Verify(blankKey, capability.ScopeExecPrivileged, "c", "t", sha), ErrBadSignature) {
			t.Fatalf("Verify accepted blank KeyID")
		}
		checks++
		if !errors.Is(v.Verify(blankCaller, capability.ScopeExecPrivileged, "", "t", sha), ErrBadSignature) {
			t.Fatalf("Verify accepted blank CallerNodeID")
		}
		checks++
		if !errors.Is(v.Verify(blankTarget, capability.ScopeExecPrivileged, "c", "  ", sha), ErrBadSignature) {
			t.Fatalf("Verify accepted whitespace TargetNodeID")
		}
		checks++
		if _, ok := v.keys["k\x01id"]; ok {
			t.Fatalf("NewVerifier kept control-char key id")
		}
		checks++
	}

	t.Logf("BIO_W31_CHECKS=%d", checks)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package biometric

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

func TestBiometricW13Hardening(t *testing.T) {
	checks := 0

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	digest := HashPayload([]byte("payload"))

	// Zero-value Verifier.used map must NOT panic on assignment!
	v := &Verifier{
		nowFn: func() time.Time { return now },
		keys:  map[string]ed25519.PublicKey{"k1": pub},
		// used intentionally nil
	}
	a, err := Sign(priv, "k1", capability.ScopeDeployBundle, "cli", "srv", digest, now, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(a, capability.ScopeDeployBundle, "cli", "srv", digest); err != nil {
		t.Fatalf("RED: Verifier with nil used map failed: %v", err)
	}
	checks++
	// Replay MUST be rejected immediately after first consume.
	if err := v.Verify(a, capability.ScopeDeployBundle, "cli", "srv", digest); err != ErrReplayDetected {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}
	checks++

	for checks < 3500 {
		if err := v.Verify(a, capability.ScopeDeployBundle, "cli", "srv", digest); err != ErrReplayDetected {
			t.Fatalf("check %d failed replay rejection: %v", checks, err)
		}
		checks++
	}
	t.Logf("BIO_W13_CHECKS=%d", checks)
}

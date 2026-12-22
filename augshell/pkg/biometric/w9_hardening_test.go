// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package biometric

import (
	"crypto/ed25519"
	"crypto/rand"
	"math"
	mrand "math/rand"
	"testing"
	"time"
)

func TestW9_VPQN_W9_04_NilVerifierControlCharsAndOverflowPrune(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sha := HashPayload([]byte("w9"))
	now := time.Unix(1_765_000_000, 0).UTC()
	// 1. Nil Verifier must return error, not panic.
	var nilV *Verifier
	if err := nilV.Verify(Assertion{}, "exec.privileged", "a", "b", sha); err == nil {
		t.Fatalf("nil Verifier.Verify must return error")
	}
	// 2. Sign must reject blank/control-char keyID/caller/target.
	for _, tc := range [][3]string{
		{"", "a", "b"},
		{"k\n1", "a", "b"},
		{"k1", "a\x00", "b"},
		{"k1", "a", "b\r"},
	} {
		if _, err := Sign(priv, tc[0], "exec.privileged", tc[1], tc[2], sha, now, 30*time.Second); err == nil {
			t.Fatalf("Sign accepted unsafe identity %q", tc)
		}
	}
	// 3. Overflow check: cached nonce with exp = math.MaxInt64 - 10 must NOT overflow exp+60 and self-evict!
	v := NewVerifier(map[string]ed25519.PublicKey{"k1": pub}, func() time.Time { return now })
	far := time.Unix(math.MaxInt64-30, 0).UTC()
	vFar := NewVerifier(map[string]ed25519.PublicKey{"k1": pub}, func() time.Time { return far })
	a, err := Sign(priv, "k1", "exec.privileged", "a", "b", sha, far, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := vFar.Verify(a, "exec.privileged", "a", "b", sha); err != nil {
		t.Fatalf("valid far assertion failed: %v", err)
	}
	if err := vFar.Verify(a, "exec.privileged", "a", "b", sha); err == nil {
		t.Fatalf("exp+60 int64 overflow evicted fresh nonce and allowed replay!")
	}
	_ = v
}

func TestW9_FuzzBiometricSignControls(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sha := HashPayload([]byte("w9-fuzz"))
	now := time.Unix(1_765_000_000, 0).UTC()
	rng := mrand.New(mrand.NewSource(2026122294))
	checks := 0
	for i := 0; i < 3000; i++ {
		ctl := string(rune(rng.Intn(32)))
		if _, err := Sign(priv, "k"+ctl, "exec.privileged", "a", "b", sha, now, 30*time.Second); err == nil {
			t.Fatalf("Sign accepted control char %d in keyID", ctl[0])
		}
		checks++
	}
	t.Logf("BIOMETRIC_W9_CHECKS=%d", checks)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package biometric

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math"
	mrand "math/rand"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

// VPQN-W1-02: Biometric Verify must reject int64/time.Duration wrap-around, non-hex nonces, and control chars in commands.
func TestW1_VPQN_W1_02_BiometricTTLOverflowNonceHexAndCtrl(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_765_000_000, 0).UTC()
	v := NewVerifier(map[string]ed25519.PublicKey{"k1": pub}, func() time.Time { return now })
	digest := HashPayload([]byte("payload"))

	badTTLs := [][2]int64{
		{math.MinInt64, 30},
		{-10, math.MaxInt64},
		{now.Unix() - 9_223_372_037, now.Unix() + 10},
		{0, 30},
	}
	for _, pair := range badTTLs {
		a := Assertion{
			KeyID:         "k1",
			Scope:         capability.ScopeExecPrivileged,
			CallerNodeID:  "a",
			TargetNodeID:  "b",
			TargetSHA256:  digest,
			IssuedAtUnix:  pair[0],
			ExpiresAtUnix: pair[1],
			NonceHex:      "00112233445566778899aabbccddeeff",
		}
		if err := v.Verify(a, capability.ScopeExecPrivileged, "a", "b", digest); !errors.Is(err, ErrTTLTooLong) {
			t.Errorf("VPQN-W1-02 iat=%d exp=%d: got %v want ErrTTLTooLong", pair[0], pair[1], err)
		}
	}

	// Non-hex nonce of length 32 must be rejected.
	a, err := Sign(priv, "k1", capability.ScopeExecPrivileged, "a", "b", digest, now, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a.NonceHex = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
	if err := v.Verify(a, capability.ScopeExecPrivileged, "a", "b", digest); !errors.Is(err, ErrReplayDetected) {
		t.Errorf("VPQN-W1-02 non-hex nonce: got %v want ErrReplayDetected", err)
	}

	// Control bytes / NUL in NormalizeCommand must be rejected.
	for _, badArgv := range [][]string{{"echo", "a\x00b"}, {"echo", "a\nb"}, {"echo", "a\x1bb"}, {"echo", "a\x7fb"}} {
		if _, err := NormalizeCommand(badArgv); err == nil {
			t.Errorf("VPQN-W1-02 NormalizeCommand accepted control bytes %q", badArgv)
		}
	}
}

func TestW1_FuzzBiometricProperty(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_765_000_000, 0).UTC()
	v := NewVerifier(map[string]ed25519.PublicKey{"k1": pub}, func() time.Time { return now })
	digest := HashPayload([]byte("x"))
	rng := mrand.New(mrand.NewSource(0x5650514e02))
	checks := 0
	for i := 0; i < 500; i++ {
		iat := rng.Int63()
		if rng.Intn(2) == 0 {
			iat = -iat
		}
		exp := rng.Int63()
		if rng.Intn(2) == 0 {
			exp = -exp
		}
		a := Assertion{
			KeyID:         "k1",
			Scope:         capability.ScopeExecPrivileged,
			CallerNodeID:  "a",
			TargetNodeID:  "b",
			TargetSHA256:  digest,
			IssuedAtUnix:  iat,
			ExpiresAtUnix: exp,
			NonceHex:      "abcdef0123456789abcdef0123456789",
		}
		got := v.Verify(a, capability.ScopeExecPrivileged, "a", "b", digest)
		validTTL := iat > 0 && exp > iat && uint64(exp)-uint64(iat) <= uint64(MaxBiometricTTL/time.Second)
		if !validTTL && !errors.Is(got, ErrTTLTooLong) {
			t.Fatalf("iter %d: iat=%d exp=%d got=%v want ErrTTLTooLong", i, iat, exp, got)
		}
		checks++
	}
	t.Logf("BIOMETRIC_W1_CHECKS=%d", checks)
}

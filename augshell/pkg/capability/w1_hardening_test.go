// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package capability

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math"
	"math/big"
	mrand "math/rand"
	"testing"
	"time"
)

// VPQN-W1-01: Token.Verify must reject TTLs whose int64/time.Duration subtraction wraps around.
func TestW1_VPQN_W1_01_TokenVerifyTTLOverflow(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_765_000_000, 0).UTC()
	cases := []struct {
		name string
		iat  int64
		exp  int64
	}{
		{"min_int64_to_pos", math.MinInt64, 100},
		{"neg_to_near_max", -100, math.MaxInt64},
		{"duration_wrap_exact_ns", 1_765_000_000 - 9_223_372_037, 1_765_000_000 + 60},
		{"duration_wrap_multiple", 0, 18_446_744_074 / 2},
		{"zero_iat", 0, 60},
	}
	for _, tc := range cases {
		tok := Token{
			TokenID:       "cap-overflow",
			Principal:     "op",
			NodeID:        "n1",
			TargetNodeID:  "n2",
			Scopes:        []string{ScopeExecReadonly},
			IssuedAtUnix:  tc.iat,
			ExpiresAtUnix: tc.exp,
			NonceHex:      "00112233445566778899aabbccddeeff",
		}
		err := tok.Verify(pub, now, "n1", "n2", ScopeExecReadonly)
		if !errors.Is(err, ErrTokenBadTTL) {
			t.Errorf("VPQN-W1-01 %s (iat=%d exp=%d): got %v, want ErrTokenBadTTL", tc.name, tc.iat, tc.exp, err)
		}
	}
	// Also test signed token whose duration wraps int64 nanoseconds while now sits inside [iat, exp].
	iat := now.Unix() - 10_000_000_000
	exp := iat + 18_446_744_074
	tok := Token{
		TokenID:       "cap-signed-wrap",
		Principal:     "op",
		NodeID:        "n1",
		TargetNodeID:  "n2",
		Scopes:        []string{ScopeExecReadonly},
		IssuedAtUnix:  iat,
		ExpiresAtUnix: exp,
		NonceHex:      "00112233445566778899aabbccddeeff",
	}
	// Sanity-check big.Int confirms duration exceeds MaxTokenTTL.
	diff := new(big.Int).Sub(big.NewInt(exp), big.NewInt(iat))
	if diff.Cmp(big.NewInt(int64(MaxTokenTTL/time.Second))) <= 0 {
		t.Fatal("bad test fixture")
	}
	tok.SignatureHex = "00"
	_ = priv
	if err := tok.Verify(pub, now, "n1", "n2", ScopeExecReadonly); !errors.Is(err, ErrTokenBadTTL) {
		t.Fatalf("VPQN-W1-01 signed wrap: got %v, want ErrTokenBadTTL", err)
	}
}

func TestW1_FuzzCapabilityProperty(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rng := mrand.New(mrand.NewSource(0x5650514e01))
	now := time.Unix(1_765_000_000, 0).UTC()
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
		tok := Token{
			TokenID:       "cap-fuzz",
			Principal:     "p",
			NodeID:        "a",
			TargetNodeID:  "b",
			Scopes:        []string{ScopeExecReadonly},
			IssuedAtUnix:  iat,
			ExpiresAtUnix: exp,
			NonceHex:      "0123456789abcdef0123456789abcdef",
		}
		got := tok.Verify(pub, now, "a", "b", ScopeExecReadonly)
		validTTL := iat > 0 && exp > iat && uint64(exp)-uint64(iat) <= uint64(MaxTokenTTL/time.Second)
		if !validTTL && !errors.Is(got, ErrTokenBadTTL) {
			t.Fatalf("iter %d: iat=%d exp=%d got=%v want ErrTokenBadTTL", i, iat, exp, got)
		}
		checks++
	}
	// Verify valid mint round-trip + wrong scope fails closed.
	tok, err := Mint(priv, "op", "a", "b", []string{ScopeFSRead}, now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := tok.Verify(pub, now, "a", "b", ScopeFSRead); err != nil {
		t.Fatalf("valid verify: %v", err)
	}
	if err := tok.Verify(pub, now, "a", "b", ScopeExecPrivileged); !errors.Is(err, ErrScopeDenied) {
		t.Fatalf("expected ErrScopeDenied, got %v", err)
	}
	t.Logf("CAPABILITY_W1_CHECKS=%d", checks)
}

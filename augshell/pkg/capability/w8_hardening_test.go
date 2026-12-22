// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package capability

import (
	"crypto/ed25519"
	"crypto/rand"
	mrand "math/rand"
	"testing"
	"time"
)

func TestW8_FuzzCapabilityTTLAndSigTamper(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_765_000_000, 0).UTC()
	rng := mrand.New(mrand.NewSource(2026122286))
	checks := 0
	for i := 0; i < 2000; i++ {
		if i%2 == 0 {
			badTTL := time.Duration(rng.Intn(60)+16) * time.Minute
			if rng.Intn(2) == 0 {
				badTTL = -badTTL
			}
			if _, err := Mint(priv, "op", "caller", "target", []string{ScopeExecReadonly}, now, badTTL); err == nil {
				t.Fatalf("Mint accepted invalid TTL %v", badTTL)
			}
		} else {
			tok, err := Mint(priv, "op", "caller", "target", []string{ScopeFSRead}, now, 5*time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			tok.Principal = "evil"
			if err := tok.Verify(pub, now.Add(time.Second), "caller", "target", ScopeFSRead); err == nil {
				t.Fatalf("Verify accepted tampered principal")
			}
		}
		checks++
	}
	t.Logf("CAPABILITY_W8_CHECKS=%d", checks)
}

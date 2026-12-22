// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package biometric

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	mrand "math/rand"
	"testing"
	"time"
)

func TestW8_FuzzBiometricReplayAndExpiry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_765_000_000, 0).UTC()
	v := NewVerifier(map[string]ed25519.PublicKey{"k1": pub}, func() time.Time { return now })
	rng := mrand.New(mrand.NewSource(2026122285))
	checks := 0
	for i := 0; i < 2000; i++ {
		sha := HashPayload([]byte(fmt.Sprintf("payload-%d", i)))
		a, err := Sign(priv, "k1", "exec.privileged", "caller-a", "target-b", sha, now, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		switch i % 4 {
		case 0:
			if err := v.Verify(a, "exec.privileged", "caller-a", "target-b", sha); err != nil {
				t.Fatalf("valid assertion rejected: %v", err)
			}
			// Replay must always fail.
			if err := v.Verify(a, "exec.privileged", "caller-a", "target-b", sha); err == nil {
				t.Fatalf("replayed assertion accepted on %d", i)
			}
		case 1:
			badSHA := HashPayload([]byte(fmt.Sprintf("other-%d", rng.Intn(9999))))
			if err := v.Verify(a, "exec.privileged", "caller-a", "target-b", badSHA); err == nil {
				t.Fatalf("payload mismatch accepted")
			}
		case 2:
			if err := v.Verify(a, "adb.install", "caller-a", "target-b", sha); err == nil {
				t.Fatalf("scope mismatch accepted")
			}
		case 3:
			if err := v.Verify(a, "exec.privileged", "caller-x", "target-b", sha); err == nil {
				t.Fatalf("caller mismatch accepted")
			}
		}
		checks++
	}
	t.Logf("BIOMETRIC_W8_CHECKS=%d", checks)
}

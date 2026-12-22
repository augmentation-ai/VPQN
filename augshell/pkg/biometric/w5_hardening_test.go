// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package biometric

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	mrand "math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

func TestW5_FuzzBiometricReplayAndRace(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_765_000_000, 0).UTC()
	v := NewVerifier(map[string]ed25519.PublicKey{"k1": pub}, func() time.Time { return now })
	rng := mrand.New(mrand.NewSource(2026122252))
	checks := 0
	const total = 1500
	for i := 0; i < total; i++ {
		d := HashPayload([]byte(fmt.Sprintf("payload-%d", i)))
		a, err := Sign(priv, "k1", capability.ScopeExecPrivileged, "c1", "t1", d, now, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if i%15 == 0 {
			// Concurrent replay race: EXACTLY ONE goroutine may succeed!
			var okCount atomic.Int32
			var wg sync.WaitGroup
			for g := 0; g < 4; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if v.Verify(a, capability.ScopeExecPrivileged, "c1", "t1", d) == nil {
						okCount.Add(1)
					}
				}()
			}
			wg.Wait()
			if okCount.Load() != 1 {
				t.Fatalf("replay race iter %d: expected exactly 1 accept, got %d", i, okCount.Load())
			}
		} else if rng.Intn(3) == 0 {
			wrongD := HashPayload([]byte(fmt.Sprintf("wrong-%d", i)))
			if v.Verify(a, capability.ScopeExecPrivileged, "c1", "t1", wrongD) == nil {
				t.Fatalf("digest mismatch accepted on %d", i)
			}
		} else if err := v.Verify(a, capability.ScopeExecPrivileged, "c1", "t1", d); err != nil {
			t.Fatalf("valid assertion rejected on %d: %v", i, err)
		}
		checks++
	}
	t.Logf("BIOMETRIC_W5_CHECKS=%d", checks)
}

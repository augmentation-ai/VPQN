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

func TestW5_FuzzCapabilityRaceAndBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_765_000_000, 0).UTC()
	rng := mrand.New(mrand.NewSource(2026122251))
	scopes := []string{ScopeExecReadonly, ScopeExecPrivileged, ScopeFSRead, ScopeFSPut, ScopeADBShell}
	checks := 0
	const total = 1500
	for i := 0; i < total; i++ {
		sc := scopes[rng.Intn(len(scopes))]
		otherSC := scopes[(rng.Intn(len(scopes)-1)+1)%len(scopes)]
		if otherSC == sc {
			otherSC = "scope.unknown"
		}
		tok, err := Mint(priv, "op", "caller-a", "target-b", []string{sc}, now, 30*time.Second)
		if err != nil {
			t.Fatalf("Mint failed: %v", err)
		}
		switch i % 5 {
		case 0:
			if err := tok.Verify(pub, now.Add(5*time.Second), "caller-a", "target-b", sc); err != nil {
				t.Fatalf("valid token rejected on %d: %v", i, err)
			}
		case 1:
			if err := tok.Verify(pub, now.Add(5*time.Second), "caller-x", "target-b", sc); err == nil {
				t.Fatalf("cross-caller token accepted on %d", i)
			}
		case 2:
			if err := tok.Verify(pub, now.Add(5*time.Second), "caller-a", "target-x", sc); err == nil {
				t.Fatalf("cross-target token accepted on %d", i)
			}
		case 3:
			if err := tok.Verify(pub, now.Add(5*time.Second), "caller-a", "target-b", otherSC); err == nil {
				t.Fatalf("cross-scope token accepted (%s vs %s)", sc, otherSC)
			}
		case 4:
			if err := tok.Verify(pub, now.Add(31*time.Second), "caller-a", "target-b", sc); err == nil {
				t.Fatalf("expired token accepted on %d", i)
			}
		}
		checks++
	}
	t.Logf("CAPABILITY_W5_CHECKS=%d", checks)
}

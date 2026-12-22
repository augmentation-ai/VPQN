// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package cert

import (
	"fmt"
	mrand "math/rand"
	"testing"
	"time"
)

func TestW5_FuzzCertRevocationAndBounds(t *testing.T) {
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	ca, err := NewCA("w5-ca", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	rng := mrand.New(mrand.NewSource(2026122253))
	checks := 0
	const total = 1000
	badIDs := []string{"", "../bad", "node\x00x", "node with space", "node/slash", "a:b"}
	for i := 0; i < total; i++ {
		if i%4 == 0 {
			id := fmt.Sprintf("node-%d", i)
			if err := ValidateNodeID(id); err != nil {
				t.Fatalf("valid node ID %q rejected: %v", id, err)
			}
			if i%40 == 0 {
				_, leaf, err := ca.Mint(id, 5*time.Minute, []string{"exec.readonly"})
				if err != nil {
					t.Fatalf("Mint failed: %v", err)
				}
				if _, err := ca.VerifyLeaf(leaf, id); err != nil {
					t.Fatalf("VerifyLeaf rejected valid leaf: %v", err)
				}
				ca.Revoke(leaf.SerialNumber)
				if _, err := ca.VerifyLeaf(leaf, id); err == nil {
					t.Fatalf("VerifyLeaf accepted revoked leaf %s", id)
				}
			}
		} else {
			bad := badIDs[rng.Intn(len(badIDs))]
			if err := ValidateNodeID(bad); err == nil {
				t.Fatalf("ValidateNodeID accepted bad ID %q", bad)
			}
		}
		checks++
	}
	t.Logf("CERT_W5_CHECKS=%d", checks)
}

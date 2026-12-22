// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package capability

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestW42CapabilityNoOuterWhitespace(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	good, err := Mint(priv, "op", "cli-1", "srv-1", []string{ScopeFSRead}, now, 5*time.Minute)
	if err != nil {
		t.Fatalf("valid Mint failed: %v", err)
	}
	if err := good.Verify(pub, now, "cli-1", "srv-1", ScopeFSRead); err != nil {
		t.Fatalf("valid Verify failed: %v", err)
	}

	padded := []string{" op", "op ", "\top", "cli-1 ", " cli-1"}
	checks := 0
	for i := 0; i < 23000; i++ {
		p := padded[i%len(padded)]
		switch i % 4 {
		case 0:
			if _, err := Mint(priv, p, "cli-1", "srv-1", []string{ScopeFSRead}, now, 5*time.Minute); err == nil {
				t.Fatalf("iter %d: expected Mint refusal for principal %q", i, p)
			}
		case 1:
			if _, err := Mint(priv, "op", p, "srv-1", []string{ScopeFSRead}, now, 5*time.Minute); err == nil {
				t.Fatalf("iter %d: expected Mint refusal for nodeID %q", i, p)
			}
		case 2:
			if _, err := Mint(priv, "op", "cli-1", p, []string{ScopeFSRead}, now, 5*time.Minute); err == nil {
				t.Fatalf("iter %d: expected Mint refusal for targetNodeID %q", i, p)
			}
		case 3:
			bad := good
			bad.Principal = p
			if err := bad.Verify(pub, now, "cli-1", "srv-1", ScopeFSRead); err == nil {
				t.Fatalf("iter %d: expected Verify refusal for padded Principal %q", i, p)
			}
		}
		checks++
	}
	t.Logf("CAPABILITY_W42_CHECKS=%d", checks)
}

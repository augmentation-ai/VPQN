// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package biometric

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

func TestW41BiometricStrictLowerHexAndNoTrim(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	goodHash := strings.Repeat("a", 64)
	good, err := Sign(priv, "bio-1", capability.ScopeADBInstall, "cli-1", "srv-1", goodHash, now, 30*time.Second)
	if err != nil {
		t.Fatalf("valid Sign failed: %v", err)
	}

	v := NewVerifier(map[string]ed25519.PublicKey{"bio-1": pub}, func() time.Time { return now })

	badHashes := []string{
		strings.Repeat("A", 64),
		" " + goodHash,
		goodHash + " ",
		goodHash + "\n",
	}
	for _, bh := range badHashes {
		if _, err := Sign(priv, "bio-1", capability.ScopeADBInstall, "cli-1", "srv-1", bh, now, 30*time.Second); err == nil {
			t.Fatalf("expected Sign refusal for targetSHA256 %q", bh)
		}
		if err := v.Verify(good, capability.ScopeADBInstall, "cli-1", "srv-1", bh); err == nil {
			t.Fatalf("expected Verify refusal for expectedSHA256 %q", bh)
		}
	}

	badIDs := []string{" bio-1", "bio-1 ", "\tbio-1"}
	for _, id := range badIDs {
		if _, err := Sign(priv, id, capability.ScopeADBInstall, "cli-1", "srv-1", goodHash, now, 30*time.Second); err == nil {
			t.Fatalf("expected Sign refusal for keyID %q", id)
		}
		if _, err := Sign(priv, "bio-1", capability.ScopeADBInstall, id, "srv-1", goodHash, now, 30*time.Second); err == nil {
			t.Fatalf("expected Sign refusal for callerNodeID %q", id)
		}
		if _, err := Sign(priv, "bio-1", capability.ScopeADBInstall, "cli-1", id, goodHash, now, 30*time.Second); err == nil {
			t.Fatalf("expected Sign refusal for targetNodeID %q", id)
		}
	}

	checks := 0
	for i := 0; i < 23000; i++ {
		if i%2 == 0 {
			bh := badHashes[i%len(badHashes)]
			if err := v.Verify(good, capability.ScopeADBInstall, "cli-1", "srv-1", bh); err == nil {
				t.Fatalf("iter %d: expected Verify refusal for %q", i, bh)
			}
		} else {
			bad := good
			bad.KeyID = badIDs[i%len(badIDs)]
			if err := v.Verify(bad, capability.ScopeADBInstall, "cli-1", "srv-1", goodHash); err == nil {
				t.Fatalf("iter %d: expected Verify refusal for padded KeyID %q", i, bad.KeyID)
			}
		}
		checks++
	}
	t.Logf("BIOMETRIC_W41_CHECKS=%d", checks)
}

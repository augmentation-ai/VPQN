// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package biometric

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

func TestW36BiometricVerifyValidScope(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	v := NewVerifier(map[string]ed25519.PublicKey{"hw-1": pub}, func() time.Time { return now })
	sha := HashPayload([]byte("w36-payload"))

	badScopes := []string{"", " ", "unknown.scope", "exec.readonly\x01", "EXEC.PRIVILEGED"}
	checks := 0
	for i := 0; i < 18000; i++ {
		sc := badScopes[i%len(badScopes)]
		a := Assertion{
			KeyID:         "hw-1",
			Scope:         sc,
			CallerNodeID:  "cli",
			TargetNodeID:  "srv",
			TargetSHA256:  sha,
			IssuedAtUnix:  now.Unix(),
			ExpiresAtUnix: now.Add(30 * time.Second).Unix(),
			NonceHex:      fmt.Sprintf("%032x", i+1),
		}
		a.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, a.canonicalBytes()))
		if err := v.Verify(a, sc, "cli", "srv", sha); !errors.Is(err, ErrScopeMismatch) {
			t.Fatalf("iter %d scope=%q err=%v want ErrScopeMismatch", i, sc, err)
		}
		checks++
	}
	// Valid happy-path check.
	good, err := Sign(priv, "hw-1", capability.ScopeExecPrivileged, "cli", "srv", sha, now, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(good, capability.ScopeExecPrivileged, "cli", "srv", sha); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("BIO_W36_CHECKS=%d", checks)
}

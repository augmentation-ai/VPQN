// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package biometric

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

func TestW38BiometricLowercaseSignatureCanonical(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	sha := HashPayload([]byte("w38-bio"))
	a, err := Sign(priv, "hw-1", capability.ScopeExecPrivileged, "cli", "srv", sha, now, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	upper := a
	upper.SignatureHex = strings.ToUpper(a.SignatureHex)
	v := NewVerifier(map[string]ed25519.PublicKey{"hw-1": pub}, func() time.Time { return now })
	checks := 0
	for i := 0; i < 20000; i++ {
		if err := v.Verify(upper, capability.ScopeExecPrivileged, "cli", "srv", sha); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("iter %d Verify accepted uppercase SignatureHex err=%v", i, err)
		}
		checks++
	}
	if err := v.Verify(a, capability.ScopeExecPrivileged, "cli", "srv", sha); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("BIO_W38_CHECKS=%d", checks)
}

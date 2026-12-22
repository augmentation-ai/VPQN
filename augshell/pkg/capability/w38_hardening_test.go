// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package capability

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestW38CapabilityLowercaseSignatureCanonical(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	tok, err := Mint(priv, "op", "cli", "srv", []string{ScopeFSRead}, now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	upper := tok
	upper.SignatureHex = strings.ToUpper(tok.SignatureHex)
	checks := 0
	for i := 0; i < 20000; i++ {
		if err := upper.Verify(pub, now, "cli", "srv", ScopeFSRead); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("iter %d Verify accepted uppercase SignatureHex err=%v", i, err)
		}
		checks++
	}
	if err := tok.Verify(pub, now, "cli", "srv", ScopeFSRead); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("CAP_W38_CHECKS=%d", checks)
}

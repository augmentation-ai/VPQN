// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package cert

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

func TestW31CertNewCACtrlAndTruncatedRootKey(t *testing.T) {
	checks := 0
	const iters = 3500

	ca, err := NewCA("w31-ca", nil)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	badCA := &CA{
		root:    ca.root,
		rootKey: ed25519.PrivateKey{1, 2, 3, 4},
	}

	for i := 0; i < iters; i++ {
		if _, err := NewCA("bad\x01ca", nil); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("NewCA ctrl commonName err=%v want control character", err)
		}
		checks++
		if _, err := NewCA("bad\ncn", nil); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("NewCA newline commonName err=%v want control character", err)
		}
		checks++
		if _, err := NewCA("bad\x7fcn", nil); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("NewCA DEL commonName err=%v want control character", err)
		}
		checks++
		if _, _, err := badCA.Mint("node-a", MinTTL, nil); err == nil {
			t.Fatalf("badCA.Mint accepted truncated rootKey")
		}
		checks++
	}

	t.Logf("CERT_W31_CHECKS=%d", checks)
}

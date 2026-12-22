// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package capability

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestW35CapabilityVerifyDuplicateAndOversizedScopes(t *testing.T) {
	checks := 0
	const iters = 9250

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Unix(1700000000, 0).UTC()
	nonce := "00112233445566778899aabbccddeeff"

	dupTok := Token{
		TokenID: "cap-dup1", Principal: "alice", NodeID: "n1", TargetNodeID: "n2",
		Scopes: []string{ScopeFSRead, ScopeFSRead}, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Unix() + 60, NonceHex: nonce,
	}
	dupTok.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, dupTok.canonicalBytes()))

	manyScopes := make([]string, 65)
	for i := range manyScopes {
		manyScopes[i] = ScopeFSRead
	}
	bigTok := Token{
		TokenID: "cap-big1", Principal: "alice", NodeID: "n1", TargetNodeID: "n2",
		Scopes: manyScopes, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Unix() + 60, NonceHex: nonce,
	}
	bigTok.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, bigTok.canonicalBytes()))

	for i := 0; i < iters; i++ {
		if err := dupTok.Verify(pub, now, "n1", "n2", ScopeFSRead); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("Verify accepted duplicate scopes: err=%v want ErrBadSignature", err)
		}
		checks++

		if err := bigTok.Verify(pub, now, "n1", "n2", ScopeFSRead); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("Verify accepted oversized scope list: err=%v want ErrBadSignature", err)
		}
		checks++
	}

	t.Logf("CAP_W35_CHECKS=%d", checks)
}

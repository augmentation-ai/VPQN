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

func TestW31CapabilityVerifyTokenIDAndBlankIdentity(t *testing.T) {
	checks := 0
	const iters = 2800

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Unix(1700000000, 0).UTC()

	signTok := func(tok Token) Token {
		tok.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, tok.canonicalBytes()))
		return tok
	}

	baseNonce := "00112233445566778899aabbccddeeff"
	badTokens := []Token{
		signTok(Token{TokenID: "", Principal: "alice", NodeID: "n1", TargetNodeID: "n2", Scopes: []string{ScopeFSRead}, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Unix() + 60, NonceHex: baseNonce}),
		signTok(Token{TokenID: "   ", Principal: "alice", NodeID: "n1", TargetNodeID: "n2", Scopes: []string{ScopeFSRead}, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Unix() + 60, NonceHex: baseNonce}),
		signTok(Token{TokenID: "cap-1\x01", Principal: "alice", NodeID: "n1", TargetNodeID: "n2", Scopes: []string{ScopeFSRead}, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Unix() + 60, NonceHex: baseNonce}),
		signTok(Token{TokenID: "cap-1", Principal: "   ", NodeID: "n1", TargetNodeID: "n2", Scopes: []string{ScopeFSRead}, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Unix() + 60, NonceHex: baseNonce}),
		signTok(Token{TokenID: "cap-1", Principal: "alice", NodeID: "", TargetNodeID: "", Scopes: []string{ScopeFSRead}, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Unix() + 60, NonceHex: baseNonce}),
	}

	for i := 0; i < iters; i++ {
		for _, tok := range badTokens {
			err := tok.Verify(pub, now, "", "", ScopeFSRead)
			if !errors.Is(err, ErrBadSignature) {
				t.Fatalf("Verify(TokenID=%q Principal=%q NodeID=%q) err=%v want ErrBadSignature", tok.TokenID, tok.Principal, tok.NodeID, err)
			}
			checks++
		}
	}

	t.Logf("CAP_W31_CHECKS=%d", checks)
}

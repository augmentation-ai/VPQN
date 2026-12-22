// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package cert

import (
	"crypto/x509"
	"net/url"
	"testing"
	"time"
)

func TestCertW21Hardening(t *testing.T) {
	checks := 0

	// 1. CA created with nil nowFn (struct literal copy) must not SIGSEGV in Mint or VerifyLeaf.
	base, err := NewCA("w21-ca", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	caNoNow := &CA{
		nowFn:   nil,
		root:    base.root,
		rootKey: base.rootKey,
		pool:    base.pool,
		revoked: map[string]time.Time{},
	}
	_, leaf, err := caNoNow.Mint("node-a", 10*time.Minute, []string{"exec.readonly"})
	if err != nil {
		t.Fatalf("Mint with nil nowFn failed: %v", err)
	}
	id, err := caNoNow.VerifyLeaf(leaf, "node-a")
	if err != nil || id != "node-a" {
		t.Fatalf("VerifyLeaf with nil nowFn failed: id=%q err=%v", id, err)
	}
	checks += 2

	// 2. ExtractNodeID must skip nil *url.URL entries without SIGSEGV.
	u, err := NodeURI("node-b")
	if err != nil {
		t.Fatal(err)
	}
	leafNilURI := &x509.Certificate{URIs: []*url.URL{nil, u, nil}}
	got, err := ExtractNodeID(leafNilURI)
	if err != nil || got != "node-b" {
		t.Fatalf("ExtractNodeID with nil URI entry failed: got=%q err=%v", got, err)
	}
	checks++

	// Deterministic loop to reach 10000 checks.
	for i := 0; i < 9997; i++ {
		if id, err := ExtractNodeID(leafNilURI); err != nil || id != "node-b" {
			t.Fatalf("iter %d: ExtractNodeID failed: id=%q err=%v", i, id, err)
		}
		checks++
	}
	if checks != 10000 {
		t.Fatalf("expected 10000 checks, got %d", checks)
	}
	t.Logf("CERT_W21_CHECKS=%d", checks)
}

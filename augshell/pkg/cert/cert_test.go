// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package cert

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestEphemeralCertLifecycleSkewExpiryRevocationAndRotation(t *testing.T) {
	var mu sync.Mutex
	cur := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}

	ca, err := NewCA("test-coord-ca", nowFn)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}

	// Out-of-range TTLs MUST fail closed.
	if _, _, err := ca.Mint("node-a", 4*time.Minute, nil); !errors.Is(err, ErrTTLOutOfRange) {
		t.Fatalf("expected ErrTTLOutOfRange for 4m, got %v", err)
	}
	if _, _, err := ca.Mint("node-a", 16*time.Minute, nil); !errors.Is(err, ErrTTLOutOfRange) {
		t.Fatalf("expected ErrTTLOutOfRange for 16m, got %v", err)
	}
	if _, _, err := ca.Mint("../bad", 10*time.Minute, nil); !errors.Is(err, ErrInvalidNodeID) {
		t.Fatalf("expected ErrInvalidNodeID, got %v", err)
	}

	// Valid 10m mint verifies cleanly.
	_, leaf, err := ca.Mint("node-a", 10*time.Minute, []string{"exec.readonly"})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	gotID, err := ca.VerifyLeaf(leaf, "node-a")
	if err != nil || gotID != "node-a" {
		t.Fatalf("VerifyLeaf failed: id=%q err=%v", gotID, err)
	}
	// Wrong expected node ID fails closed.
	if _, err := ca.VerifyLeaf(leaf, "node-b"); err == nil {
		t.Fatalf("expected peer mismatch error")
	}

	// Clock skew: within 30s before NotBefore is accepted; >30s before NotBefore is rejected.
	advance(-20 * time.Second)
	if _, err := ca.VerifyLeaf(leaf, "node-a"); err != nil {
		t.Fatalf("expected 20s clock skew to pass, got %v", err)
	}
	advance(-20 * time.Second) // -40s
	if _, err := ca.VerifyLeaf(leaf, "node-a"); !errors.Is(err, ErrCertNotYet) {
		t.Fatalf("expected ErrCertNotYet at -40s, got %v", err)
	}
	advance(40 * time.Second) // back to 0

	// Expiry: 10m + 20s (within 30s skew) passes; 10m + 40s fails closed.
	advance(10*time.Minute + 20*time.Second)
	if _, err := ca.VerifyLeaf(leaf, "node-a"); err != nil {
		t.Fatalf("expected +20s past NotAfter within skew to pass, got %v", err)
	}
	advance(20 * time.Second) // +40s past NotAfter
	if _, err := ca.VerifyLeaf(leaf, "node-a"); !errors.Is(err, ErrCertExpired) {
		t.Fatalf("expected ErrCertExpired, got %v", err)
	}

	// Revocation rejects even an unexpired cert immediately.
	_, leaf2, err := ca.Mint("node-b", 10*time.Minute, nil)
	if err != nil {
		t.Fatalf("Mint leaf2: %v", err)
	}
	ca.Revoke(leaf2.SerialNumber)
	if _, err := ca.VerifyLeaf(leaf2, "node-b"); !errors.Is(err, ErrCertRevoked) {
		t.Fatalf("expected ErrCertRevoked, got %v", err)
	}

	// AutoRotator rotates automatically within renewLead and on revocation.
	rot, err := NewAutoRotator(ca, "node-rot", 10*time.Minute, 2*time.Minute, []string{"svc.status"})
	if err != nil {
		t.Fatalf("NewAutoRotator: %v", err)
	}
	c1, err := rot.GetCertificate()
	if err != nil || rot.Rotations() != 1 {
		t.Fatalf("initial GetCertificate: err=%v rot=%d", err, rot.Rotations())
	}
	advance(5 * time.Minute)
	c2, err := rot.GetCertificate()
	if err != nil || rot.Rotations() != 1 || c1.Leaf.SerialNumber.Cmp(c2.Leaf.SerialNumber) != 0 {
		t.Fatalf("unexpected early rotation at 5m")
	}
	advance(4 * time.Minute) // now 9m into 10m TTL => inside 2m renewLead
	c3, err := rot.GetCertificate()
	if err != nil || rot.Rotations() != 2 || c1.Leaf.SerialNumber.Cmp(c3.Leaf.SerialNumber) == 0 {
		t.Fatalf("expected auto-rotation at 9m: err=%v rot=%d", err, rot.Rotations())
	}
	// Revoking current cert triggers immediate rotation on next call.
	ca.Revoke(c3.Leaf.SerialNumber)
	c4, err := rot.GetCertificate()
	if err != nil || rot.Rotations() != 3 || c3.Leaf.SerialNumber.Cmp(c4.Leaf.SerialNumber) == 0 {
		t.Fatalf("expected rotation after revoke: err=%v rot=%d", err, rot.Rotations())
	}
}

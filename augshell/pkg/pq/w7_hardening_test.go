// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package pq

import (
	"crypto/tls"
	mrand "math/rand"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/cert"
)

func TestW7_VPQN_W7_01_NilGuardsAndHandshakeComplete(t *testing.T) {
	// 1. Nil HybridKeyPair must return errors instead of panicking.
	var nilKP *HybridKeyPair
	if _, err := nilKP.PublicBundle("node-a"); err == nil {
		t.Fatalf("nil HybridKeyPair.PublicBundle must return error")
	}
	if _, err := nilKP.Decapsulate("node-b", HybridCiphertext{InitiatorNodeID: "node-a"}); err == nil {
		t.Fatalf("nil HybridKeyPair.Decapsulate must return error")
	}
	emptyKP := &HybridKeyPair{}
	if _, err := emptyKP.PublicBundle("node-a"); err == nil {
		t.Fatalf("empty HybridKeyPair.PublicBundle must return error")
	}
	if _, err := emptyKP.Decapsulate("node-b", HybridCiphertext{InitiatorNodeID: "node-a"}); err == nil {
		t.Fatalf("empty HybridKeyPair.Decapsulate must return error")
	}

	// 2. VerifyConnectionPQ must reject HandshakeComplete=false and nil CA.
	ca, err := cert.NewCA("w7-ca", func() time.Time { return time.Now().UTC() })
	if err != nil {
		t.Fatal(err)
	}
	_, leaf, err := ca.Mint("node-a", 5*time.Minute, []string{"exec.readonly"})
	if err != nil {
		t.Fatal(err)
	}
	csIncomplete := tls.ConnectionState{
		Version:           tls.VersionTLS13,
		CurveID:           tls.X25519MLKEM768,
		HandshakeComplete: false,
	}
	if _, err := VerifyConnectionPQ(csIncomplete, ca, "node-a"); err == nil {
		t.Fatalf("VerifyConnectionPQ accepted HandshakeComplete=false")
	}
	csNilCA := tls.ConnectionState{
		Version:           tls.VersionTLS13,
		CurveID:           tls.X25519MLKEM768,
		HandshakeComplete: true,
	}
	if _, err := VerifyConnectionPQ(csNilCA, nil, "node-a"); err == nil {
		t.Fatalf("VerifyConnectionPQ accepted nil CA")
	}
	_ = leaf
}

func TestW7_FuzzPQVerifyState(t *testing.T) {
	ca, err := cert.NewCA("w7-fuzz-ca", func() time.Time { return time.Now().UTC() })
	if err != nil {
		t.Fatal(err)
	}
	rng := mrand.New(mrand.NewSource(2026122271))
	versions := []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}
	curves := []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.X25519, tls.X25519MLKEM768}
	checks := 0
	for i := 0; i < 1500; i++ {
		cs := tls.ConnectionState{
			Version:           versions[rng.Intn(len(versions))],
			CurveID:           curves[rng.Intn(len(curves))],
			HandshakeComplete: rng.Intn(2) == 0,
		}
		if _, err := VerifyConnectionPQ(cs, ca, "node-x"); err == nil {
			t.Fatalf("VerifyConnectionPQ accepted empty-cert state %+v", cs)
		}
		checks++
	}
	t.Logf("PQ_W7_CHECKS=%d", checks)
}

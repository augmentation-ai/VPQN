// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package pq

import (
	"crypto/tls"
	"math/rand"
	"testing"
)

func TestW3_FuzzHybridPQKeyAgreementAndTLSGate(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122218))
	checks := 0
	const total = 1000
	respKP, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := respKP.PublicBundle("node-resp-01")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < total; i++ {
		if i%4 == 0 {
			// Full hybrid ML-KEM-768 + X25519 encaps/decaps roundtrip must agree identically.
			k1, ct, err := Encapsulate("node-init-01", bundle)
			if err != nil {
				t.Fatalf("Encapsulate failed: %v", err)
			}
			k2, err := respKP.Decapsulate("node-resp-01", ct)
			if err != nil {
				t.Fatalf("Decapsulate failed: %v", err)
			}
			if k1 != k2 {
				t.Fatalf("shared key mismatch on iter %d", i)
			}
			// Wrong initiator ID must derive a different key (transcript binding).
			ctBad := ct
			ctBad.InitiatorNodeID = "node-init-02"
			k3, err := respKP.Decapsulate("node-resp-01", ctBad)
			if err != nil || k3 == k1 {
				t.Fatalf("transcript binding failed on iter %d", i)
			}
		} else if i%4 == 1 {
			// Tampered ML-KEM ciphertext must either fail decapsulation or yield a different implicit-reject key.
			k1, ct, err := Encapsulate("node-init-01", bundle)
			if err != nil {
				t.Fatal(err)
			}
			tampered := make([]byte, len(ct.MLKEMCiphertext))
			copy(tampered, ct.MLKEMCiphertext)
			tampered[rng.Intn(len(tampered))] ^= byte(rng.Intn(255) + 1)
			ct.MLKEMCiphertext = tampered
			if k2, err := respKP.Decapsulate("node-resp-01", ct); err == nil && k2 == k1 {
				t.Fatalf("tampered ML-KEM ciphertext matched original key")
			}
		} else if i%4 == 2 {
			// VerifyConnectionPQ must refuse non-TLS-1.3 or non-X25519MLKEM768 handshakes.
			bad := tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.X25519}
			if rng.Intn(2) == 0 {
				bad = tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}
			}
			if _, err := VerifyConnectionPQ(bad, nil, "node-resp-01"); err == nil {
				t.Fatalf("VerifyConnectionPQ accepted non-PQ state: %+v", bad)
			}
		} else {
			// Malformed X25519/ML-KEM lengths must fail closed.
			badB := bundle
			badB.X25519Pub = make([]byte, rng.Intn(31))
			if _, _, err := Encapsulate("node-init-01", badB); err == nil {
				t.Fatalf("Encapsulate accepted truncated X25519 key len=%d", len(badB.X25519Pub))
			}
		}
		checks++
	}
	t.Logf("PQ_W3_CHECKS=%d", checks)
}

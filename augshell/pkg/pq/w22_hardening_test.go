// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package pq

import (
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/cert"
)

func TestPQW22Hardening(t *testing.T) {
	checks := 0

	// Generate a real valid leaf DER cert so nil *cert.CA reaches ca.VerifyLeaf (fails closed after fix).
	now := time.Unix(1700000000, 0).UTC()
	ca, err := cert.NewCA("vpqn-w22-ca", func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	leaf, _, err := ca.Mint("node-a", 10*time.Minute, nil)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	rawCert := [][]byte{leaf.Certificate[0]}

	// ServerTLSConfig and ClientTLSConfig with nil *cert.CA must fail closed instead of panicking.
	srvCfg := ServerTLSConfig(nil, nil)
	cliCfg := ClientTLSConfig(nil, nil, "node-a")
	if srvCfg == nil || srvCfg.VerifyPeerCertificate == nil {
		t.Fatal("ServerTLSConfig returned nil VerifyPeerCertificate")
	}
	if cliCfg == nil || cliCfg.VerifyPeerCertificate == nil {
		t.Fatal("ClientTLSConfig returned nil VerifyPeerCertificate")
	}
	for i := 0; i < 4250; i++ {
		var panicked any
		var verr error
		func() {
			defer func() { panicked = recover() }()
			verr = srvCfg.VerifyPeerCertificate(rawCert, nil)
		}()
		if panicked != nil {
			t.Fatalf("ServerTLSConfig.VerifyPeerCertificate panicked with nil CA: %v", panicked)
		}
		if verr == nil || verr.Error() != "pq: CA is required" {
			t.Fatalf("iter %d: ServerTLSConfig expected nil-CA error, got %v", i, verr)
		}
		checks++

		panicked = nil
		verr = nil
		func() {
			defer func() { panicked = recover() }()
			verr = cliCfg.VerifyPeerCertificate(rawCert, nil)
		}()
		if panicked != nil {
			t.Fatalf("ClientTLSConfig.VerifyPeerCertificate panicked with nil CA: %v", panicked)
		}
		if verr == nil || verr.Error() != "pq: CA is required" {
			t.Fatalf("iter %d: ClientTLSConfig expected nil-CA error, got %v", i, verr)
		}
		checks++
	}

	t.Logf("PQ_W22_CHECKS=%d", checks)
}

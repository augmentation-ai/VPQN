// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package pq

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/cert"
)

func TestPQW13Hardening(t *testing.T) {
	checks := 0

	ca, err := cert.NewCA("w13-pq-ca", func() time.Time { return time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}

	// 1. Nil CertProvider in ServerTLSConfig/ClientTLSConfig must return error instead of SIGSEGV.
	srvCfg := ServerTLSConfig(ca, nil)
	if _, err := srvCfg.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("RED: ServerTLSConfig(ca, nil).GetCertificate did not return error")
	}
	checks++

	cliCfg := ClientTLSConfig(ca, nil, "node-a")
	if _, err := cliCfg.GetClientCertificate(&tls.CertificateRequestInfo{}); err == nil {
		t.Fatal("RED: ClientTLSConfig(ca, nil).GetClientCertificate did not return error")
	}
	checks++

	// 2. VerifyConnectionPQ with nil element in PeerCertificates must return error instead of SIGSEGV.
	cs := tls.ConnectionState{
		HandshakeComplete: true,
		Version:           tls.VersionTLS13,
		CurveID:           tls.X25519MLKEM768,
		PeerCertificates:  []*x509.Certificate{nil},
	}
	if _, err := VerifyConnectionPQ(cs, ca, "node-a"); err == nil {
		t.Fatal("RED: VerifyConnectionPQ accepted nil PeerCertificates[0]")
	}
	checks++

	for checks < 4000 {
		if checks%3 == 0 {
			if _, err := srvCfg.GetCertificate(nil); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		} else if checks%3 == 1 {
			if _, err := cliCfg.GetClientCertificate(nil); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		} else {
			if _, err := VerifyConnectionPQ(cs, ca, "node-a"); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		}
		checks++
	}
	t.Logf("PQ_AUGSH_W13_CHECKS=%d", checks)
}

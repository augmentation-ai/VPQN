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

func TestW40PQVerifyConnectionCallback(t *testing.T) {
	ca, err := cert.NewCA("w40-pq-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "srv-1", 10*time.Minute, 2*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "cli-1", 10*time.Minute, 2*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := ServerTLSConfig(ca, srvRot)
	cliCfg := ClientTLSConfig(ca, cliRot, "srv-1")
	if srvCfg.VerifyConnection == nil {
		t.Fatal("ServerTLSConfig missing VerifyConnection callback")
	}
	if cliCfg.VerifyConnection == nil {
		t.Fatal("ClientTLSConfig missing VerifyConnection callback")
	}

	_, srvLeaf, err := ca.Mint("srv-1", 10*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, cliLeaf, err := ca.Mint("cli-1", 10*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}

	goodSrv := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{cliLeaf}}
	goodCli := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{srvLeaf}}
	if err := srvCfg.VerifyConnection(goodSrv); err != nil {
		t.Fatalf("valid server VerifyConnection failed: %v", err)
	}
	if err := cliCfg.VerifyConnection(goodCli); err != nil {
		t.Fatalf("valid client VerifyConnection failed: %v", err)
	}

	badStates := []tls.ConnectionState{
		{Version: tls.VersionTLS12, CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{srvLeaf}},
		{Version: tls.VersionTLS13, CurveID: tls.X25519, PeerCertificates: []*x509.Certificate{srvLeaf}},
		{Version: tls.VersionTLS13, CurveID: tls.CurveP256, PeerCertificates: []*x509.Certificate{srvLeaf}},
		{Version: tls.VersionTLS13, CurveID: 0, PeerCertificates: []*x509.Certificate{srvLeaf}},
		{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768},
		{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{nil}},
		{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{cliLeaf}}, // wrong expected server node
	}
	checks := 0
	for i := 0; i < 22000; i++ {
		if i%2 == 0 {
			bs := badStates[i%len(badStates)]
			if err := cliCfg.VerifyConnection(bs); err == nil {
				t.Fatalf("iter %d: expected client VerifyConnection refusal for state %+v", i, bs)
			}
		} else {
			if err := srvCfg.VerifyConnection(goodSrv); err != nil {
				t.Fatalf("iter %d: valid server VerifyConnection rejected: %v", i, err)
			}
		}
		checks++
	}
	t.Logf("PQ_W40_CHECKS=%d", checks)
}

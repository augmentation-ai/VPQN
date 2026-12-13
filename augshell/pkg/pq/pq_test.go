// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package pq

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/cert"
)

func TestHybridMLKEM768X25519RoundTripAndNodeBinding(t *testing.T) {
	respKP, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("GenerateHybridKeyPair: %v", err)
	}
	pub, err := respKP.PublicBundle("node-server")
	if err != nil {
		t.Fatalf("PublicBundle: %v", err)
	}
	kInit, ct, err := Encapsulate("node-client", pub)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	kResp, err := respKP.Decapsulate("node-server", ct)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	if kInit != kResp {
		t.Fatalf("hybrid shared keys did not match")
	}
	// Wrong responder identity MUST derive a completely different key.
	kWrong, err := respKP.Decapsulate("node-impostor", ct)
	if err != nil {
		t.Fatalf("Decapsulate wrong id: %v", err)
	}
	if kWrong == kInit {
		t.Fatalf("expected domain-bound key mismatch for different node ID")
	}
}

func TestMandatoryX25519MLKEM768MTLSRefusesClassicalAndWrongNode(t *testing.T) {
	ca, err := cert.NewCA("pq-test-ca", nil)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "srv-node", 10*time.Minute, 2*time.Minute, nil)
	if err != nil {
		t.Fatalf("srvRot: %v", err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "cli-node", 10*time.Minute, 2*time.Minute, nil)
	if err != nil {
		t.Fatalf("cliRot: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", ServerTLSConfig(ca, srvRot))
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err == nil {
					_, _ = tc.Write([]byte("OK"))
				}
			}(c)
		}
	}()

	// 1. Valid PQ client succeeds and negotiates X25519MLKEM768.
	c, err := tls.Dial("tcp", ln.Addr().String(), ClientTLSConfig(ca, cliRot, "srv-node"))
	if err != nil {
		t.Fatalf("valid PQ dial failed: %v", err)
	}
	peerID, err := VerifyConnectionPQ(c.ConnectionState(), ca, "srv-node")
	c.Close()
	if err != nil || peerID != "srv-node" {
		t.Fatalf("VerifyConnectionPQ failed: peer=%q err=%v", peerID, err)
	}

	// 2. Classical-only client MUST be refused fail-closed!
	classicalCfg := ClientTLSConfig(ca, cliRot, "srv-node")
	classicalCfg.CurvePreferences = []tls.CurveID{tls.X25519}
	if c2, err := tls.Dial("tcp", ln.Addr().String(), classicalCfg); err == nil {
		c2.Close()
		t.Fatalf("expected classical-only X25519 client to be rejected")
	}

	// 3. Expected server node mismatch MUST be refused fail-closed!
	if c3, err := tls.Dial("tcp", ln.Addr().String(), ClientTLSConfig(ca, cliRot, "wrong-node")); err == nil {
		c3.Close()
		t.Fatalf("expected wrong server node ID to be rejected")
	}
}

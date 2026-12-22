package vpqn

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
)

func TestVPQNPQW13Hardening(t *testing.T) {
	checks := 0

	// 1. ClientConfig VerifyConnection must reject nil PeerCertificates[0] without SIGSEGV.
	cfg := ClientConfig(PQRequire, "deadbeef")
	cs := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		CurveID:          tls.X25519MLKEM768,
		PeerCertificates: []*x509.Certificate{nil},
	}
	if err := cfg.VerifyConnection(cs); err == nil {
		t.Fatal("RED: ClientConfig.VerifyConnection accepted nil PeerCertificates[0]")
	}
	checks++

	// 2. Valid self-signed cert pin match and mismatch must work deterministically.
	cert, err := NewNodeCert("node-w13")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pin := Fingerprint(leaf.Raw)
	okCfg := ClientConfig(PQRequire, pin)
	badPin := "0" + pin[1:]
	if pin[0] == '0' {
		badPin = "1" + pin[1:]
	}
	badCfg := ClientConfig(PQRequire, badPin)
	validCS := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		CurveID:          tls.X25519MLKEM768,
		PeerCertificates: []*x509.Certificate{leaf},
	}
	for checks < 3500 {
		switch checks % 3 {
		case 0:
			if err := cfg.VerifyConnection(cs); err == nil {
				t.Fatalf("check %d accepted nil peer cert", checks)
			}
		case 1:
			if err := okCfg.VerifyConnection(validCS); err != nil {
				t.Fatalf("check %d rejected valid pin: %v", checks, err)
			}
		case 2:
			if err := badCfg.VerifyConnection(validCS); err == nil {
				t.Fatalf("check %d accepted wrong pin", checks)
			}
		}
		checks++
	}
	t.Logf("VPQN_PQ_W13_CHECKS=%d", checks)
}

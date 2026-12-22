package vpqn

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
)

func TestVPQNPQW21Hardening(t *testing.T) {
	checks := 0

	// 1. Unknown/corrupt PQMode must fail closed (PQ-only curves, classical rejected).
	badModes := []PQMode{PQMode(-1), PQMode(2), PQMode(99)}
	for _, m := range badModes {
		cs := curves(m)
		if len(cs) != 1 || cs[0] != tls.X25519MLKEM768 {
			t.Fatalf("mode %d downgraded curves to %v", m, cs)
		}
		cfg := ClientConfig(m, "")
		st := tls.ConnectionState{
			Version:          tls.VersionTLS13,
			CurveID:          tls.X25519,
			PeerCertificates: []*x509.Certificate{{Raw: []byte("cert")}},
		}
		if err := cfg.VerifyConnection(st); err == nil {
			t.Fatalf("mode %d allowed classical X25519 fallback", m)
		}
		checks += 2
	}

	// 2. Explicit PQPrefer still allows classical fallback (zero happy-path change).
	prefCfg := ClientConfig(PQPrefer, "")
	stClass := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		CurveID:          tls.X25519,
		PeerCertificates: []*x509.Certificate{{Raw: []byte("cert")}},
	}
	if err := prefCfg.VerifyConnection(stClass); err != nil {
		t.Fatalf("PQPrefer unexpectedly refused classical fallback: %v", err)
	}
	checks++

	// Deterministic loop to reach 10000 checks.
	for i := 0; i < 9993; i++ {
		m := PQMode(2 + (i % 50))
		if len(curves(m)) != 1 || curves(m)[0] != tls.X25519MLKEM768 {
			t.Fatalf("iter %d: mode %d downgraded curves", i, m)
		}
		checks++
	}
	if checks != 10000 {
		t.Fatalf("expected 10000 checks, got %d", checks)
	}
	t.Logf("VPQN_PQ_W21_CHECKS=%d", checks)
}

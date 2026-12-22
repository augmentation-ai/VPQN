package vpqn

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
)

func TestW31VPQNPQPinFormatValidation(t *testing.T) {
	checks := 0
	const iters = 3500

	cert, err := NewNodeCert("node-w31")
	if err != nil {
		t.Fatalf("NewNodeCert: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	validPin := Fingerprint(leaf.Raw)
	cs := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		CurveID:          tls.X25519MLKEM768,
		PeerCertificates: []*x509.Certificate{leaf},
	}

	badPins := []string{
		"short",
		strings.ToUpper(validPin),
		strings.Repeat("g", 64),
		validPin[:63] + "\x01",
	}

	cfgs := make([]*tls.Config, len(badPins))
	for j, bp := range badPins {
		cfgs[j] = ClientConfig(PQRequire, bp)
	}

	for i := 0; i < iters; i++ {
		for j, cfg := range cfgs {
			err := cfg.VerifyConnection(cs)
			if err == nil || !strings.Contains(err.Error(), "invalid certificate pin format") {
				t.Fatalf("badPin[%d]=%q err=%v want invalid certificate pin format", j, badPins[j], err)
			}
			checks++
		}
	}

	t.Logf("VPQN_PQ_W31_CHECKS=%d", checks)
}

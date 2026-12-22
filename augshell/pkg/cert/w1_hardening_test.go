// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package cert

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	mrand "math/rand"
	"net/url"
	"testing"
	"time"
)

// VPQN-W1-04: Ambiguous multi-node SPIFFE SANs, IsCA leaf certs, and control chars in scopes must fail closed.
func TestW1_VPQN_W1_04_AmbiguousSANIsCAAndScopeCtrl(t *testing.T) {
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	ca, err := NewCA("w1-ca", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	// 1. Conflicting double spiffe://vpqn.local/node/ URIs must fail ExtractNodeID & VerifyLeaf.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	tmplMulti := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "node-a"},
		NotBefore:             now,
		NotAfter:              now.Add(10 * time.Minute),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs: []*url.URL{
			{Scheme: "spiffe", Host: "vpqn.local", Path: "/node/node-a"},
			{Scheme: "spiffe", Host: "vpqn.local", Path: "/node/node-b"},
		},
	}
	derMulti, err := x509.CreateCertificate(rand.Reader, tmplMulti, ca.root, pub, ca.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leafMulti, err := x509.ParseCertificate(derMulti)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := ExtractNodeID(leafMulti); err == nil {
		t.Errorf("VPQN-W1-04 ExtractNodeID accepted ambiguous double SAN (returned %q)", id)
	}
	if _, err := ca.VerifyLeaf(leafMulti, "node-a"); err == nil {
		t.Errorf("VPQN-W1-04 VerifyLeaf accepted ambiguous double SAN")
	}

	// 2. IsCA: true leaf cert signed by CA must be rejected.
	tmplCA := &x509.Certificate{
		SerialNumber:          big.NewInt(8),
		Subject:               pkix.Name{CommonName: "node-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(10 * time.Minute),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		URIs: []*url.URL{
			{Scheme: "spiffe", Host: "vpqn.local", Path: "/node/node-ca"},
		},
	}
	derCA, err := x509.CreateCertificate(rand.Reader, tmplCA, ca.root, pub, ca.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCA, err := x509.ParseCertificate(derCA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.VerifyLeaf(leafCA, "node-ca"); err == nil {
		t.Errorf("VPQN-W1-04 VerifyLeaf accepted IsCA=true leaf certificate")
	}

	// 3. Control chars in Mint scopes must be rejected.
	if _, _, err := ca.Mint("node-a", 10*time.Minute, []string{"exec.readonly\x00bad"}); err == nil {
		t.Errorf("VPQN-W1-04 Mint accepted NUL in scope")
	}
	if _, _, err := ca.Mint("node-a", 10*time.Minute, []string{"exec.readonly\r\ninjected"}); err == nil {
		t.Errorf("VPQN-W1-04 Mint accepted CRLF in scope")
	}
}

func TestW1_FuzzCertAndNodeIDProperty(t *testing.T) {
	rng := mrand.New(mrand.NewSource(0x5650514e04))
	chars := "abcdefghijklmnopqrstuvwxyz0123456789._-/\\\x00\n\x1b "
	checks := 0
	for i := 0; i < 500; i++ {
		n := rng.Intn(80)
		buf := make([]byte, n)
		for j := range buf {
			buf[j] = chars[rng.Intn(len(chars))]
		}
		id := string(buf)
		err := ValidateNodeID(id)
		if err == nil {
			if len(id) == 0 || len(id) > 63 {
				t.Fatalf("accepted bad length nodeID %q", id)
			}
			for k := 0; k < len(id); k++ {
				if id[k] < 0x20 || id[k] == '/' || id[k] == '\\' || id[k] == ' ' {
					t.Fatalf("accepted unsafe char in nodeID %q", id)
				}
			}
		}
		checks++
	}
	t.Logf("CERT_W1_CHECKS=%d", checks)
}

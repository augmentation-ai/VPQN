// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/cert"
	"strings"
)

func TestW40VaultClientMintTLSCertBinding(t *testing.T) {
	ca, err := cert.NewCA("w40-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	goodPair, _, err := ca.Mint("node-want", 10*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrongPair, _, err := ca.Mint("node-other", 10*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	encodePair := func(certDER []byte, key any) (string, string) {
		cb := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
		kb, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		kp := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
		return string(cb), string(kp)
	}
	goodCertPEM, goodKeyPEM := encodePair(goodPair.Certificate[0], goodPair.PrivateKey)
	wrongCertPEM, wrongKeyPEM := encodePair(wrongPair.Certificate[0], wrongPair.PrivateKey)

	// Self-signed CA cert to confirm IsCA leaf refusal.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "fake-ca"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(10 * time.Minute),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCertPEM, caKeyPEM := encodePair(caDER, caKey)

	// Overlong lifetime leaf (MaxTTL + 2m).
	longKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeURI, err := cert.NodeURI("node-want")
	if err != nil {
		t.Fatal(err)
	}
	longTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "node-want"},
		NotBefore:             now,
		NotAfter:              now.Add(cert.MaxTTL + 2*time.Minute),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		URIs:                  []*url.URL{nodeURI},
	}
	longDER, err := x509.CreateCertificate(rand.Reader, longTmpl, longTmpl, &longKey.PublicKey, longKey)
	if err != nil {
		t.Fatal(err)
	}
	longCertPEM, longKeyPEM := encodePair(longDER, longKey)

	mode := "good"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var resp MintCertResponse
		switch mode {
		case "good":
			resp = MintCertResponse{CertPEM: goodCertPEM, KeyPEM: goodKeyPEM}
		case "wrong":
			resp = MintCertResponse{CertPEM: wrongCertPEM, KeyPEM: wrongKeyPEM}
		case "ca":
			resp = MintCertResponse{CertPEM: caCertPEM, KeyPEM: caKeyPEM}
		case "long":
			resp = MintCertResponse{CertPEM: longCertPEM, KeyPEM: longKeyPEM}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	c := &Client{
		baseURL:     srv.URL,
		bearerToken: "tok-mnt-" + strings.Repeat("h", 16),
		httpClient:  srv.Client(),
	}

	if _, _, err := c.MintTLSCert(context.Background(), "node-want", 10*time.Minute, nil); err != nil {
		t.Fatalf("expected valid MintTLSCert, got %v", err)
	}
	for _, m := range []string{"wrong", "ca", "long"} {
		mode = m
		if _, _, err := c.MintTLSCert(context.Background(), "node-want", 10*time.Minute, nil); err == nil {
			t.Fatalf("mode %s: expected MintTLSCert refusal", m)
		}
	}

	checks := 0
	for i := 0; i < 22000; i++ {
		if i%2 == 0 {
			var leaf *x509.Certificate
			switch i % 6 {
			case 0:
				leaf = wrongPair.Leaf
			case 2:
				leaf, _ = x509.ParseCertificate(caDER)
			case 4:
				leaf, _ = x509.ParseCertificate(longDER)
			}
			if err := validateMintedLeaf(leaf, "node-want"); err == nil {
				t.Fatalf("iter %d: expected validateMintedLeaf refusal", i)
			}
		} else {
			if err := validateMintedLeaf(goodPair.Leaf, "node-want"); err != nil {
				t.Fatalf("iter %d: valid leaf rejected: %v", i, err)
			}
		}
		checks++
	}
	t.Logf("VAULT_MINT_BIND_W40_CHECKS=%d", checks)
}

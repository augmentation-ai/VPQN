// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package cert

import (
	"crypto/x509"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestW36CertOpaqueTrailingPEMAndRotatorValidation(t *testing.T) {
	ca, err := NewCA("w36-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := ca.ExportCertPEM()
	withTrailing := append(append([]byte(nil), caPEM...), []byte("GARBAGE")...)
	withHeader := []byte(strings.Replace(string(caPEM), "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nX-Test: 1\n", 1))
	leaf := &x509.Certificate{
		URIs: []*url.URL{
			{Scheme: NodeURIScheme, Host: NodeURIHost, Path: NodeURIPathPref + "node-a", Opaque: "opaque-spoof"},
		},
	}

	checks := 0
	for i := 0; i < 18000; i++ {
		switch i % 4 {
		case 0:
			if _, err := ExtractNodeID(leaf); !errors.Is(err, ErrMissingNodeID) {
				t.Fatalf("iter %d ExtractNodeID opaque err=%v want ErrMissingNodeID", i, err)
			}
		case 1:
			if _, err := LoadVerifyCA(withTrailing, nil); err == nil {
				t.Fatalf("iter %d LoadVerifyCA accepted trailing garbage", i)
			}
		case 2:
			if _, err := LoadVerifyCA(withHeader, nil); err == nil {
				t.Fatalf("iter %d LoadVerifyCA accepted PEM header", i)
			}
		case 3:
			if _, err := NewAutoRotator(ca, "bad\x01id", 10*time.Minute, time.Minute, nil); !errors.Is(err, ErrInvalidNodeID) {
				t.Fatalf("iter %d NewAutoRotator err=%v want ErrInvalidNodeID", i, err)
			}
		}
		checks++
	}
	// Trailing whitespace on PEM must still be accepted.
	if _, err := LoadVerifyCA(append(append([]byte(nil), caPEM...), []byte("\n\n  \n")...), nil); err != nil {
		t.Fatalf("happy path trailing whitespace rejected: %v", err)
	}
	t.Logf("CERT_W36_CHECKS=%d", checks)
}

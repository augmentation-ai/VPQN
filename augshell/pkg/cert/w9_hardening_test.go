// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package cert

import (
	"crypto/x509"
	"fmt"
	mrand "math/rand"
	"net/url"
	"testing"
	"time"
)

func TestW9_VPQN_W9_02_NilCAAndSPIFFESANStrict(t *testing.T) {
	// 1. Nil CA must return errors instead of panicking.
	var nilCA *CA
	if _, _, err := nilCA.Mint("node-a", 5*time.Minute, nil); err == nil {
		t.Fatalf("nil CA.Mint must return error")
	}
	if _, err := nilCA.VerifyLeaf(nil, "node-a"); err == nil {
		t.Fatalf("nil CA.VerifyLeaf must return error")
	}
	zeroCA := &CA{}
	if _, err := zeroCA.VerifyLeaf(&x509.Certificate{}, "node-a"); err == nil {
		t.Fatalf("zero CA.VerifyLeaf must return error")
	}

	// 2. ExtractNodeID must reject query, fragment, userinfo, and port on spiffe:// URI.
	for _, rawURI := range []string{
		"spiffe://vpqn.local/node/alice?evil=1",
		"spiffe://vpqn.local/node/alice#frag",
		"spiffe://user" + "@" + "vpqn.local/node/alice",
		"spiffe://vpqn.local:8443/node/alice",
	} {
		u, err := url.Parse(rawURI)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{URIs: []*url.URL{u}}
		if id, err := ExtractNodeID(leaf); err == nil {
			t.Fatalf("ExtractNodeID accepted impure SPIFFE URI %q -> %q", rawURI, id)
		}
	}
}

func TestW9_FuzzCertSPIFFESAN(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122292))
	checks := 0
	for i := 0; i < 3000; i++ {
		if i%4 == 0 {
			u, _ := url.Parse(fmt.Sprintf("spiffe://vpqn.local/node/node-%d", i))
			if id, err := ExtractNodeID(&x509.Certificate{URIs: []*url.URL{u}}); err != nil || id != fmt.Sprintf("node-%d", i) {
				t.Fatalf("valid SPIFFE URI rejected: id=%q err=%v", id, err)
			}
		} else {
			badSuffix := []string{"?q=1", "#f", "?a=b#c"}[rng.Intn(3)]
			u, _ := url.Parse(fmt.Sprintf("spiffe://vpqn.local/node/node-%d%s", i, badSuffix))
			if _, err := ExtractNodeID(&x509.Certificate{URIs: []*url.URL{u}}); err == nil {
				t.Fatalf("impure SPIFFE URI accepted: %s", u.String())
			}
		}
		checks++
	}
	t.Logf("CERT_W9_CHECKS=%d", checks)
}

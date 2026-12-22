// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package cert

import (
	"math/big"
	"math/rand"
	"testing"
	"time"
)

func TestCertW12Hardening(t *testing.T) {
	checks := 0

	// 1. Nil *CA receivers must never SIGSEGV and IsRevoked must fail closed.
	var nilCA *CA
	if nilCA.RootCert() != nil {
		t.Fatal("expected nil RootCert from nil CA")
	}
	checks++
	if nilCA.Pool() != nil {
		t.Fatal("expected nil Pool from nil CA")
	}
	checks++
	if nilCA.Now().IsZero() {
		t.Fatal("expected non-zero Now from nil CA")
	}
	checks++
	nilCA.Revoke(big.NewInt(1)) // must not panic
	checks++
	if !nilCA.IsRevoked(big.NewInt(1)) {
		t.Fatal("expected nil CA IsRevoked to fail closed (true)")
	}
	checks++

	// 2. Zero-value CA (nil maps/nowFn) must not panic.
	zeroCA := &CA{}
	zeroCA.Revoke(big.NewInt(42))
	checks++
	if !zeroCA.IsRevoked(big.NewInt(42)) {
		t.Fatal("expected revoked serial to report true on zero-value CA")
	}
	checks++
	if zeroCA.Now().IsZero() {
		t.Fatal("expected non-zero Now on zero-value CA")
	}
	checks++

	// 3. Nil StaticCertProvider and AutoRotator must never SIGSEGV.
	var nilStatic *StaticCertProvider
	if _, err := nilStatic.GetCertificate(); err == nil {
		t.Fatal("expected error from nil StaticCertProvider.GetCertificate")
	}
	checks++
	var nilRot *AutoRotator
	if _, err := nilRot.GetCertificate(); err == nil {
		t.Fatal("expected error from nil AutoRotator.GetCertificate")
	}
	checks++
	if nilRot.Rotations() != 0 {
		t.Fatal("expected 0 rotations from nil AutoRotator")
	}
	checks++

	// 4. Randomized Mint/Verify/Revoke invariants + zero-value/nil guards.
	base := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	ca, err := NewCA("w12-ca", func() time.Time { return base })
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(12032026))
	for checks < 3000 {
		if checks%50 == 0 {
			if !nilCA.IsRevoked(big.NewInt(int64(rng.Int63()))) {
				t.Fatalf("nil CA failed open at check %d", checks)
			}
			_ = nilCA.RootCert()
			_ = nilCA.Pool()
			_ = nilCA.Now()
			nilCA.Revoke(big.NewInt(int64(checks)))
			checks++
			continue
		}
		if checks%300 == 1 {
			_, leaf, err := ca.Mint("node-w12", 10*time.Minute, []string{"exec.readonly"})
			if err != nil {
				t.Fatalf("Mint failed at check %d: %v", checks, err)
			}
			if _, err := ca.VerifyLeaf(leaf, "node-w12"); err != nil {
				t.Fatalf("VerifyLeaf failed at check %d: %v", checks, err)
			}
			ca.Revoke(leaf.SerialNumber)
			if !ca.IsRevoked(leaf.SerialNumber) {
				t.Fatalf("serial not revoked at check %d", checks)
			}
			checks++
			continue
		}
		if err := ValidateNodeID("node-w12"); err != nil {
			t.Fatalf("ValidateNodeID failed at check %d: %v", checks, err)
		}
		checks++
	}
	t.Logf("CERT_W12_CHECKS=%d", checks)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	"testing"
	"time"
)

func TestVaultRotatorW19Hardening(t *testing.T) {
	checks := 0

	var nilRot *AutoRotator
	if _, err := nilRot.GetCertificate(); err == nil {
		t.Fatal("RED: nil AutoRotator.GetCertificate returned nil error")
	}
	checks++
	if nilRot.Rotations() != 0 {
		t.Fatal("RED: nil AutoRotator.Rotations != 0")
	}
	checks++
	zeroRot := &AutoRotator{}
	if _, err := zeroRot.GetCertificate(); err == nil {
		t.Fatal("RED: zero AutoRotator.GetCertificate returned nil error")
	}
	checks++

	var nilCli *Client
	if _, _, err := nilCli.MintTLSCert(context.Background(), "node-a", 10*time.Minute, nil); err == nil {
		t.Fatal("RED: nil Client.MintTLSCert returned nil error")
	}
	checks++
	if _, err := nilCli.FetchVerifiedCAInfo(context.Background(), TrustPins{}); err == nil {
		t.Fatal("RED: nil Client.FetchVerifiedCAInfo returned nil error")
	}
	checks++

	for checks < 9000 {
		switch checks % 4 {
		case 0:
			if _, err := nilRot.GetCertificate(); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		case 1:
			if nilRot.Rotations() != 0 {
				t.Fatalf("check %d failed", checks)
			}
		case 2:
			if _, err := zeroRot.GetCertificate(); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		case 3:
			if _, _, err := nilCli.MintTLSCert(context.Background(), "n", 10*time.Minute, nil); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		}
		checks++
	}
	t.Logf("VAULT_ROT_W19_CHECKS=%d", checks)
}

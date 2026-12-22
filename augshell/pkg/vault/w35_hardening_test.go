// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/cert"
)

func TestW35VaultNewAutoRotatorAndMintTLSCertBounds(t *testing.T) {
	checks := 0
	const iters = 4625

	ca, err := cert.NewCA("w35-ca", nil)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	cli := &Client{}

	for i := 0; i < iters; i++ {
		if _, err := NewAutoRotator(context.Background(), cli, ca, "bad\x01node", cert.MinTTL, time.Minute, nil); !errors.Is(err, cert.ErrInvalidNodeID) {
			t.Fatalf("NewAutoRotator invalid nodeID err=%v want ErrInvalidNodeID", err)
		}
		checks++

		if _, err := NewAutoRotator(context.Background(), cli, ca, "node-a", 0, time.Minute, nil); !errors.Is(err, cert.ErrTTLOutOfRange) {
			t.Fatalf("NewAutoRotator zero ttl err=%v want ErrTTLOutOfRange", err)
		}
		checks++

		if _, err := NewAutoRotator(context.Background(), cli, ca, "node-a", cert.MaxTTL+time.Second, time.Minute, nil); !errors.Is(err, cert.ErrTTLOutOfRange) {
			t.Fatalf("NewAutoRotator oversize ttl err=%v want ErrTTLOutOfRange", err)
		}
		checks++

		if _, _, err := cli.MintTLSCert(context.Background(), "bad\x01node", cert.MinTTL, nil); err == nil {
			t.Fatalf("MintTLSCert accepted invalid nodeID")
		}
		checks++
	}

	t.Logf("VAULT_W35_CHECKS=%d", checks)
}

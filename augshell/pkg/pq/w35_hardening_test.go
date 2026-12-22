// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package pq

import (
	"crypto/tls"
	"errors"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/cert"
)

func TestW35PQVerifyConnectionInvalidExpectedNodeID(t *testing.T) {
	checks := 0
	const iters = 9250

	ca, err := cert.NewCA("w35-ca", nil)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	for i := 0; i < iters; i++ {
		if _, err := VerifyConnectionPQ(tls.ConnectionState{}, ca, "bad\x01id"); !errors.Is(err, cert.ErrInvalidNodeID) {
			t.Fatalf("VerifyConnectionPQ accepted ctrl expectedPeerNodeID: err=%v want ErrInvalidNodeID", err)
		}
		checks++
		if _, err := VerifyConnectionPQ(tls.ConnectionState{}, ca, "../escape"); !errors.Is(err, cert.ErrInvalidNodeID) {
			t.Fatalf("VerifyConnectionPQ accepted traversal expectedPeerNodeID: err=%v want ErrInvalidNodeID", err)
		}
		checks++
	}

	t.Logf("PQ_W35_CHECKS=%d", checks)
}

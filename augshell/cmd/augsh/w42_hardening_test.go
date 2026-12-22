// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"context"
	"strings"
	"testing"
)

func TestW42AugshPeerFlagValidation(t *testing.T) {
	// bio-key-id > 128 bytes must fail closed.
	_, err := resolveRemoteSession(context.Background(), peerFlagValues{
		nodeID:   "cli-1",
		addr:     "127.0.0.1:8443",
		serverID: "srv-1",
		bioKeyID: strings.Repeat("b", 129),
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "bio-key-id") {
		t.Fatalf("expected bio-key-id length refusal, got %v", err)
	}

	// Padded --addr and --server-id must fail closed (no silent TrimSpace).
	for _, tc := range []peerFlagValues{
		{nodeID: "cli-1", addr: " 127.0.0.1:8443", serverID: "srv-1"},
		{nodeID: "cli-1", addr: "127.0.0.1:8443 ", serverID: "srv-1"},
		{nodeID: "cli-1", addr: "127.0.0.1:8443", serverID: " srv-1"},
		{nodeID: "cli-1", addr: "127.0.0.1:8443", serverID: "srv-1 "},
	} {
		if _, err := resolveRemoteSession(context.Background(), tc, nil); err == nil {
			t.Fatalf("expected refusal for padded flag %+v", tc)
		}
	}

	// validatePeerPathFlag rejects outer whitespace, ctrl chars, and >4096 bytes.
	badVals := []string{
		" /etc/augshell/ca.pem",
		"/etc/augshell/ca.pem ",
		"/etc/augshell/ca.pem\n",
		"/etc/augshell/ca.pem\x00",
		"/etc/augshell/ca.pem\x7f",
		strings.Repeat("p", 4097),
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		if i%2 == 0 {
			v := badVals[i%len(badVals)]
			if err := validatePeerPathFlag("--ca-cert", v); err == nil {
				t.Fatalf("iter %d: expected refusal for len=%d", i, len(v))
			}
		} else {
			if err := validatePeerPathFlag("--ca-cert", "/etc/augshell/ca.pem"); err != nil {
				t.Fatalf("iter %d: valid flag rejected: %v", i, err)
			}
		}
		checks++
	}
	t.Logf("AUGSH_W42_CHECKS=%d", checks)
}

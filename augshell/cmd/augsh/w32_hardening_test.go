// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"context"
	"strings"
	"testing"
)

func TestW32AugshLoopbackAndBioKeyIDCtrl(t *testing.T) {
	checks := 0
	const iters = 3000

	for i := 0; i < iters; i++ {
		if err := validateLoopbackListen(""); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("validateLoopbackListen empty err=%v", err)
		}
		checks++
		if err := validateLoopbackListen("127.0.0.1:8443\x01"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("validateLoopbackListen ctrl err=%v", err)
		}
		checks++
		if err := validateLoopbackListen("127.0.0.1:8443\x7f"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("validateLoopbackListen DEL err=%v", err)
		}
		checks++

		_, err := resolveRemoteSession(context.Background(), peerFlagValues{
			nodeID:   "node-a",
			bioKeyID: "bio\x01key",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "--bio-key-id") {
			t.Fatalf("resolveRemoteSession ctrl bioKeyID err=%v want --bio-key-id", err)
		}
		checks++

		_, err = resolveRemoteSession(context.Background(), peerFlagValues{
			nodeID:   "node-a",
			bioKeyID: "bio\x7fkey",
		}, nil)
		if err == nil || !strings.Contains(err.Error(), "--bio-key-id") {
			t.Fatalf("resolveRemoteSession DEL bioKeyID err=%v want --bio-key-id", err)
		}
		checks++
	}

	t.Logf("AUGSH_W32_CHECKS=%d", checks)
}

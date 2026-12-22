// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

func TestW32ADBAuthorizeActionControlChars(t *testing.T) {
	checks := 0
	const iters = 7500

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Unix(1700000000, 0).UTC()
	tok, err := capability.Mint(priv, "alice", "caller", "target", []string{capability.ScopeADBLogcat}, now, 5*time.Minute)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	gate := &PolicyGate{
		IssuerPub: pub,
		NowFn:     func() time.Time { return now },
	}

	for i := 0; i < iters; i++ {
		err := gate.Authorize(PolicyRequest{
			Token:        tok,
			CallerNodeID: "caller",
			TargetNodeID: "target",
			Scope:        capability.ScopeADBLogcat,
			Action:       "logcat\x01evil",
		})
		if err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("Authorize ctrl action err=%v want control character", err)
		}
		checks++

		err = gate.Authorize(PolicyRequest{
			Token:        tok,
			CallerNodeID: "caller",
			TargetNodeID: "target",
			Scope:        capability.ScopeADBLogcat,
			Action:       "logcat\x7fevil",
		})
		if err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("Authorize DEL action err=%v want control character", err)
		}
		checks++
	}

	t.Logf("ADB_W32_CHECKS=%d", checks)
}

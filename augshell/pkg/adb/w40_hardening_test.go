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
	"net/netip"
)

func TestW40ADBAliasAndPolicyBounds(t *testing.T) {
	reg := NewDeviceRegistry()
	badAliases := []string{
		"",
		" ",
		" phone-a",
		"phone-a ",
		"\tphone-a",
		"phone-a\n",
		"phone-a\x00",
		"phone-a\x7f",
		strings.Repeat("p", 65),
	}
	for _, a := range badAliases {
		if err := reg.Register(a, "node-a", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":8443"); err == nil {
			t.Fatalf("expected Register refusal for alias %q", a)
		}
	}

	// Valid alias still registers cleanly.
	if err := reg.Register("phone-ok", "node-a", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":8443"); err != nil {
		t.Fatalf("valid Register failed: %v", err)
	}

	// PolicyGate.Authorize must refuse oversized Action (>4096) and non-strict TargetSHA256 when non-empty.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tok, err := capability.Mint(priv, "op", "cli-1", "srv-1", []string{capability.ScopeADBLogcat}, now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	g := &PolicyGate{IssuerPub: pub, NowFn: func() time.Time { return now }}
	if err := g.Authorize(PolicyRequest{
		Token:        tok,
		CallerNodeID: "cli-1",
		TargetNodeID: "srv-1",
		Scope:        capability.ScopeADBLogcat,
		Action:       strings.Repeat("x", 4097),
	}); err == nil {
		t.Fatal("expected Authorize refusal for oversized Action")
	}

	badHashes := []string{
		strings.Repeat("A", 64),
		" " + strings.Repeat("a", 64),
		strings.Repeat("a", 64) + " ",
		"not-a-hash",
		strings.Repeat("a", 63),
	}
	for _, bh := range badHashes {
		if err := g.Authorize(PolicyRequest{
			Token:        tok,
			CallerNodeID: "cli-1",
			TargetNodeID: "srv-1",
			Scope:        capability.ScopeADBLogcat,
			Action:       "logcat",
			TargetSHA256: bh,
		}); err == nil {
			t.Fatalf("expected Authorize refusal for invalid TargetSHA256 %q", bh)
		}
	}

	checks := 0
	for i := 0; i < 22000; i++ {
		if i%2 == 0 {
			a := badAliases[i%len(badAliases)]
			if err := reg.Register(a, "node-a", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":8443"); err == nil {
				t.Fatalf("iter %d: expected alias refusal for %q", i, a)
			}
		} else {
			if err := reg.Register("phone-ok", "node-a", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":8443"); err != nil {
				t.Fatalf("iter %d: valid alias failed: %v", i, err)
			}
		}
		checks++
	}
	t.Logf("ADB_W40_CHECKS=%d", checks)
}

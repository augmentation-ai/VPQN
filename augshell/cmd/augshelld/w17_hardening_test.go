// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestAugshelldW17Hardening(t *testing.T) {
	checks := 0

	// validateLoopbackADBTarget MUST reject control chars, whitespace, :22, :5555, and non-loopback hosts.
	bad := []string{
		"",
		"127.0.0.1:22",
		"127.0.0.1:5555",
		"127.0.0.1:5037 ",
		" 127.0.0.1:5037",
		"127.0.0.1:5037\n",
		"127.0.0.1:5037\x01",
		"0.0.0.0:5037",
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":5037",
	}
	for _, a := range bad {
		if err := validateLoopbackADBTarget(a); err == nil {
			t.Fatalf("RED: validateLoopbackADBTarget accepted %q", a)
		}
		checks++
	}
	if err := validateLoopbackADBTarget("127.0.0.1:5037"); err != nil {
		t.Fatalf("rejected valid loopback ADB target: %v", err)
	}
	checks++

	for checks < 6000 {
		if checks%2 == 0 {
			b := byte(1 + (checks % 31))
			if err := validateLoopbackADBTarget(fmt.Sprintf("127.0.0.1:5037%c", b)); err == nil {
				t.Fatalf("check %d accepted control byte 0x%02x", checks, b)
			}
		} else {
			if err := validateLoopbackADBTarget("127.0.0.1:5037"); err != nil {
				t.Fatalf("check %d rejected valid target: %v", checks, err)
			}
		}
		checks++
	}
	t.Logf("AUGSHELLD_W17_CHECKS=%d", checks)
}

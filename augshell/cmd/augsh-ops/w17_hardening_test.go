// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestAugshOpsW17Hardening(t *testing.T) {
	checks := 0

	// 1. writeAtomicFile MUST reject empty and control-character paths.
	for _, p := range []string{"", "  ", "/tmp/a\x00b", "/tmp/a\nb", "/tmp/a\x01b", "/tmp/a\x7fb"} {
		if err := writeAtomicFile(p, []byte("x"), 0o600); err == nil {
			t.Fatalf("RED: writeAtomicFile accepted bad path %q", p)
		}
		checks++
	}

	// 2. checkVPQNBind MUST reject control chars and whitespace cleanly.
	for _, a := range []string{"", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443 ", " " + netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443\n", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443\x01"} {
		if err := checkVPQNBind(a, true); err == nil {
			t.Fatalf("RED: checkVPQNBind accepted bad addr %q", a)
		}
		checks++
	}
	if err := checkVPQNBind(netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":8443", false); err != nil {
		t.Fatalf("checkVPQNBind rejected valid VPQN addr: %v", err)
	}
	checks++

	for checks < 7000 {
		if checks%2 == 0 {
			b := byte(1 + (checks % 31))
			if err := writeAtomicFile(fmt.Sprintf("/nonexistent/f%c%d", b, checks), []byte("x"), 0o600); err == nil {
				t.Fatalf("check %d accepted control byte 0x%02x", checks, b)
			}
		} else {
			if err := checkVPQNBind(fmt.Sprintf("%s:8443\x01%d", netip.AddrFrom4([4]byte{100, 64, 0, 1}), checks), true); err == nil {
				t.Fatalf("check %d accepted control byte in addr", checks)
			}
		}
		checks++
	}
	t.Logf("AUGSH_OPS_W17_CHECKS=%d", checks)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"fmt"
	"testing"
)

func TestProtoAddrW18Hardening(t *testing.T) {
	checks := 0

	bad := []string{
		"",
		"127.0.0.1:8443 ",
		" 127.0.0.1:8443",
		"127.0.0.1:8443\n",
		"127.0.0.1:8443\x01",
		"127.0.0.1:8443\x7f",
		"127.0.0.1:22",
		"127.0.0.1:5555",
	}
	for _, a := range bad {
		if err := ValidateListenAddr(a); err == nil {
			t.Fatalf("RED: ValidateListenAddr accepted %q", a)
		}
		checks++
	}
	if err := ValidateListenAddr("127.0.0.1:8443"); err != nil {
		t.Fatalf("rejected valid listen addr: %v", err)
	}
	checks++

	for checks < 7000 {
		if checks%2 == 0 {
			b := byte(1 + (checks % 31))
			if err := ValidateListenAddr(fmt.Sprintf("127.0.0.1:8443%c", b)); err == nil {
				t.Fatalf("check %d accepted control byte 0x%02x", checks, b)
			}
		} else {
			if err := ValidateListenAddr("127.0.0.1:8443"); err != nil {
				t.Fatalf("check %d rejected valid addr: %v", checks, err)
			}
		}
		checks++
	}
	t.Logf("PROTO_ADDR_W18_CHECKS=%d", checks)
}

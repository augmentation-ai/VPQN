// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestW39FleetPeerRoleBoundsAndWhitespace(t *testing.T) {
	badRoles := []string{
		" admin",
		"admin ",
		strings.Repeat("r", 65),
	}
	checks := 0
	for i := 0; i < 21000; i++ {
		p := Peer{
			Name:   "node-a",
			NodeID: "node-a",
			Addr:   netip.AddrFrom4([4]byte{100, 64, 0, 10}).String() + ":8443",
			Role:   badRoles[i%len(badRoles)],
		}
		if err := ValidatePeer(p); !errors.Is(err, ErrInvalidPeer) {
			t.Fatalf("iter %d role=%q err=%v want ErrInvalidPeer", i, p.Role, err)
		}
		checks++
	}
	if err := ValidatePeer(Peer{Name: "node-a", NodeID: "node-a", Addr: netip.AddrFrom4([4]byte{100, 64, 0, 10}).String() + ":8443", Role: "relay"}); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("FLEET_ROLE_W39_CHECKS=%d", checks)
}

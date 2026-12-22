// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"errors"
	"strings"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"net/netip"
)

func TestW36FleetStrictNameAndDedupScopes(t *testing.T) {
	badNames := []string{
		" web01",
		"web01 ",
		" web01 ",
		"\tweb01",
		"web01\t",
		strings.Repeat(" ", 100) + "web01",
		strings.Repeat("a", 65),
	}
	checks := 0
	for i := 0; i < 18000; i++ {
		if i%2 == 0 {
			name := badNames[(i/2)%len(badNames)]
			p := Peer{Name: name, NodeID: "node-a", Addr: netip.AddrFrom4([4]byte{100, 64, 0, 10}).String() + ":8443"}
			if err := ValidatePeer(p); !errors.Is(err, ErrInvalidPeer) {
				t.Fatalf("iter %d name=%q err=%v want ErrInvalidPeer", i, name, err)
			}
		} else {
			p := Peer{
				Name:          "node-a",
				NodeID:        "node-a",
				Addr:          netip.AddrFrom4([4]byte{100, 64, 0, 10}).String() + ":8443",
				AllowedScopes: []string{capability.ScopeFSRead, capability.ScopeFSRead},
			}
			if err := ValidatePeer(p); !errors.Is(err, ErrInvalidPeer) {
				t.Fatalf("iter %d duplicate scopes err=%v want ErrInvalidPeer", i, err)
			}
		}
		checks++
	}
	if err := ValidatePeer(Peer{
		Name:          "node-a",
		NodeID:        "node-a",
		Addr:          netip.AddrFrom4([4]byte{100, 64, 0, 10}).String() + ":8443",
		AllowedScopes: []string{capability.ScopeFSRead, capability.ScopeSvcStatus},
	}); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("FLEET_W36_CHECKS=%d", checks)
}

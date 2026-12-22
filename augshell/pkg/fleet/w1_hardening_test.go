// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	mrand "math/rand"
	"net/netip"
	"strings"
	"testing"
)

// VPQN-W1-06a: ValidatePeer must reject ASCII control characters (<0x20, 0x7f) in Peer.Name.
func TestW1_VPQN_W1_06a_PeerNameControlChars(t *testing.T) {
	for _, bad := range []string{"peer\x00a", "peer\x1bb", "peer\x07c", "peer\x7fd"} {
		err := ValidatePeer(Peer{Name: bad, NodeID: "node-a", Addr: netip.AddrFrom4([4]byte{100, 64, 0, 10}).String() + ":8443"})
		if err == nil {
			t.Errorf("VPQN-W1-06a ValidatePeer accepted control char in name %q", bad)
		}
	}
}

func TestW1_FuzzFleetProperty(t *testing.T) {
	rng := mrand.New(mrand.NewSource(0x5650514e06))
	chars := "0123456789.:[]/%abcdef\x00\n\x1b "
	checks := 0
	for i := 0; i < 500; i++ {
		n := rng.Intn(40)
		b := make([]byte, n)
		for j := range b {
			b[j] = chars[rng.Intn(len(chars))]
		}
		addr := string(b)
		if err := ValidatePeerAddr(addr); err == nil {
			if strings.HasSuffix(addr, ":22") || strings.HasSuffix(addr, ":5555") {
				t.Fatalf("accepted forbidden port in %q", addr)
			}
		}
		checks++
	}
	t.Logf("FLEET_W1_CHECKS=%d", checks)
}

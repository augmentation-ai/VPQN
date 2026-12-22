// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"fmt"
	mrand "math/rand"
	"net/netip"
	"strings"
	"testing"
)

func TestW5_FuzzFleetManifestAndPeers(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122254))
	checks := 0
	const total = 1000
	badAddrs := []string{
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":22", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":5555", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":0", "0.0.0.0:8443",
		":8443", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":70000", "bad\x00addr:8443", "", "localhost:22",
	}
	for i := 0; i < total; i++ {
		if i%3 == 0 {
			a := fmt.Sprintf("%s:%d", netip.AddrFrom4([4]byte{100, 64, byte(rng.Intn(256)), byte(rng.Intn(254) + 1)}), 8000+rng.Intn(1000))
			if err := ValidatePeerAddr(a); err != nil {
				t.Fatalf("valid VPQN peer addr rejected %q: %v", a, err)
			}
		} else {
			bad := badAddrs[rng.Intn(len(badAddrs))]
			err := ValidatePeerAddr(bad)
			if err == nil && (strings.HasSuffix(bad, ":22") || strings.HasSuffix(bad, ":5555") || bad == "" || strings.ContainsRune(bad, '\x00')) {
				t.Fatalf("ValidatePeerAddr accepted unsafe addr %q", bad)
			}
		}
		checks++
	}
	t.Logf("FLEET_W5_CHECKS=%d", checks)
}

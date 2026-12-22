// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package netaddr

import (
	"fmt"
	mrand "math/rand"
	"net/netip"
	"testing"
)

func TestW6_FuzzStrictLoopbackHost(t *testing.T) {
	if !IsStrictLoopbackHost("127.0.0.1") || !IsStrictLoopbackHost("::1") {
		t.Fatalf("exact loopback hosts rejected")
	}
	rng := mrand.New(mrand.NewSource(2026122269))
	checks := 0
	for i := 0; i < 1000; i++ {
		var cand string
		switch i % 5 {
		case 0:
			cand = fmt.Sprintf("127.%d.%d.%d", rng.Intn(256), rng.Intn(256), rng.Intn(254)+2)
		case 1:
			cand = "::ffff:127.0.0.1"
		case 2:
			cand = "::1%lo"
		case 3:
			cand = "localhost"
		case 4:
			cand = netip.AddrFrom4([4]byte{100, 64, byte(rng.Intn(256)), byte(rng.Intn(256))}).String()
		}
		if IsStrictLoopbackHost(cand) {
			t.Fatalf("IsStrictLoopbackHost accepted non-exact loopback %q", cand)
		}
		checks++
	}
	t.Logf("NETADDR_W6_CHECKS=%d", checks)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package netaddr

import (
	"fmt"
	"math/rand"
	"testing"
)

func TestW2_FuzzStrictLoopbackProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122207))
	checks := 0
	const total = 500
	nonLoopback := []string{
		"127.0.0.2", "127.255.255.254", "::ffff:127.0.0.1", "::1%lo", "::1%eth0",
		"localhost", "127.0.0.1:8080", "[::1]:8080", "0.0.0.0", "::", " 127.0.0.1",
		"127.0.0.1 ", "127.0.0.1\n", "0177.0.0.1", "2130706433", "",
	}
	for i := 0; i < total; i++ {
		var h string
		var want bool
		switch i % 10 {
		case 0:
			h, want = "127.0.0.1", true
		case 1:
			h, want = "::1", true
		case 2:
			h = fmt.Sprintf("127.%d.%d.%d", rng.Intn(256), rng.Intn(256), rng.Intn(256))
			want = (h == "127.0.0.1")
		default:
			h = nonLoopback[rng.Intn(len(nonLoopback))]
			want = false
		}
		got := IsStrictLoopbackHost(h)
		if got != want {
			t.Fatalf("IsStrictLoopbackHost(%q) = %v, want %v", h, got, want)
		}
		checks++
	}
	t.Logf("NETADDR_W2_CHECKS=%d", checks)
}

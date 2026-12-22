// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"fmt"
	mrand "math/rand"
	"net/netip"
	"sync"
	"testing"
)

func TestW5_FuzzADBRegistryConcurrency(t *testing.T) {
	reg := NewDeviceRegistry()
	rng := mrand.New(mrand.NewSource(2026122257))
	checks := 0
	const total = 1000
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				alias := fmt.Sprintf("dev-%d-%d", id, j)
				_ = reg.Register(alias, fmt.Sprintf("node-%d", id), fmt.Sprintf("%s:8443", netip.AddrFrom4([4]byte{100, 64, 0, byte(j + 1)})))
				_, _ = reg.Resolve(alias)
			}
		}(g)
	}
	wg.Wait()
	bad := [][3]string{
		{"", "n", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443"},
		{"a\x00b", "n", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443"},
		{"ok", "n", ":8443"},
		{"ok", "n", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":22"},
		{"ok", "n", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":5555"},
	}
	for i := 0; i < total; i++ {
		tc := bad[rng.Intn(len(bad))]
		if err := reg.Register(tc[0], tc[1], tc[2]); err == nil {
			t.Fatalf("Register accepted unsafe entry %q", tc)
		}
		checks++
	}
	t.Logf("ADB_W5_CHECKS=%d", checks)
}

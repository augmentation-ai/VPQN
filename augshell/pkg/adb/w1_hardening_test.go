// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"net/netip"
	"testing"
)

// VPQN-W1-06b: DeviceRegistry.Register must reject empty host and ASCII control chars in alias/endpoint.
func TestW1_VPQN_W1_06b_RegisterEmptyHostAndControlChars(t *testing.T) {
	reg := NewDeviceRegistry()
	cases := [][3]string{
		{"phone", "node-a", ":8443"},
		{"phone\x00a", "node-a", netip.AddrFrom4([4]byte{100, 64, 0, 5}).String() + ":8443"},
		{"phone\x1ba", "node-a", netip.AddrFrom4([4]byte{100, 64, 0, 5}).String() + ":8443"},
		{"phone\n", "node-a", netip.AddrFrom4([4]byte{100, 64, 0, 5}).String() + ":8443"},
		{"phone", "node-a", netip.AddrFrom4([4]byte{100, 64, 0, 5}).String() + "\x00:8443"},
	}
	for _, tc := range cases {
		if err := reg.Register(tc[0], tc[1], tc[2]); err == nil {
			t.Errorf("VPQN-W1-06b Register accepted %q", tc)
		}
	}
}

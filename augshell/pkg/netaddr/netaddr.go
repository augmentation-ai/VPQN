// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package netaddr holds the one definition of "loopback" that every AugShell check uses.
package netaddr

import "net/netip"

var (
	loopback4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	loopback6 = netip.IPv6Loopback()
)

// IsStrictLoopbackHost reports whether host is exactly the numeric address 127.0.0.1 or ::1 (the two addresses the
// documentation promises). The rest of 127.0.0.0/8, IPv4-mapped forms such as ::ffff:127.0.0.1, zoned forms such as
// ::1%lo, names such as localhost and anything that is not a numeric IP are all refused.
func IsStrictLoopbackHost(host string) bool {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return a == loopback4 || a == loopback6
}

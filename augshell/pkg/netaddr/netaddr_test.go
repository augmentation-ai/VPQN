// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package netaddr

import "testing"

func TestIsStrictLoopbackHostIsExactlyTheTwoDocumentedAddresses(t *testing.T) {
	for _, c := range []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"127.0.0.2", false},
		{"127.255.255.254", false},
		{"127.1", false},
		{"::ffff:127.0.0.1", false},
		{"::1%lo", false},
		{"0:0:0:0:0:0:0:1", true},
		{"localhost", false},
		{"0.0.0.0", false},
		{"::", false},
		{"100.64.0.1", false},
		{"", false},
	} {
		if got := IsStrictLoopbackHost(c.host); got != c.want {
			t.Errorf("IsStrictLoopbackHost(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

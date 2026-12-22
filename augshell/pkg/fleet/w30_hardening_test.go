// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"errors"
	"strings"
	"testing"
)

func TestW30FleetPathAndAddrControlChars(t *testing.T) {
	checks := 0
	const iters = 1100

	badPaths := []string{
		"",
		"   ",
		"/tmp/m\t.json",
		"/tmp/m\x01.json",
		"/tmp/m\x7f.json",
	}
	badAddrs := []string{
		"",
		"   ",
		"127.0.0.1:8443\t",
		"127.0.0.1:8443\x01",
		"127.0.0.1:8443\x7f",
	}

	for i := 0; i < iters; i++ {
		for _, p := range badPaths {
			if _, err := LoadManifestFile(p); err == nil || !strings.Contains(err.Error(), "invalid manifest path") {
				t.Fatalf("LoadManifestFile(%q) err=%v want invalid manifest path", p, err)
			}
			checks++
		}
		for _, a := range badAddrs {
			if err := ValidatePeerAddr(a); !errors.Is(err, ErrDisallowedAddr) {
				t.Fatalf("ValidatePeerAddr(%q) err=%v want ErrDisallowedAddr", a, err)
			}
			checks++
		}
	}

	t.Logf("FLEET_W30_CHECKS=%d", checks)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"testing"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"net/netip"
)

func TestW41FleetStrictResolveAndCheckPeerScope(t *testing.T) {
	reg, err := BuildRegistry(Manifest{
		Version: 1,
		Peers: []Peer{{
			Name:          "alpha",
			NodeID:        "node-alpha",
			Addr:          netip.AddrFrom4([4]byte{100, 64, 0, 10}).String() + ":8443",
			AllowedScopes: []string{capability.ScopeExecReadonly},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := reg.Resolve("alpha"); err != nil {
		t.Fatalf("valid Resolve failed: %v", err)
	}
	if err := reg.CheckPeerScope("node-alpha", capability.ScopeExecReadonly); err != nil {
		t.Fatalf("valid CheckPeerScope failed: %v", err)
	}

	badQueries := []string{
		"",
		" ",
		" alpha",
		"alpha ",
		" node-alpha",
		"node-alpha ",
		"node-alpha\n",
		"node-alpha\t",
		"node-alpha\x00",
		"node-alpha\x7f",
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		q := badQueries[i%len(badQueries)]
		if i%2 == 0 {
			if _, err := reg.Resolve(q); err == nil {
				t.Fatalf("iter %d: expected Resolve refusal for %q", i, q)
			}
		} else {
			if err := reg.CheckPeerScope(q, capability.ScopeExecReadonly); err == nil {
				t.Fatalf("iter %d: expected CheckPeerScope refusal for %q", i, q)
			}
		}
		checks++
	}
	t.Logf("FLEET_W41_CHECKS=%d", checks)
}

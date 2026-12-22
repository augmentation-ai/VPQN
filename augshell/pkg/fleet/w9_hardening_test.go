// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"fmt"
	mrand "math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestW9_VPQN_W9_05_ManifestAndStatusStrictJSON(t *testing.T) {
	dir := t.TempDir()
	// 1. LoadManifestFile must reject duplicate JSON keys.
	dupPath := filepath.Join(dir, "dup.json")
	dupJSON := `{"version":1,"peers":[{"name":"p1","node_id":"p1","addr":"` + netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + `:8443","allowed_scopes":["fs.read"]}],"peers":[{"name":"p2","node_id":"p2","addr":"` + netip.AddrFrom4([4]byte{100, 64, 0, 2}).String() + `:8443","allowed_scopes":["exec.privileged"]}]}`
	if err := os.WriteFile(dupPath, []byte(dupJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifestFile(dupPath); err == nil {
		t.Fatalf("LoadManifestFile accepted duplicate JSON key 'peers'")
	}
	// 2. ParseVPQNStatusJSON must reject duplicate keys and trailing garbage.
	for _, bad := range []string{
		`{"Peer":{},"Peer":{}}`,
		`{"Peer":{}} trailing`,
	} {
		if _, err := ParseVPQNStatusJSON([]byte(bad), 8443); err == nil {
			t.Fatalf("ParseVPQNStatusJSON accepted malformed JSON %q", bad)
		}
	}
}

func TestW9_FuzzFleetPeerValidation(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122295))
	badAddrs := []string{netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":22", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":5555", "198.51.100.1:8443", "0.0.0.0:8443", "127.0.0.2:8443", "::ffff:127.0.0.1:8443", "localhost:8443"}
	checks := 0
	for i := 0; i < 3000; i++ {
		if i%2 == 0 {
			if err := ValidatePeerAddr(badAddrs[rng.Intn(len(badAddrs))]); err == nil {
				t.Fatalf("ValidatePeerAddr accepted unsafe addr")
			}
		} else {
			good := fmt.Sprintf("%s:8443", netip.AddrFrom4([4]byte{100, 64, byte(rng.Intn(64)), byte(rng.Intn(254) + 1)}))
			if err := ValidatePeerAddr(good); err != nil {
				t.Fatalf("ValidatePeerAddr rejected valid overlay IP %q: %v", good, err)
			}
		}
		checks++
	}
	t.Logf("FLEET_W9_CHECKS=%d", checks)
}

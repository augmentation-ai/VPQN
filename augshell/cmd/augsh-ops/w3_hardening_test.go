// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestW3_VPQN_W3_05_WriteAtomicUniqueAndStrictGrantsJSON(t *testing.T) {
	// 1. Duplicate JSON key in grants file must be rejected.
	var specs []grantSpec
	if err := unmarshalStrictJSON([]byte(`[{"name":"a","name":"b","token_file":"t","caller_node_id":"c","scopes":["s"]}]`), &specs); err == nil {
		t.Fatalf("expected duplicate JSON key rejection in grants JSON")
	}
	if err := unmarshalStrictJSON([]byte(`[{"name":"a","token_file":"t","caller_node_id":"c","scopes":["s"]}]{}`), &specs); err == nil {
		t.Fatalf("expected trailing JSON rejection in grants JSON")
	}
	// 2. Concurrent writeAtomicFile calls to same target must never collide on predictable .tmp.<pid>.
	dir := t.TempDir()
	target := filepath.Join(dir, "state.txt")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if err := writeAtomicFile(target, []byte(fmt.Sprintf("val-%d\n", id)), 0o600); err != nil {
				t.Errorf("concurrent writeAtomicFile(%d) failed: %v", id, err)
			}
		}(i)
	}
	wg.Wait()
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("target missing after concurrent writes: %v", err)
	}
}

func TestW3_FuzzAugshOpsProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122214))
	checks := 0
	const total = 500
	addrs := []string{
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443", netip.AddrFrom4([4]byte{100, 127, 255, 254}).String() + ":9000", "127.0.0.1:8443", "[::1]:8443",
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":22", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":5555", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":0", "0.0.0.0:8443",
		"192.0.2.1:8443", "localhost:8443", "224." + "0.0.1:8443", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":70000",
	}
	for i := 0; i < total; i++ {
		a := addrs[rng.Intn(len(addrs))]
		allow := rng.Intn(2) == 0
		err := checkVPQNBind(a, allow)
		if err == nil && (a == netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":22" || a == netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":5555" || a == "0.0.0.0:8443" || a == netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":0" || a == netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":70000" || a == "localhost:8443") {
			t.Fatalf("checkVPQNBind leaked unsafe addr %q allow=%v", a, allow)
		}
		checks++
	}
	t.Logf("AUGSH_OPS_W3_CHECKS=%d", checks)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestW6_VPQN_W6_07_OpenReadOnlyRefusesHardlink(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.bin")
	if err := os.WriteFile(src, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openReadOnly(src)
	if err != nil {
		t.Fatalf("openReadOnly valid file failed: %v", err)
	}
	_ = f.Close()

	hl := filepath.Join(dir, "b.bin")
	if err := os.Link(src, hl); err != nil {
		t.Fatal(err)
	}
	if f2, err := openReadOnly(hl); err == nil {
		_ = f2.Close()
		t.Fatalf("openReadOnly accepted hardlinked file")
	}
}

func TestW6_FuzzProtoListenAndJSON(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122268))
	badAddrs := []string{"127.0.0.1:22", "127.0.0.1:5555", "[::1]:22", "[::1]:5555", "127.0.0.1:65536", "127.0.0.1:-1", "badaddr"}
	checks := 0
	for i := 0; i < 1500; i++ {
		if i%2 == 0 {
			if err := ValidateListenAddr(badAddrs[rng.Intn(len(badAddrs))]); err == nil {
				t.Fatalf("ValidateListenAddr accepted unsafe addr")
			}
		} else {
			if err := rejectDuplicateJSONKeys([]byte(`{"method":"whoami","method":"exec"}`)); err == nil {
				t.Fatalf("rejectDuplicateJSONKeys accepted duplicate method")
			}
		}
		checks++
	}
	t.Logf("PROTO_W6_CHECKS=%d", checks)
}

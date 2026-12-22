// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package sandbox

import (
	"fmt"
	mrand "math/rand"
	"sync"
	"testing"
)

func TestW5_FuzzSandboxConcurrencyAndPaths(t *testing.T) {
	dir := t.TempDir()
	cfs, err := OpenConfinedFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cfs.Close()
	checks := 0
	const total = 1000
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				rel := fmt.Sprintf("g%d/f%d.txt", id, j)
				data := []byte(fmt.Sprintf("payload-%d-%d", id, j))
				if err := cfs.WriteFileAtomic(rel, data, 0o600); err != nil {
					t.Errorf("WriteFileAtomic(%s): %v", rel, err)
					return
				}
				got, err := cfs.ReadFile(rel, 1024)
				if err != nil || string(got) != string(data) {
					t.Errorf("ReadFile(%s) mismatch: got=%q err=%v", rel, string(got), err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	rng := mrand.New(mrand.NewSource(2026122255))
	bad := []string{"../a", "/etc/passwd", `a\b`, "a\x00b", "sub/../../x", ".", "..", ""}
	for i := 0; i < total; i++ {
		if i%2 == 0 {
			if _, err := ValidateRelativePath(bad[rng.Intn(len(bad))]); err == nil {
				t.Fatalf("bad path accepted on %d", i)
			}
		} else {
			rel := fmt.Sprintf("sub/item_%d.txt", rng.Intn(200))
			if _, err := ValidateRelativePath(rel); err != nil {
				t.Fatalf("good path %q rejected: %v", rel, err)
			}
		}
		checks++
	}
	t.Logf("SANDBOX_W5_CHECKS=%d", checks)
}

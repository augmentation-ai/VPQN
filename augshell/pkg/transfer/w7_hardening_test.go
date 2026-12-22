// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestW7_VPQN_W7_02_ChunkStorePutRefusesHardlinkAndNonRegular(t *testing.T) {
	dir := t.TempDir()
	cs, err := OpenChunkStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("chunk-data-w7")
	sum := sha256.Sum256(raw)
	h := hex.EncodeToString(sum[:])

	// Pre-place a hardlinked file at chunk path; Put must REFUSE it (not silently return nil!).
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	chunkFile := filepath.Join(dir, h+".chunk")
	if err := os.Link(victim, chunkFile); err != nil {
		t.Fatal(err)
	}
	if err := cs.Put(h, raw); err == nil {
		t.Fatalf("ChunkStore.Put silently accepted pre-existing hardlinked chunk")
	}
	_ = os.Remove(chunkFile)

	// Pre-place a directory at chunk path; Put must REFUSE it.
	if err := os.Mkdir(chunkFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cs.Put(h, raw); err == nil {
		t.Fatalf("ChunkStore.Put silently accepted pre-existing directory at chunk path")
	}
	_ = os.Remove(chunkFile)

	// Normal Put must succeed.
	if err := cs.Put(h, raw); err != nil {
		t.Fatalf("ChunkStore.Put valid chunk failed: %v", err)
	}
}

func TestW7_FuzzTransferValidateAndPut(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122272))
	badPaths := []string{
		"",
		".",
		"..",
		"../a",
		"a/../b",
		"/abs/path",
		"a\\b",
		".chunks/abc",
		".chunks",
		"a\x00b",
		"a\nb",
	}
	checks := 0
	for i := 0; i < 2000; i++ {
		if i%2 == 0 {
			if _, err := ValidateRelativeDestPath(badPaths[rng.Intn(len(badPaths))]); err == nil {
				t.Fatalf("ValidateRelativeDestPath accepted unsafe path")
			}
		} else {
			good := fmt.Sprintf("sub%d/file_%d.bin", i%17, i)
			if _, err := ValidateRelativeDestPath(good); err != nil {
				t.Fatalf("ValidateRelativeDestPath rejected valid path %q: %v", good, err)
			}
		}
		checks++
	}
	t.Logf("TRANSFER_W7_CHECKS=%d", checks)
}

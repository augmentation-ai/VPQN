// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestW36TransferBuildManifestRefusesHardlink(t *testing.T) {
	dir := t.TempDir()
	orig := filepath.Join(dir, "orig.bin")
	alias := filepath.Join(dir, "alias.bin")
	if err := os.WriteFile(orig, []byte("hello-hardlink"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(orig, alias); err != nil {
		t.Fatal(err)
	}
	single := filepath.Join(dir, "single.bin")
	if err := os.WriteFile(single, []byte("hello-single"), 0o600); err != nil {
		t.Fatal(err)
	}
	checks := 0
	for i := 0; i < 18000; i++ {
		target := orig
		if i%2 == 1 {
			target = alias
		}
		if _, err := BuildManifest(target, 1024); !errors.Is(err, ErrHardlinkRefused) {
			t.Fatalf("iter %d target=%s err=%v want ErrHardlinkRefused", i, target, err)
		}
		checks++
	}
	m, err := BuildManifest(single, 1024)
	if err != nil || m.FileSize != int64(len("hello-single")) {
		t.Fatalf("happy path failed: m=%+v err=%v", m, err)
	}
	t.Logf("TRANSFER_W36_CHECKS=%d", checks)
}

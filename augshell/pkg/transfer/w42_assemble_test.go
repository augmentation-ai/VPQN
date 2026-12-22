// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"errors"
	"strings"
	"testing"
)

func TestW42TransferAssembleRootAndDestBounds(t *testing.T) {
	cs, err := OpenChunkStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := Manifest{
		FileSize:   0,
		FileSHA256: strings.Repeat("a", 64),
	}
	badPaths := []string{
		" /tmp/out",
		"/tmp/out ",
		"\t/tmp/out",
		strings.Repeat("x", 4097),
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		p := badPaths[i%len(badPaths)]
		if i%2 == 0 {
			if err := cs.AssembleInRoot(m, p, "ok.bin"); !errors.Is(err, ErrPathEscape) {
				t.Fatalf("iter %d: expected ErrPathEscape for AssembleInRoot len=%d, got %v", i, len(p), err)
			}
		} else {
			if err := cs.Assemble(m, p); !errors.Is(err, ErrPathEscape) {
				t.Fatalf("iter %d: expected ErrPathEscape for Assemble len=%d, got %v", i, len(p), err)
			}
		}
		checks++
	}
	t.Logf("TRANSFER_W42_CHECKS=%d", checks)
}

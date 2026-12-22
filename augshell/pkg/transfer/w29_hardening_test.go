// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"errors"
	"testing"
)

func TestW29OpenRegularNoFollowPathHygiene(t *testing.T) {
	bad := []string{"", "   ", "/tmp/bad\x00file", "/tmp/bad\nfile"}
	checks := 0
	const iters = 10000
	for i := 0; i < iters; i++ {
		p := bad[i%len(bad)]
		f, _, err := openRegularNoFollow(p)
		if f != nil {
			_ = f.Close()
		}
		if !errors.Is(err, ErrPathEscape) {
			t.Fatalf("iter %d: openRegularNoFollow(%q) err=%v want ErrPathEscape", i, p, err)
		}
		checks++
	}
	t.Logf("TRANSFER_W29_CHECKS=%d", checks)
}

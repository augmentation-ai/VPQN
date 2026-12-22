// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import "testing"

func w28MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW28ReadBoundedHeaderNilReader(t *testing.T) {
	checks := 0
	const iters = 10000
	for i := 0; i < iters; i++ {
		var err error
		if w28MustPanic(t, func() { _, err = readBoundedHeader(nil, 1024) }) {
			t.Fatalf("iter %d: readBoundedHeader(nil, 1024) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: readBoundedHeader(nil, 1024) returned nil error", i)
		}
		checks++
	}
	t.Logf("VAULT_HDR_W28_CHECKS=%d", checks)
}

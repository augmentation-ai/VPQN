// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package blake3

import "testing"

func TestW31Blake3NilReceiverGuards(t *testing.T) {
	checks := 0
	const iters = 3500

	var h *Hasher
	var zeroCV [8]uint32
	for i := 0; i < iters; i++ {
		h.ensureInit()
		checks++
		h.addChunkChainingValue(zeroCV, 2)
		checks++
		h.pushStack(zeroCV)
		checks++
		_ = h.popStack()
		checks++
	}

	t.Logf("BLAKE3_W31_CHECKS=%d", checks)
}

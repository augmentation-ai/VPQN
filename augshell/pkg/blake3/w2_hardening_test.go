// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package blake3

import (
	"math/rand"
	"testing"
)

func TestW2_FuzzBlake3StreamingParity(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122206))
	checks := 0
	const total = 500
	sizes := []int{0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 3073}
	for i := 0; i < total; i++ {
		var n int
		if i < len(sizes) {
			n = sizes[i]
		} else {
			n = rng.Intn(4096)
		}
		data := make([]byte, n)
		for j := range data {
			data[j] = byte(rng.Intn(256))
		}
		oneshot := Sum256(data)
		h := New()
		for off := 0; off < len(data); {
			step := rng.Intn(257)
			if off+step > len(data) {
				step = len(data) - off
			}
			if _, err := h.Write(data[off : off+step]); err != nil {
				t.Fatalf("Write failed: %v", err)
			}
			// Intermediate Sum must not mutate streaming state.
			if rng.Intn(8) == 0 {
				_ = h.Sum(nil)
			}
			off += step
		}
		var streamed [Size]byte
		copy(streamed[:], h.Sum(nil))
		if streamed != oneshot {
			t.Fatalf("case %d len=%d streaming digest mismatch", i, n)
		}
		checks++
	}
	t.Logf("BLAKE3_W2_CHECKS=%d", checks)
}

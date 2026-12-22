// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package blake3

import (
	"bytes"
	mrand "math/rand"
	"testing"
)

func TestW10_FuzzBlake3ChunkBoundariesAndStreaming(t *testing.T) {
	rng := mrand.New(mrand.NewSource(20261222105))
	checks := 0
	for i := 0; i < 2500; i++ {
		n := rng.Intn(2200)
		buf := make([]byte, n)
		rng.Read(buf)
		oneShot := Sum256(buf)
		h := New()
		step := rng.Intn(128) + 1
		for off := 0; off < len(buf); off += step {
			end := off + step
			if end > len(buf) {
				end = len(buf)
			}
			_, _ = h.Write(buf[off:end])
		}
		var streamed [Size]byte
		copy(streamed[:], h.Sum(nil))
		if !bytes.Equal(oneShot[:], streamed[:]) {
			t.Fatalf("streaming BLAKE3 mismatch on len=%d step=%d", n, step)
		}
		checks++
	}
	t.Logf("BLAKE3_W10_CHECKS=%d", checks)
}

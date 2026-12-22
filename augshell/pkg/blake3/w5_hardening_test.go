// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package blake3

import (
	mrand "math/rand"
	"sync"
	"testing"
)

func TestW5_FuzzBlake3ResetAndConcurrency(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122256))
	checks := 0
	const total = 1000
	h := New()
	for i := 0; i < total; i++ {
		n := rng.Intn(4096)
		buf := make([]byte, n)
		for j := range buf {
			buf[j] = byte(rng.Intn(256))
		}
		want := Sum256(buf)
		h.Reset()
		if _, err := h.Write(buf); err != nil {
			t.Fatal(err)
		}
		var got [Size]byte
		copy(got[:], h.Sum(nil))
		if got != want {
			t.Fatalf("Reset() parity mismatch on iter %d len=%d", i, n)
		}
		// Calling Sum twice must be idempotent.
		var got2 [Size]byte
		copy(got2[:], h.Sum(nil))
		if got2 != want {
			t.Fatalf("Sum() idempotence failed on iter %d", i)
		}
		checks++
	}
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			d := make([]byte, 2050+id*17)
			for i := range d {
				d[i] = byte(i + id)
			}
			_ = Sum256Hex(d)
		}(g)
	}
	wg.Wait()
	t.Logf("BLAKE3_W5_CHECKS=%d", checks)
}

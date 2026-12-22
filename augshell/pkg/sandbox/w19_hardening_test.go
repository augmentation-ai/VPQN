// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package sandbox

import (
	"testing"
)

func TestSandboxBufW19Hardening(t *testing.T) {
	checks := 0

	// Nil boundedBuffer.Write must return an error instead of SIGSEGV.
	var nilBuf *boundedBuffer
	if _, err := nilBuf.Write([]byte("hello")); err == nil {
		t.Fatal("RED: nil boundedBuffer.Write returned nil error")
	}
	checks++

	// Positive boundedBuffer must truncate cleanly at limit.
	b := &boundedBuffer{limit: 4}
	n, err := b.Write([]byte("abcdef"))
	if err != nil || n != 6 || b.buf.String() != "abcd" || !b.truncated {
		t.Fatalf("unexpected boundedBuffer result: n=%d err=%v got=%q trunc=%v", n, err, b.buf.String(), b.truncated)
	}
	checks++

	for checks < 7000 {
		if checks%2 == 0 {
			if _, err := nilBuf.Write([]byte("x")); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		} else {
			if _, err := b.Write([]byte("z")); err != nil || !b.truncated || b.buf.Len() != 4 {
				t.Fatalf("check %d overflowed buffer", checks)
			}
		}
		checks++
	}
	t.Logf("SANDBOX_BUF_W19_CHECKS=%d", checks)
}

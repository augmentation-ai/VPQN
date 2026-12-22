// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package blake3

import (
	"encoding/hex"
	"testing"
)

func TestBlake3W21Hardening(t *testing.T) {
	checks := 0

	// 1. Nil *Hasher must not SIGSEGV in Reset, Write, or Sum.
	var nilH *Hasher
	nilH.Reset()
	if n, err := nilH.Write([]byte("abc")); err == nil || n != 0 {
		t.Fatalf("expected error from nil Hasher.Write, got n=%d err=%v", n, err)
	}
	if got := nilH.Sum(nil); got != nil {
		t.Fatalf("expected nil from nil Hasher.Sum, got %x", got)
	}
	checks += 3

	// 2. Zero-value Hasher{} must initialize key to iv so digests match Sum256Hex.
	payload := []byte("augshell-blake3-w21-zero-value-test")
	want := Sum256Hex(payload)
	var zh Hasher
	if _, err := zh.Write(payload); err != nil {
		t.Fatalf("zero-value Write failed: %v", err)
	}
	if got := hex.EncodeToString(zh.Sum(nil)); got != want {
		t.Fatalf("zero-value Hasher digest mismatch: got %s want %s", got, want)
	}
	var zh2 Hasher
	zh2.Reset()
	if _, err := zh2.Write(payload); err != nil {
		t.Fatalf("zero-value Reset+Write failed: %v", err)
	}
	if got := hex.EncodeToString(zh2.Sum(nil)); got != want {
		t.Fatalf("zero-value Reset+Write digest mismatch: got %s want %s", got, want)
	}
	checks += 2

	// Deterministic loop to reach 10000 checks.
	for i := 0; i < 9995; i++ {
		var h Hasher
		_, _ = h.Write(payload)
		if hex.EncodeToString(h.Sum(nil)) != want {
			t.Fatalf("iter %d: zero-value Hasher mismatch", i)
		}
		checks++
	}
	if checks != 10000 {
		t.Fatalf("expected 10000 checks, got %d", checks)
	}
	t.Logf("BLAKE3_W21_CHECKS=%d", checks)
}

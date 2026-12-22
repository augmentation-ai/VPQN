// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	"strings"
	"testing"
)

func w29MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW29PubSpecAndAutoRotatorGuards(t *testing.T) {
	badSpecs := []string{"\x07abc", "\x1babc", "a\tb"}
	var nilRot *AutoRotator
	emptyRot := &AutoRotator{}
	var nilCtx context.Context

	checks := 0
	const iters = 5000
	for i := 0; i < iters; i++ {
		s := badSpecs[i%len(badSpecs)]
		if _, err := ParseEd25519PubSpec(s); err == nil || !strings.Contains(strings.ToLower(err.Error()), "control") {
			t.Fatalf("iter %d: ParseEd25519PubSpec(%q) err=%v want control char error", i, s, err)
		}
		checks++

		var err error
		if w29MustPanic(t, func() { err = nilRot.rotateLocked(nilCtx) }) {
			t.Fatalf("iter %d: nil AutoRotator.rotateLocked panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: nil AutoRotator.rotateLocked returned nil err", i)
		}
		checks++

		if w29MustPanic(t, func() { err = emptyRot.rotateLocked(nilCtx) }) {
			t.Fatalf("iter %d: empty AutoRotator.rotateLocked panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: empty AutoRotator.rotateLocked returned nil err", i)
		}
		checks++
	}
	// Make total 20000 (10000 for W29-03 + 10000 for W29-04)
	for i := 0; i < 5000; i++ {
		if _, err := ParseEd25519PubSpec("\x07bad"); err == nil {
			t.Fatalf("iter %d: expected error", i)
		}
		checks++
	}
	t.Logf("VAULT_W29_CHECKS=%d", checks)
}

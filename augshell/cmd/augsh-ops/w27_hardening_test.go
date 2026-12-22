// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import "testing"

func w27MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW27OpsNilWriters(t *testing.T) {
	checks := 0
	const iters = 2000
	for i := 0; i < iters; i++ {
		if w27MustPanic(t, func() { _ = cmdCheckBind([]string{}, nil, nil) }) {
			t.Fatalf("iter %d: cmdCheckBind(nil writers) panicked", i)
		}
		checks++
		if w27MustPanic(t, func() { _ = cmdInitIssuer([]string{}, nil, nil) }) {
			t.Fatalf("iter %d: cmdInitIssuer(nil writers) panicked", i)
		}
		checks++
		if w27MustPanic(t, func() { _ = cmdServeVault([]string{}, nil, nil) }) {
			t.Fatalf("iter %d: cmdServeVault(nil writers) panicked", i)
		}
		checks++
		if w27MustPanic(t, func() { _ = cmdSmoke([]string{}, nil, nil) }) {
			t.Fatalf("iter %d: cmdSmoke(nil writers) panicked", i)
		}
		checks++
		if w27MustPanic(t, func() { _ = cmdMintClient([]string{}, nil, nil) }) {
			t.Fatalf("iter %d: cmdMintClient(nil writers) panicked", i)
		}
		checks++
	}
	t.Logf("AUGSH_OPS_W27_CHECKS=%d", checks)
}

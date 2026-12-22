// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"context"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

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

func TestW28AugshNilWriters(t *testing.T) {
	checks := 0
	const iters = 2000
	for i := 0; i < iters; i++ {
		if w28MustPanic(t, func() { _ = run([]string{"version"}, nil, nil) }) {
			t.Fatalf("iter %d: run(version, nil, nil) panicked", i)
		}
		checks++
		if w28MustPanic(t, func() { _ = runWhoAmICMD([]string{"--help"}, nil, nil) }) {
			t.Fatalf("iter %d: runWhoAmICMD(nil writers) panicked", i)
		}
		checks++
		if w28MustPanic(t, func() { _ = runExecCMD("exec", nil, nil, nil) }) {
			t.Fatalf("iter %d: runExecCMD(nil writers) panicked", i)
		}
		checks++
		if w28MustPanic(t, func() { _ = runTransferCMD(nil, nil, nil) }) {
			t.Fatalf("iter %d: runTransferCMD(nil writers) panicked", i)
		}
		checks++
		if w28MustPanic(t, func() { _ = runADBCMD(nil, nil, nil) }) {
			t.Fatalf("iter %d: runADBCMD(nil writers) panicked", i)
		}
		checks++
	}
	t.Logf("AUGSH_WRITER_W28_CHECKS=%d", checks)
}

func TestW28RemoteSessionNilReceiver(t *testing.T) {
	var rs *remoteSession
	checks := 0
	const iters = 3334
	for i := 0; i < iters; i++ {
		if w28MustPanic(t, func() { _, _ = rs.verifyToken(capability.Token{}, "exec.readonly") }) {
			t.Fatalf("iter %d: nil remoteSession.verifyToken panicked", i)
		}
		checks++
		if w28MustPanic(t, func() { _, _ = rs.resolveToken(context.Background(), "exec.readonly") }) {
			t.Fatalf("iter %d: nil remoteSession.resolveToken panicked", i)
		}
		checks++
		if w28MustPanic(t, func() { _, _ = rs.resolveBiometric(context.Background(), "exec.privileged", "aa", "r") }) {
			t.Fatalf("iter %d: nil remoteSession.resolveBiometric panicked", i)
		}
		checks++
	}
	t.Logf("AUGSH_SESS_W28_CHECKS=%d", checks)
}

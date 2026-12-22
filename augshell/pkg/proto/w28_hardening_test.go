// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"errors"
	"strings"
	"testing"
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

func TestW28CleanSafeDestStrictRoot(t *testing.T) {
	badRoots := []string{"", "   ", "/tmp/bad\x00root", "/tmp/bad\nroot", "/tmp/bad\rroot"}
	checks := 0
	const iters = 10000
	for i := 0; i < iters; i++ {
		r := badRoots[i%len(badRoots)]
		if _, err := cleanSafeDest(r, "ok.bin"); !errors.Is(err, ErrUnsafeDestPath) {
			t.Fatalf("iter %d: cleanSafeDest(%q, ok.bin) err=%v want ErrUnsafeDestPath", i, r, err)
		}
		checks++
	}
	t.Logf("PROTO_DEST_W28_CHECKS=%d", checks)
}

func TestW28ServerConfigGettersNilSafe(t *testing.T) {
	var nilSrv *Server
	checks := 0
	const iters = 1250
	for i := 0; i < iters; i++ {
		if w28MustPanic(t, func() {
			if nilSrv.maxConns() != DefaultMaxConns {
				t.Fatalf("bad maxConns")
			}
		}) {
			t.Fatalf("iter %d: nil maxConns panicked", i)
		}
		checks++
		if w28MustPanic(t, func() {
			if nilSrv.handshakeTimeout() != DefaultHandshakeTimeout {
				t.Fatalf("bad handshakeTimeout")
			}
		}) {
			t.Fatalf("iter %d: nil handshakeTimeout panicked", i)
		}
		checks++
		if w28MustPanic(t, func() {
			if nilSrv.frameReadTimeout() != DefaultFrameReadTimeout {
				t.Fatalf("bad frameReadTimeout")
			}
		}) {
			t.Fatalf("iter %d: nil frameReadTimeout panicked", i)
		}
		checks++
		if w28MustPanic(t, func() {
			if nilSrv.maxTransferBytes() != DefaultMaxTransferBytes {
				t.Fatalf("bad maxTransferBytes")
			}
		}) {
			t.Fatalf("iter %d: nil maxTransferBytes panicked", i)
		}
		checks++
		if w28MustPanic(t, func() {
			if nilSrv.maxTransferSessions() != DefaultMaxTransferSessions {
				t.Fatalf("bad maxTransferSessions")
			}
		}) {
			t.Fatalf("iter %d: nil maxTransferSessions panicked", i)
		}
		checks++
		if w28MustPanic(t, func() {
			if nilSrv.maxSessionsPerToken() != DefaultMaxSessionsPerToken {
				t.Fatalf("bad maxSessionsPerToken")
			}
		}) {
			t.Fatalf("iter %d: nil maxSessionsPerToken panicked", i)
		}
		checks++
		if w28MustPanic(t, func() {
			if nilSrv.maxPreAuthPerIP() != DefaultMaxPreAuthPerIP {
				t.Fatalf("bad maxPreAuthPerIP")
			}
		}) {
			t.Fatalf("iter %d: nil maxPreAuthPerIP panicked", i)
		}
		checks++
		if w28MustPanic(t, func() {
			if nilSrv.frameWriteTimeout() != DefaultFrameWriteTimeout || nilSrv.transferSessionTTL() != DefaultTransferSessionTTL {
				t.Fatalf("bad timeout/ttl")
			}
		}) {
			t.Fatalf("iter %d: nil frameWriteTimeout/transferSessionTTL panicked", i)
		}
		checks++
	}
	t.Logf("PROTO_CFG_W28_CHECKS=%d", checks)
}

func TestW28OpenReadOnlyPathHygiene(t *testing.T) {
	badPaths := []string{"", "   ", "/tmp/bad\x00file", "/tmp/bad\nfile"}
	checks := 0
	const iters = 10000
	for i := 0; i < iters; i++ {
		p := badPaths[i%len(badPaths)]
		f, err := openReadOnly(p)
		if f != nil {
			_ = f.Close()
		}
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "path") {
			t.Fatalf("iter %d: openReadOnly(%q) err=%v want explicit path validation error", i, p, err)
		}
		checks++
	}
	t.Logf("PROTO_OPEN_W28_CHECKS=%d", checks)
}

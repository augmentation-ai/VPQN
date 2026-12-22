// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"testing"
)

func TestProtoW23Hardening(t *testing.T) {
	checks := 0

	// Nil *Server and zero-value Server must not SIGSEGV in Addr() or Close().
	var nilSrv *Server
	zeroSrv := &Server{}
	for i := 0; i < 4000; i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: Server.Addr panicked: %v", i, r)
				}
			}()
			if got := nilSrv.Addr(); got != "" {
				t.Fatalf("nil Server.Addr = %q, want empty", got)
			}
			if got := zeroSrv.Addr(); got != "" {
				t.Fatalf("zero Server.Addr = %q, want empty", got)
			}
		}()
		checks++

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: Server.Close panicked: %v", i, r)
				}
			}()
			_ = nilSrv.Close()
			_ = zeroSrv.Close()
		}()
		checks++
	}

	t.Logf("PROTO_W23_CHECKS=%d", checks)
}

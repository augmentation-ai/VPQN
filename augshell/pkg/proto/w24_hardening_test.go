// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"testing"
)

func TestProtoW24Hardening(t *testing.T) {
	checks := 0

	var nilSrv *Server
	for i := 0; i < 5000; i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: nil Server.appendAudit panicked: %v", i, r)
				}
			}()
			seq, hash := nilSrv.appendAudit("c", "p", "s", "a", "", "", "DENY", "r")
			if seq != 0 || hash != "" {
				t.Fatalf("unexpected audit return: %d %q", seq, hash)
			}
		}()
		checks++

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: nil Server.reapSessionsLoop panicked: %v", i, r)
				}
			}()
			nilSrv.reapSessionsLoop()
		}()
		checks++
	}

	t.Logf("PROTO_W24_CHECKS=%d", checks)
}

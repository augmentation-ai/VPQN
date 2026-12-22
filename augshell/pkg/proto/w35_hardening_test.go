// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

func TestW35ProtoPruneNilSessionAndDialADBValidation(t *testing.T) {
	checks := 0
	const iters = 4625

	now := time.Unix(1700000000, 0).UTC()
	cli := &Client{}
	var tok capability.Token

	for i := 0; i < iters; i++ {
		s := &Server{
			sessions: map[string]*transferSession{
				"nil-entry": nil,
			},
		}
		s.pruneExpiredSessions(now)
		if len(s.sessions) != 0 {
			t.Fatalf("pruneExpiredSessions retained nil entry: %d", len(s.sessions))
		}
		checks++

		if _, err := cli.DialADB(context.Background(), "", tok, nil, capability.ScopeADBLogcat, "logcat", ""); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("DialADB empty addr err=%v", err)
		}
		checks++

		if _, err := cli.DialADB(context.Background(), "127.0.0.1:8443", tok, nil, capability.ScopeADBLogcat, "logcat\x01", ""); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("DialADB ctrl action err=%v", err)
		}
		checks++

		if _, err := cli.DialADB(context.Background(), "127.0.0.1:8443", tok, nil, capability.ScopeADBLogcat, "logcat", "sha\x7f"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("DialADB ctrl targetSHA256 err=%v", err)
		}
		checks++
	}

	t.Logf("PROTO_W35_CHECKS=%d", checks)
}

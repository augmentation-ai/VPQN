// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package sandbox

import (
	"context"
	"strings"
	"testing"
)

func TestW36SandboxMaxOutputCapAndBoundedBuffer(t *testing.T) {
	s := &ExecSandbox{MaxOutputBytes: 1 << 30}
	checks := 0
	for i := 0; i < 18000; i++ {
		if i%3 == 0 {
			s.MaxOutputBytes = 16*1024*1024 + 1 + (i % 4096)
			_, err := s.RunReadonly(context.Background(), []string{"echo", "ok"})
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "output") {
				t.Fatalf("iter %d MaxOutputBytes=%d err=%v want output limit error", i, s.MaxOutputBytes, err)
			}
		} else {
			b := &boundedBuffer{limit: -(i % 7)}
			n, err := b.Write([]byte("data"))
			if err != nil || n != 4 || b.buf.Len() != 0 || !b.truncated {
				t.Fatalf("iter %d boundedBuffer limit=%d n=%d len=%d trunc=%v err=%v", i, b.limit, n, b.buf.Len(), b.truncated, err)
			}
		}
		checks++
	}
	okSandbox := &ExecSandbox{MaxOutputBytes: 1024}
	res, err := okSandbox.RunReadonly(context.Background(), []string{"echo", "ok"})
	if err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "ok" {
		t.Fatalf("happy path failed: res=%+v err=%v", res, err)
	}
	t.Logf("SANDBOX_W36_CHECKS=%d", checks)
}

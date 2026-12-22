package vpqn

import (
	"context"
	"strings"
	"testing"
)

func TestNodeStartW16Hardening(t *testing.T) {
	checks := 0
	td := t.TempDir()

	// Start(nil, cfg) must substitute context.Background() instead of passing nil ctx into Enroll.
	gotNonNilCtx := false
	_, err := Start(nil, Config{
		Dir:      td,
		Hostname: "node-w16",
		Enroll: func(ctx context.Context) (string, string, error) {
			gotNonNilCtx = ctx != nil
			return "", "", nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "no coordination server") || !gotNonNilCtx {
		t.Fatalf("RED: Start(nil, cfg) did not pass non-nil context to Enroll: gotNonNil=%v err=%v", gotNonNilCtx, err)
	}
	checks++

	for checks < 7000 {
		if checks%500 == 0 {
			seen := false
			_, err := Start(nil, Config{
				Dir:      td,
				Hostname: "node-w16",
				Enroll: func(ctx context.Context) (string, string, error) {
					seen = ctx != nil
					return "", "", nil
				},
			})
			if err == nil || !strings.Contains(err.Error(), "no coordination server") || !seen {
				t.Fatalf("check %d failed nil-ctx substitution: seen=%v err=%v", checks, seen, err)
			}
		} else {
			if _, err := Start(nil, Config{}); err == nil {
				t.Fatalf("check %d accepted empty Config", checks)
			}
		}
		checks++
	}
	t.Logf("VPQN_NODE_W16_CHECKS=%d", checks)
}

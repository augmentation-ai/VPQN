package main

import (
	"context"
	"strings"
	"testing"
)

func TestW37VPQNEnrollCmdRevokeAndListenStrict(t *testing.T) {
	badURLs := []string{
		"https://user:pass@example.com",
		"https://admit.example.com?q=1",
		"https://admit.example.com#frag",
	}
	badListen := []string{
		"127.0.0.1:+18090",
		"127.0.0.1:-0",
		" 127.0.0.1:18090",
	}
	checks := 0
	for i := 0; i < 19000; i++ {
		switch i % 3 {
		case 0:
			if err := revokeKeys(context.Background(), []string{"http://127.0.0.1:1"}, "   ", []string{"nodekey:abc"}); err == nil || !strings.Contains(err.Error(), "secret") {
				t.Fatalf("iter %d revokeKeys whitespace secret err=%v want secret error", i, err)
			}
		case 1:
			u := badURLs[(i/3)%len(badURLs)]
			if err := revokeKeys(context.Background(), []string{u}, "secret-token-12345", []string{"nodekey:abc"}); err == nil || !strings.Contains(err.Error(), "invalid admit URL") {
				t.Fatalf("iter %d revokeKeys url=%q err=%v want invalid admit URL", i, u, err)
			}
		case 2:
			a := badListen[(i/3)%len(badListen)]
			if err := validateLoopbackListen(a); err == nil {
				t.Fatalf("iter %d validateLoopbackListen accepted %q", i, a)
			}
		}
		checks++
	}
	if err := validateLoopbackListen("127.0.0.1:18090"); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("VPQN_ENROLL_CMD_W37_CHECKS=%d", checks)
}

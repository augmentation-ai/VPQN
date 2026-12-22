package main

import (
	"testing"
)

func TestW37VPQNAdmitCmdListenDigitsOnly(t *testing.T) {
	bad := []string{
		"127.0.0.1:+18096",
		"127.0.0.1:-0",
		"127.0.0.1:18096 ",
		" 127.0.0.1:18096",
	}
	checks := 0
	for i := 0; i < 19000; i++ {
		a := bad[i%len(bad)]
		if err := validateLoopbackListen(a); err == nil {
			t.Fatalf("iter %d validateLoopbackListen accepted %q", i, a)
		}
		checks++
	}
	if err := validateLoopbackListen("127.0.0.1:18096"); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("VPQN_ADMIT_CMD_W37_CHECKS=%d", checks)
}

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW31VPQNEnrollCLICtrlValidation(t *testing.T) {
	checks := 0
	const iters = 2800

	dir := t.TempDir()
	secTab := filepath.Join(dir, "sec-tab")
	if err := os.WriteFile(secTab, []byte("0123456789abcdef\t1\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	for i := 0; i < iters; i++ {
		if err := validateLoopbackListen(""); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("validateLoopbackListen empty err=%v", err)
		}
		checks++
		if err := validateLoopbackListen("127.0.0.1:18090\x7f"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("validateLoopbackListen DEL err=%v", err)
		}
		checks++
		if _, err := readSecretFile(secTab); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("readSecretFile tab err=%v want control character", err)
		}
		checks++
		if err := revokeKeys(context.Background(), []string{"http://127.0.0.1:1"}, "bad\x01secret", []string{"nodekey:abc"}); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("revokeKeys ctrl secret err=%v want control character", err)
		}
		checks++
		if err := revokeKeys(context.Background(), []string{"http://127.0.0.1:1\x01"}, "goodsecret123456", []string{"nodekey:abc"}); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("revokeKeys ctrl url err=%v want control character", err)
		}
		checks++
	}

	t.Logf("VPQN_ENROLL_CLI_W31_CHECKS=%d", checks)
}

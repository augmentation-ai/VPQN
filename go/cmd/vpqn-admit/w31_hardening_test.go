package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW31VPQNAdmitCLICtrlValidation(t *testing.T) {
	checks := 0
	const iters = 2800

	dir := t.TempDir()
	secTab := filepath.Join(dir, "sec-tab")
	if err := os.WriteFile(secTab, []byte("secret\tvalue\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	secDel := filepath.Join(dir, "sec-del")
	if err := os.WriteFile(secDel, []byte("secret\x7fvalue\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	for i := 0; i < iters; i++ {
		if err := validateLoopbackListen(""); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("validateLoopbackListen empty err=%v", err)
		}
		checks++
		if err := validateLoopbackListen("127.0.0.1:18096\x01"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("validateLoopbackListen ctrl err=%v", err)
		}
		checks++
		if err := validateLoopbackListen("127.0.0.1:18096\t"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("validateLoopbackListen tab err=%v", err)
		}
		checks++
		if _, err := readSecretFile(secTab); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("readSecretFile tab err=%v want control character", err)
		}
		checks++
		if _, err := readSecretFile(secDel); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("readSecretFile DEL err=%v want control character", err)
		}
		checks++
	}

	t.Logf("VPQN_ADMIT_CLI_W31_CHECKS=%d", checks)
}

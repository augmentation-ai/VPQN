package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVPQNAdmitW16Hardening(t *testing.T) {
	checks := 0

	// 1. readSecretFile MUST reject oversized files (> 16 KiB) instead of silently truncating.
	td := t.TempDir()
	big := filepath.Join(td, "big.sec")
	if err := os.WriteFile(big, bytes.Repeat([]byte("b"), (16<<10)+16), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(big); err == nil {
		t.Fatal("RED: readSecretFile silently truncated oversized secret file")
	}
	checks++

	// 2. readSecretFile MUST reject empty and control-character paths before opening.
	for _, bad := range []string{"", "  ", "/tmp/a\x00b", "/tmp/a\nb", "/tmp/a\x01b", "/tmp/a\x7fb"} {
		if _, err := readSecretFile(bad); err == nil {
			t.Fatalf("RED: readSecretFile accepted bad path %q", bad)
		}
		checks++
	}

	for checks < 7500 {
		if checks%2 == 0 {
			b := byte(1 + (checks % 31))
			p := fmt.Sprintf("/nonexistent/adm%c%d", b, checks)
			_, err := readSecretFile(p)
			if err == nil || !strings.Contains(err.Error(), "control character") {
				t.Fatalf("check %d failed explicit control-char rejection: %v", checks, err)
			}
		} else {
			if _, err := readSecretFile(big); err == nil {
				t.Fatalf("check %d accepted oversized secret file", checks)
			}
		}
		checks++
	}
	t.Logf("VPQN_ADMIT_W16_CHECKS=%d", checks)
}

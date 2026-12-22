package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestW37VPQNCmdDoCallStrictAPIAndToken(t *testing.T) {
	dir := t.TempDir()
	// Hardlinked api.token must be refused before dialing.
	tokPath := filepath.Join(dir, "api.token")
	tokAlias := filepath.Join(dir, "tok.alias")
	if err := os.WriteFile(tokPath, []byte("secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(tokPath, tokAlias); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "api.addr"), []byte("127.0.0.1:1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dirNonLoop := t.TempDir()
	if err := os.WriteFile(filepath.Join(dirNonLoop, "api.token"), []byte("secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirNonLoop, "api.addr"), []byte("198.51.100.10:8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	checks := 0
	var buf bytes.Buffer
	for i := 0; i < 19000; i++ {
		buf.Reset()
		if i%2 == 0 {
			err := doCall(dir, "GET", "/v1/health", "", &buf)
			if err == nil || !bytes.Contains([]byte(err.Error()), []byte("hardlink")) {
				t.Fatalf("iter %d hardlinked api.token err=%v want hardlink refusal", i, err)
			}
		} else {
			err := doCall(dirNonLoop, "GET", "/v1/health", "", &buf)
			if err == nil || !bytes.Contains([]byte(err.Error()), []byte("loopback")) {
				t.Fatalf("iter %d non-loopback api.addr err=%v want loopback refusal", i, err)
			}
		}
		checks++
	}
	t.Logf("VPQN_CMD_W37_CHECKS=%d", checks)
}

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW30CLIReadLinkDoCallAndValidateLinkBase(t *testing.T) {
	checks := 0
	const iters = 1100

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	tmpDir := t.TempDir()
	// Plant a decoy link.json in CWD: readLink("") must NEVER read it.
	if err := os.WriteFile(filepath.Join(tmpDir, "link.json"), []byte(`{"base":"https://decoy","device_id":"d","token":"t"}`), 0o600); err != nil {
		t.Fatalf("WriteFile decoy: %v", err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	for i := 0; i < iters; i++ {
		if _, err := readLink(""); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("readLink empty err=%v want empty error (must not read CWD link.json)", err)
		}
		checks++
		if _, err := readLink("   "); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("readLink whitespace err=%v want empty error", err)
		}
		checks++
		if _, err := readLink("/tmp/x\x01"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("readLink ctrl err=%v want control character", err)
		}
		checks++

		var buf bytes.Buffer
		if err := doCall("", "GET", "/v1/health", "", &buf); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("doCall empty dir err=%v want empty error", err)
		}
		checks++
		if err := doCall("/tmp/x\x01", "GET", "/v1/health", "", &buf); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("doCall ctrl dir err=%v want control character", err)
		}
		checks++
		if err := doCall(tmpDir, "", "/v1/health", "", &buf); err == nil || !strings.Contains(err.Error(), "method") {
			t.Fatalf("doCall empty method err=%v want method error", err)
		}
		checks++
		if err := doCall(tmpDir, "GET\x01", "/v1/health", "", &buf); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("doCall ctrl method err=%v want control character", err)
		}
		checks++
		if err := doCall(tmpDir, "GET", "/v1/health\x7f", "", &buf); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("doCall ctrl path err=%v want control character", err)
		}
		checks++

		if _, err := validateLinkBase("https://example.com\t", false); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("validateLinkBase tab err=%v want control character", err)
		}
		checks++
		if _, err := validateLinkBase("https://example.com\x01", false); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("validateLinkBase ctrl err=%v want control character", err)
		}
		checks++
	}

	t.Logf("VPQN_CLI_W30_CHECKS=%d", checks)
}

package vpqn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW32NodeStateHelpersRejectBlankAndCtrlDir(t *testing.T) {
	checks := 0
	const iters = 3000

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	tmpDir := t.TempDir()
	// Plant decoy state files in CWD: blank dir must NEVER inspect them.
	if err := os.WriteFile(filepath.Join(tmpDir, "control.url"), []byte("https://decoy.example\n"), 0o600); err != nil {
		t.Fatalf("WriteFile control.url: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, joinedFile), []byte("1\n"), 0o600); err != nil {
		t.Fatalf("WriteFile joined: %v", err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	for i := 0; i < iters; i++ {
		if _, err := readControl(""); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("readControl empty err=%v (must not read CWD control.url)", err)
		}
		checks++
		if _, err := readControl("/tmp/x\x01"); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("readControl ctrl err=%v", err)
		}
		checks++
		if _, err := savedControlFromState(""); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("savedControlFromState empty err=%v", err)
		}
		checks++
		if hasJoined("") {
			t.Fatalf("hasJoined empty returned true from CWD decoy")
		}
		checks++
		if neverJoined("") {
			t.Fatalf("neverJoined empty returned true")
		}
		checks++
	}

	t.Logf("VPQN_STATE_W32_CHECKS=%d", checks)
}

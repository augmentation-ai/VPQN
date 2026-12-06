package mobile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReviewForgetRejectsEmptyDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := Forget(""); err == nil {
		t.Fatal("empty Forget path silently resolved against the working directory")
	}
}

func TestReviewCrashLogRejectsOrRestrictsExistingPublicFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "crash.log")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CrashLog(p); err != nil {
		return
	}
	t.Cleanup(func() { CrashLog("") })
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("crash output file remains mode %04o", got)
	}
}

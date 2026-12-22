package vpqn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW28ProcessEnvStrictDir(t *testing.T) {
	tmp := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	wd := filepath.Join(tmp, "wd")
	if err := os.MkdirAll(wd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(wd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	t.Setenv("TS_LOGS_DIR", "")
	t.Setenv("TS_NO_LOGS_NO_SUPPORT", "")

	bad := []string{"", "   ", filepath.Join(tmp, "bad\x00dir"), filepath.Join(tmp, "bad\ndir")}
	checks := 0
	const iters = 10000
	for i := 0; i < iters; i++ {
		d := bad[i%len(bad)]
		err := processEnv(d)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "invalid") {
			t.Fatalf("iter %d: processEnv(%q) err=%v want invalid dir error", i, d, err)
		}
		if entries, rerr := os.ReadDir(wd); rerr == nil && len(entries) != 0 {
			t.Fatalf("iter %d: processEnv(%q) created entries in CWD: %v", i, d, entries)
		}
		checks++
	}
	t.Logf("VPQN_ENV_W28_CHECKS=%d", checks)
}

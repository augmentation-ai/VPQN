package mobile

import (
	"errors"
	mrand "math/rand"
	"path/filepath"
	"testing"
)

func TestW7_VPQN_W7_07_AsJSONAndCrashLogControls(t *testing.T) {
	// asJSON must propagate json.Marshal errors (e.g. func/chan value) instead of ignoring err.
	if _, err := asJSON(make(chan int), nil); err == nil {
		t.Fatalf("asJSON silently ignored json.Marshal error")
	}
	if _, err := asJSON("ok", errors.New("boom")); err == nil {
		t.Fatalf("asJSON dropped input error")
	}
	// CrashLog must refuse control chars in absolute path.
	if err := CrashLog(filepath.Join(t.TempDir(), "bad\nlog")); err == nil {
		t.Fatalf("CrashLog accepted newline in path")
	}
	if err := CrashLog(filepath.Join(t.TempDir(), "bad\x00log")); err == nil {
		t.Fatalf("CrashLog accepted NUL in path")
	}
}

func TestW7_FuzzMobileCrashLogAndJSON(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122277))
	bad := []string{"relative.log", "/tmp/a\nb", "/tmp/a\rb", "/tmp/a\x00b", "sub/file.log"}
	checks := 0
	for i := 0; i < 1500; i++ {
		if i%3 == 0 {
			if err := CrashLog(bad[rng.Intn(len(bad))]); err == nil {
				t.Fatalf("CrashLog accepted unsafe path")
			}
		} else {
			if _, err := asJSON(make(chan int), nil); err == nil {
				t.Fatalf("asJSON ignored marshal error")
			}
		}
		checks++
	}
	t.Logf("MOBILE_W7_CHECKS=%d", checks)
}

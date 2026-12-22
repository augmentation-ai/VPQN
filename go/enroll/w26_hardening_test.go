package enroll

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func w26MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW26EnrollStateAndAuthGuards(t *testing.T) {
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

	var nilSrv *Server
	emptySrv := &Server{StatePath: "", devices: map[string]*Device{}}
	ctrlSrv := &Server{StatePath: filepath.Join(tmp, "bad\nstate.json")}
	nulSrv := &Server{StatePath: filepath.Join(tmp, "bad\x00state.json")}

	checks := 0
	const iters = 1500
	for i := 0; i < iters; i++ {
		var err error
		if w26MustPanic(t, func() { err = nilSrv.save() }) {
			t.Fatalf("iter %d: nil Server.save() panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: nil Server.save() returned nil error", i)
		}
		checks++

		err = emptySrv.save()
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "empty") {
			t.Fatalf("iter %d: emptySrv.save() err=%v want empty state path error", i, err)
		}
		if entries, rerr := os.ReadDir(wd); rerr == nil && len(entries) != 0 {
			t.Fatalf("iter %d: emptySrv.save() wrote %d temp files in CWD", i, len(entries))
		}
		checks++

		if err := ctrlSrv.Load(); err == nil || !strings.Contains(strings.ToLower(err.Error()), "control") {
			t.Fatalf("iter %d: ctrlSrv.Load() err=%v want control char error", i, err)
		}
		if err := nulSrv.Load(); err == nil || !strings.Contains(strings.ToLower(err.Error()), "control") {
			t.Fatalf("iter %d: nulSrv.Load() err=%v want control char error", i, err)
		}
		checks++

		var ok bool
		if w26MustPanic(t, func() { ok = nilSrv.authed(nil) }) {
			t.Fatalf("iter %d: nil Server.authed(nil) panicked", i)
		}
		if ok {
			t.Fatalf("iter %d: nil Server.authed(nil) returned true", i)
		}
		if w26MustPanic(t, func() { ok = emptySrv.authed(nil) }) {
			t.Fatalf("iter %d: emptySrv.authed(nil) panicked", i)
		}
		if ok {
			t.Fatalf("iter %d: emptySrv.authed(nil) returned true", i)
		}
		checks++
	}
	t.Logf("ENROLL_W26_CHECKS=%d", checks)
}

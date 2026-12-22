package enroll

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW36EnrollLoadRefusesHardlink(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "enroll.json")
	alias := filepath.Join(dir, "alias.json")
	if err := os.WriteFile(state, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(state, alias); err != nil {
		t.Fatal(err)
	}
	single := filepath.Join(dir, "single.json")
	if err := os.WriteFile(single, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sHard := &Server{StatePath: state}
	sSingle := &Server{StatePath: single}

	checks := 0
	for i := 0; i < 18000; i++ {
		if err := sHard.Load(); err == nil || !strings.Contains(strings.ToLower(err.Error()), "hardlink") {
			t.Fatalf("iter %d hardlinked state Load() err=%v want hardlink refusal", i, err)
		}
		checks++
	}
	if err := sSingle.Load(); err != nil {
		t.Fatalf("happy path Load() failed: %v", err)
	}
	t.Logf("ENROLL_W36_CHECKS=%d", checks)
}

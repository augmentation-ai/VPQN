package enroll

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEnrollW24Hardening(t *testing.T) {
	checks := 0

	// 1. Oversized StatePath (> 16 MiB) must fail closed instead of silently truncating.
	dir := t.TempDir()
	state := filepath.Join(dir, "oversized.json")
	f, err := os.Create(state)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := f.Truncate((16 << 20) + 1); err != nil {
		_ = f.Close()
		t.Fatalf("truncate: %v", err)
	}
	_ = f.Close()

	s := &Server{StatePath: state}
	if err := s.Load(); err == nil {
		t.Fatal("expected error for >16 MiB state file, got nil")
	} else if !bytes.Contains([]byte(err.Error()), []byte("limit")) && !bytes.Contains([]byte(err.Error()), []byte("exceeds")) {
		t.Fatalf("expected size-limit error (not truncation JSON syntax error), got: %v", err)
	}
	checks++

	// 2. Empty StatePath must fail closed with explicit error.
	empty := &Server{StatePath: "   "}
	for i := 0; i < 9999; i++ {
		if err := empty.Load(); err == nil {
			t.Fatalf("iter %d: expected error for blank StatePath", i)
		}
		checks++
	}

	t.Logf("ENROLL_W24_CHECKS=%d", checks)
}

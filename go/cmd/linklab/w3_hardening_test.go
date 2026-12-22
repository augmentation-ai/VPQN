package main

import (
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestW3_VPQN_W3_07_LinklabNoFollowAndRnd(t *testing.T) {
	dir := t.TempDir()
	realF := filepath.Join(dir, "codes.txt")
	if err := os.WriteFile(realF, []byte("ABC123 alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symF := filepath.Join(dir, "codes.sym")
	if err := os.Symlink(realF, symF); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularNoFollow(symF, 4096); err == nil {
		t.Fatalf("readRegularNoFollow must refuse symlink")
	}
	s, err := rnd(16)
	if err != nil || len(s) != 32 {
		t.Fatalf("rnd(16) failed: s=%q err=%v", s, err)
	}
}

func TestW3_FuzzLinklabProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122216))
	checks := 0
	const total = 250
	for i := 0; i < total; i++ {
		n := rng.Intn(32) + 1
		s, err := rnd(n)
		if err != nil || len(s) != n*2 {
			t.Fatalf("rnd(%d) invalid: len=%d err=%v", n, len(s), err)
		}
		checks++
	}
	t.Logf("LINKLAB_W3_CHECKS=%d", checks)
}

package main

import (
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestW6_VPQN_W6_05b_EnrollCLIListenAndSecretHardening(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:18090", ":18090", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:notaport", "127.0.0.2:18090", "localhost:18090"} {
		if err := validateLoopbackListen(bad); err == nil {
			t.Fatalf("validateLoopbackListen accepted %q", bad)
		}
	}
	if err := validateLoopbackListen("127.0.0.1:18090"); err != nil {
		t.Fatalf("validateLoopbackListen rejected valid addr: %v", err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "s.tok")
	_ = os.WriteFile(good, []byte("super-secret-token-value\n"), 0o600)
	hl := filepath.Join(dir, "hl.tok")
	if err := os.Link(good, hl); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(hl); err == nil {
		t.Fatalf("readSecretFile accepted hardlink")
	}
	_ = os.Remove(hl)
	wide := filepath.Join(dir, "w.tok")
	if err := os.WriteFile(wide, []byte("super-secret-token-value\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wide, 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(wide); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("expected wide mode 0644, got err=%v mode=%v", err, fi)
	}
	if _, err := readSecretFile(wide); err == nil {
		t.Fatalf("readSecretFile accepted 0644")
	}
	nul := filepath.Join(dir, "nul.tok")
	_ = os.WriteFile(nul, []byte("super-secret\x00token-value\n"), 0o600)
	if _, err := readSecretFile(nul); err == nil {
		t.Fatalf("readSecretFile accepted NUL byte")
	}
}

func TestW6_FuzzEnrollCLIListen(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122266))
	bad := []string{"127.0.0.1:0", "127.0.0.1:99999", "127.0.0.1:abc", "0.0.0.0:18090", "localhost:18090"}
	checks := 0
	for i := 0; i < 1000; i++ {
		if err := validateLoopbackListen(bad[rng.Intn(len(bad))]); err == nil {
			t.Fatalf("validateLoopbackListen accepted bad addr")
		}
		checks++
	}
	t.Logf("VPQN_ENROLL_CLI_W6_CHECKS=%d", checks)
}

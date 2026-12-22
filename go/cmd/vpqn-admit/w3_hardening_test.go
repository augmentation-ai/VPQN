package main

import (
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestW3_VPQN_W3_08_AdmitListenAndSecretNoFollow(t *testing.T) {
	dir := t.TempDir()
	realF := filepath.Join(dir, "secret")
	if err := os.WriteFile(realF, []byte("tok-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symF := filepath.Join(dir, "sym")
	if err := os.Symlink(realF, symF); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(symF); err == nil {
		t.Fatalf("readSecretFile must refuse symlink")
	}
	if err := validateLoopbackListen("127.0.0.1:0"); err == nil {
		t.Fatalf("validateLoopbackListen must refuse port 0")
	}
	if err := validateLoopbackListen("127.0.0.1:18096"); err != nil {
		t.Fatalf("valid loopback refused: %v", err)
	}
}

func TestW3_FuzzAdmitMainProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122217))
	checks := 0
	const total = 250
	addrs := []string{"127.0.0.1:18096", "127.0.0.1:0", "127.0.0.1:70000", "0.0.0.0:18096", "[::1]:18096", "localhost:18096", "bad"}
	for i := 0; i < total; i++ {
		a := addrs[rng.Intn(len(addrs))]
		err := validateLoopbackListen(a)
		if err == nil && a != "127.0.0.1:18096" {
			t.Fatalf("unexpected listen accepted: %q", a)
		}
		checks++
	}
	t.Logf("VPQN_ADMIT_W3_CHECKS=%d", checks)
}

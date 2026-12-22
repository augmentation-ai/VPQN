package main

import (
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestW6_VPQN_W6_05a_ReadSecretFileHardening(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "s.tok")
	if err := os.WriteFile(good, []byte("secret-value-0123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readSecretFile(good); err != nil || got != "secret-value-0123456" {
		t.Fatalf("valid secret failed: got=%q err=%v", got, err)
	}
	// Hardlink must be refused.
	hl := filepath.Join(dir, "hl.tok")
	if err := os.Link(good, hl); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(hl); err == nil {
		t.Fatalf("readSecretFile accepted hardlink")
	}
	_ = os.Remove(hl)
	// World-readable must be refused.
	wide := filepath.Join(dir, "w.tok")
	if err := os.WriteFile(wide, []byte("secret-value-0123456\n"), 0o644); err != nil {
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
	// Empty / multi-line / NUL must be refused.
	for name, content := range map[string]string{
		"empty":   "  \n",
		"multi":   "line1\nline2\n",
		"nul":     "abc\x00def",
		"newline": "abc\rdef",
	} {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte(content), 0o600)
		if _, err := readSecretFile(p); err == nil {
			t.Fatalf("readSecretFile accepted %s", name)
		}
	}
}

func TestW6_FuzzAdmitCLIListen(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122265))
	bad := []string{"0.0.0.0:18096", ":18096", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:abc", "127.0.0.2:18096", "localhost:18096"}
	checks := 0
	for i := 0; i < 1000; i++ {
		if err := validateLoopbackListen(bad[rng.Intn(len(bad))]); err == nil {
			t.Fatalf("validateLoopbackListen accepted bad addr")
		}
		checks++
	}
	t.Logf("VPQN_ADMIT_CLI_W6_CHECKS=%d", checks)
}

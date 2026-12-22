package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW40VPQNAPIAddrAtomic(t *testing.T) {
	dir := t.TempDir()
	addr := "127.0.0.1:41234"
	if err := writeAPIAddrAtomic(dir, addr); err != nil {
		t.Fatalf("valid writeAPIAddrAtomic failed: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "api.addr"))
	if err != nil {
		t.Fatalf("read api.addr: %v", err)
	}
	if string(b) != addr+"\n" {
		t.Fatalf("got %q want %q", string(b), addr+"\n")
	}
	fi, err := os.Lstat(filepath.Join(dir, "api.addr"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode, got err=%v mode=%v", err, fi)
	}

	// Refuse symlinked api.addr target.
	symDir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(symDir, "api.addr")); err != nil {
		t.Fatal(err)
	}
	if err := writeAPIAddrAtomic(symDir, addr); err == nil {
		t.Fatal("expected symlink api.addr refusal")
	}
	vb, _ := os.ReadFile(victim)
	if string(vb) != "keep" {
		t.Fatalf("victim overwritten: %q", string(vb))
	}

	// Refuse hardlinked api.addr target.
	hlDir := t.TempDir()
	hlPath := filepath.Join(hlDir, "api.addr")
	hlOther := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(hlPath, []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hlPath, hlOther); err != nil {
		t.Fatal(err)
	}
	if err := writeAPIAddrAtomic(hlDir, addr); err == nil {
		t.Fatal("expected hardlink api.addr refusal")
	}

	// Refuse symlinked dir.
	realDir := t.TempDir()
	linkDir := filepath.Join(t.TempDir(), "linkdir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := writeAPIAddrAtomic(linkDir, addr); err == nil {
		t.Fatal("expected symlink dir refusal")
	}

	// Refuse invalid dir/addr inputs across 22,000 deterministic checks.
	checks := 0
	badAddrs := []string{
		"", " ", " 127.0.0.1:1", "127.0.0.1:1 ", "127.0.0.1:1\n",
		"127.0.0.1:1\r", "127.0.0.1:1\x00", "127.0.0.1:1\x7f",
	}
	for i := 0; i < 22000; i++ {
		if i%2 == 0 {
			ba := badAddrs[i%len(badAddrs)]
			if err := writeAPIAddrAtomic(dir, ba); err == nil {
				t.Fatalf("iter %d: expected refusal for addr %q", i, ba)
			}
		} else {
			bd := ""
			if i%4 == 3 {
				bd = dir + string(rune(i%31+1))
			}
			if err := writeAPIAddrAtomic(bd, addr); err == nil {
				t.Fatalf("iter %d: expected refusal for dir %q", i, bd)
			}
		}
		checks++
	}
	// Ensure no stale tmp files remain.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".api.addr-") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}
	t.Logf("VPQN_APIADDR_W40_CHECKS=%d", checks)
}

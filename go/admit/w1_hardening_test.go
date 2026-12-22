package admit

import (
	"fmt"
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf8"
)

// VPQN-W1-07: Load must refuse symlinks, persist must avoid fixed .tmp path, and short() must be UTF-8 safe.
func TestW1_VPQN_W1_07_SymlinkLoadTempFileAndUTF8Short(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realFile, []byte(`{"seen":{},"revoked":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "sym.json")
	if err := os.Symlink(realFile, sym); err != nil {
		t.Fatal(err)
	}
	c := &Cache{StatePath: sym}
	if err := c.Load(); err == nil {
		t.Errorf("VPQN-W1-07 Load accepted symlink state path")
	}

	// Pre-plant a symlink at StatePath+".tmp" and verify persist() does not clobber the symlink target.
	state := filepath.Join(dir, "cache.json")
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("KEEP_ME"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, state+".tmp"); err != nil {
		t.Fatal(err)
	}
	c2 := &Cache{StatePath: state, Seen: map[string]time.Time{}, Revoked: map[string]time.Time{}, Now: time.Now}
	c2.Revoke([]string{"nodekey:deadbeef"})
	got, _ := os.ReadFile(victim)
	if string(got) != "KEEP_ME" {
		t.Errorf("VPQN-W1-07 persist clobbered victim through fixed .tmp symlink: got %q", string(got))
	}

	// UTF-8 safety in short().
	s := short("nodekey:1234567\xc3\xa9xyz")
	if !utf8.ValidString(s) {
		t.Errorf("VPQN-W1-07 short() split multi-byte UTF-8 rune: %q", s)
	}
}

func TestW1_FuzzAdmitProperty(t *testing.T) {
	rng := mrand.New(mrand.NewSource(0x5650514e07))
	c := &Cache{Now: time.Now, Seen: map[string]time.Time{}, Revoked: map[string]time.Time{}}
	checks := 0
	for i := 0; i < 500; i++ {
		n := rng.Intn(64)
		b := make([]byte, n)
		for j := range b {
			b[j] = byte(rng.Intn(256))
		}
		allow, how := c.Decide(b)
		if allow && how == "bad-request" {
			t.Fatalf("bad-request allowed on iter %d", i)
		}
		_ = short(fmt.Sprintf("%s", string(b)))
		checks++
	}
	t.Logf("ADMIT_W1_CHECKS=%d", checks)
}

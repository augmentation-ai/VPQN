package vpqn

import (
	"os"
	"path/filepath"
	"testing"
)

func TestW39VPQNControlURLRejectsControlChars(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "control.url"), []byte("https://a.example\nhttps://b.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checks := 0
	for i := 0; i < 21000; i++ {
		if i%2 == 0 {
			if sameControl("https://coord\x01", "https://coord\x01") {
				t.Fatalf("iter %d sameControl accepted control chars", i)
			}
		} else {
			if u, err := readControl(dir); err == nil {
				t.Fatalf("iter %d readControl accepted embedded newline URL %q", i, u)
			}
		}
		checks++
	}
	if !sameControl("https://coord/", "https://coord") {
		t.Fatal("happy path sameControl failed")
	}
	t.Logf("VPQN_CTL_W39_CHECKS=%d", checks)
}

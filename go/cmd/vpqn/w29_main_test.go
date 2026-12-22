package main

import (
	"strings"
	"testing"
)

func TestW29WriteLinkAndPairDirHygiene(t *testing.T) {
	badDirs := []string{"", "   ", "/tmp/bad\x00dir", "/tmp/bad\ndir"}
	checks := 0
	const iters = 5000
	for i := 0; i < iters; i++ {
		d := badDirs[i%len(badDirs)]
		if err := writeLink(d, link{Base: "https://example.test", Token: "tok"}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "dir") {
			t.Fatalf("iter %d: writeLink(%q) err=%v want dir validation error", i, d, err)
		}
		checks++

		if err := pair(d, "https://example.test", "CODE1", "phone", false); err == nil || !strings.Contains(strings.ToLower(err.Error()), "dir") {
			t.Fatalf("iter %d: pair(%q) err=%v want dir validation error", i, d, err)
		}
		checks++

		if err := pair("/tmp/valid-dir-w29-never-created", "https://example.test", "CODE1", "bad\x00name", false); err == nil || !strings.Contains(strings.ToLower(err.Error()), "name") {
			t.Fatalf("iter %d: pair bad name err=%v want name validation error", i, err)
		}
		checks++

		if err := pair("/tmp/valid-dir-w29-never-created", "https://example.test", "CODE1", "bad\nname", false); err == nil || !strings.Contains(strings.ToLower(err.Error()), "name") {
			t.Fatalf("iter %d: pair LF name err=%v want name validation error", i, err)
		}
		checks++
	}
	t.Logf("VPQN_CLI_W29_CHECKS=%d", checks)
}

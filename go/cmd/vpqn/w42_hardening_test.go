package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestW42VPQNUnlinkAndPairBounds(t *testing.T) {
	badDirs := []string{
		" /nonexistent/dir",
		"/nonexistent/dir ",
		strings.Repeat("d", 4097),
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		d := badDirs[i%len(badDirs)]
		if i%2 == 0 {
			var buf bytes.Buffer
			if err := runUnlink(d, &buf); err == nil {
				t.Fatalf("iter %d: expected runUnlink refusal for len=%d", i, len(d))
			}
		} else {
			if err := pair(d, "https://link.example", "ABCD", "phone", false); err == nil {
				t.Fatalf("iter %d: expected pair refusal for dir len=%d", i, len(d))
			}
		}
		checks++
	}
	// Oversized device name in pair must fail closed.
	if err := pair(t.TempDir(), "https://link.example", "ABCD", strings.Repeat("n", 129), false); err == nil {
		t.Fatal("expected pair refusal for >128-byte device name")
	}
	t.Logf("VPQN_CMD_W42_CHECKS=%d", checks)
}

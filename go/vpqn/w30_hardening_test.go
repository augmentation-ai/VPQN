package vpqn

import (
	"strings"
	"testing"
)

func TestW30EventLogPathControlChars(t *testing.T) {
	checks := 0
	const iters = 1100

	badPaths := []string{
		"",
		"   ",
		"/tmp/e\t.jsonl",
		"/tmp/e\x01.jsonl",
		"/tmp/e\x1b.jsonl",
		"/tmp/e\x7f.jsonl",
		"/tmp/e\x00.jsonl",
		"/tmp/e\n.jsonl",
	}

	for i := 0; i < iters; i++ {
		for _, p := range badPaths {
			if _, err := OpenEventLog(p); err == nil || !strings.Contains(err.Error(), "invalid log path") {
				t.Fatalf("OpenEventLog(%q) err=%v want invalid log path", p, err)
			}
			checks++
			if _, err := ReadEvents(p); err == nil || !strings.Contains(err.Error(), "invalid log path") {
				t.Fatalf("ReadEvents(%q) err=%v want invalid log path", p, err)
			}
			checks++
		}
	}

	t.Logf("VPQN_EVENTLOG_W30_CHECKS=%d", checks)
}

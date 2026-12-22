package main

import (
	"strings"
	"testing"
)

func TestW28AuthKeyPathHygiene(t *testing.T) {
	bad := []string{"", "   ", "/tmp/bad\x00key", "/tmp/bad\nkey"}
	checks := 0
	const iters = 10000
	for i := 0; i < iters; i++ {
		p := bad[i%len(bad)]
		_, err := readAuthKeyFile(p)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "path") {
			t.Fatalf("iter %d: readAuthKeyFile(%q) err=%v want explicit path error", i, p, err)
		}
		checks++
	}
	t.Logf("VPQN_CLI_W28_CHECKS=%d", checks)
}

package main

import (
	"strings"
	"testing"
)

func TestLinklabW25Hardening(t *testing.T) {
	checks := 0

	// readRegularNoFollow must reject blank/control paths and non-positive maxBytes explicitly.
	for i := 0; i < 5500; i++ {
		badPath := "   "
		if i%2 == 1 {
			badPath = "/tmp/bad\x00file"
		}
		_, err := readRegularNoFollow(badPath, 1024)
		if err == nil || (!strings.Contains(err.Error(), "empty") && !strings.Contains(err.Error(), "control")) {
			t.Fatalf("iter %d: expected explicit empty/control path error, got: %v", i, err)
		}
		checks++

		_, err = readRegularNoFollow("/nonexistent-file-w25", int64(-(i % 10)))
		if err == nil || !strings.Contains(err.Error(), "max") {
			t.Fatalf("iter %d: expected explicit maxBytes error, got: %v", i, err)
		}
		checks++
	}

	t.Logf("LINKLAB_W25_CHECKS=%d", checks)
}

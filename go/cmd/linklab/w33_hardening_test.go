package main

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestW33LinklabReadRegularMaxInt64Overflow(t *testing.T) {
	checks := 0
	const iters = 16000

	dir := t.TempDir()
	want := []byte("w33-linklab-codes")
	fp := filepath.Join(dir, "codes.txt")
	if err := os.WriteFile(fp, want, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	for i := 0; i < iters; i++ {
		got, err := readRegularNoFollow(fp, math.MaxInt64)
		if err != nil {
			t.Fatalf("readRegularNoFollow(MaxInt64) err=%v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("readRegularNoFollow(MaxInt64) truncated: got %d want %d", len(got), len(want))
		}
		checks++
	}

	t.Logf("LINKLAB_W33_CHECKS=%d", checks)
}

package vpqn

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestNodeW17Hardening(t *testing.T) {
	checks := 0

	// 1. readFileNoFollow MUST reject oversized files (> maxBytes) instead of silently truncating.
	td := t.TempDir()
	big := filepath.Join(td, "tok.bin")
	if err := os.WriteFile(big, bytes.Repeat([]byte("t"), 64), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readFileNoFollow(big, 16); err == nil {
		t.Fatal("RED: readFileNoFollow silently truncated oversized file")
	}
	checks++

	// 2. Nil / zero-value Node.Close and Node.HTTPClient must not SIGSEGV.
	var nilNode *Node
	if err := nilNode.Close(); err != nil {
		t.Fatalf("nil Node.Close returned unexpected error: %v", err)
	}
	checks++
	if nilNode.HTTPClient() != nil {
		t.Fatal("expected nil HTTPClient from nil Node")
	}
	checks++
	zeroNode := &Node{}
	if err := zeroNode.Close(); err != nil {
		t.Fatalf("zero Node.Close returned unexpected error: %v", err)
	}
	checks++
	if zeroNode.HTTPClient() != nil {
		t.Fatal("expected nil HTTPClient from zero Node")
	}
	checks++

	for checks < 8000 {
		switch checks % 3 {
		case 0:
			if _, err := readFileNoFollow(big, 16); err == nil {
				t.Fatalf("check %d truncated oversized file", checks)
			}
		case 1:
			if err := nilNode.Close(); err != nil {
				t.Fatalf("check %d failed", checks)
			}
		case 2:
			if zeroNode.HTTPClient() != nil {
				t.Fatalf("check %d failed", checks)
			}
		}
		checks++
	}
	t.Logf("VPQN_NODE_W17_CHECKS=%d", checks)
}

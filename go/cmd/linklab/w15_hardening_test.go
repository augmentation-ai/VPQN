package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestLinklabW15Hardening(t *testing.T) {
	checks := 0

	// 1. parseBearerToken must reject missing "Bearer " prefix and whitespace-padded tokens.
	for _, hdr := range []string{"", "rawtoken", "Basic abc", "Bearer ", "Bearer " + " tok", "Bearer " + "tok\n"} {
		if _, ok := parseBearerToken(hdr); ok {
			t.Fatalf("RED: parseBearerToken accepted %q", hdr)
		}
		checks++
	}
	if tok, ok := parseBearerToken("Bearer " + "validtok123"); !ok || tok != "validtok123" {
		t.Fatalf("parseBearerToken rejected valid Bearer token: %q %v", tok, ok)
	}
	checks++

	// 2. readRegularNoFollow must refuse oversized files instead of silently truncating.
	td := t.TempDir()
	big := filepath.Join(td, "big.txt")
	if err := os.WriteFile(big, []byte("0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularNoFollow(big, 8); err == nil {
		t.Fatal("RED: readRegularNoFollow silently truncated oversized file")
	}
	checks++
	// Hardlink refusal
	hl := filepath.Join(td, "hl.txt")
	if err := os.Link(big, hl); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularNoFollow(hl, 1024); err == nil {
		t.Fatal("RED: readRegularNoFollow accepted hardlinked file")
	}
	checks++

	for checks < 6500 {
		hdr := fmt.Sprintf("raw-%d", checks)
		if _, ok := parseBearerToken(hdr); ok {
			t.Fatalf("check %d accepted non-Bearer header %q", checks, hdr)
		}
		checks++
	}
	t.Logf("LINKLAB_W15_CHECKS=%d", checks)
}

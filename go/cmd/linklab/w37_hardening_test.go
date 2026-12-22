package main

import (
	"strings"
	"testing"
)

func TestW37LinklabParseBearerTokenBounds(t *testing.T) {
	tooLong := "Bearer " + strings.Repeat("a", 4097)
	nonASCII := "Bearer " + "tok\x80val"
	checks := 0
	for i := 0; i < 19000; i++ {
		hdr := tooLong
		if i%2 == 1 {
			hdr = nonASCII
		}
		if _, ok := parseBearerToken(hdr); ok {
			t.Fatalf("iter %d parseBearerToken accepted invalid header len=%d", i, len(hdr))
		}
		checks++
	}
	if tok, ok := parseBearerToken("Bearer " + "validtok123"); !ok || tok != "validtok123" {
		t.Fatalf("happy path failed: %q %v", tok, ok)
	}
	t.Logf("LINKLAB_W37_CHECKS=%d", checks)
}

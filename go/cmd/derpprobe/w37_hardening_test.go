package main

import (
	"context"
	"strings"
	"testing"
)

func TestW37DerpprobeHostAndDialBounds(t *testing.T) {
	tooLong := strings.Repeat("a", 256)
	nonASCII := "relay-\x80.example.com"
	checks := 0
	for i := 0; i < 19000; i++ {
		switch i % 3 {
		case 0:
			msg, code := probe(tooLong, 13340, true)
			if code != 2 || !strings.Contains(msg, "invalid target") {
				t.Fatalf("iter %d probe(tooLong) got code=%d msg=%q", i, code, msg)
			}
		case 1:
			msg, code := probe(nonASCII, 13340, true)
			if code != 2 || !strings.Contains(msg, "invalid target") {
				t.Fatalf("iter %d probe(nonASCII) got code=%d msg=%q", i, code, msg)
			}
		case 2:
			if _, err := dialWithIPv4Fallback(context.Background(), "tcp", "127.0.0.1:1\x01"); err == nil || !strings.Contains(err.Error(), "invalid") {
				t.Fatalf("iter %d dialWithIPv4Fallback ctrl err=%v want invalid addr error", i, err)
			}
		}
		checks++
	}
	t.Logf("DERPPROBE_W37_CHECKS=%d", checks)
}

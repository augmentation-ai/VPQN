package main

import (
	"context"
	"crypto/tls"
	"strings"
	"testing"
)

func TestW41DerpprobeDialWhitespaceAndTLS13(t *testing.T) {
	hc := probeHTTPClient(true, "127.0.0.1")
	if hc.Transport == nil {
		t.Fatal("probeHTTPClient missing transport")
	}

	// Verify TLS 1.3 minimum enforced via helper.
	cfg := probeTLSConfig(true, "127.0.0.1")
	if cfg == nil || cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected MinVersion TLS 1.3, got %+v", cfg)
	}

	badAddrs := []string{
		" 127.0.0.1:1",
		"127.0.0.1:1 ",
		" 127.0.0.1:1 ",
		"\t127.0.0.1:1",
		"127.0.0.1:1\n",
		"127.0.0.1:1\x01",
		"",
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		a := badAddrs[i%len(badAddrs)]
		if _, err := dialWithIPv4Fallback(context.Background(), "tcp", a); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("iter %d: expected invalid dial address refusal for %q, got %v", i, a, err)
		}
		checks++
	}
	t.Logf("DERPPROBE_W41_CHECKS=%d", checks)
}

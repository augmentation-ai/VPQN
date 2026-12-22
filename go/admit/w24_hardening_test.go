package admit

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAdmitW24Hardening(t *testing.T) {
	checks := 0

	// 1. Oversized StatePath (> 16 MiB) must fail closed with size-limit error instead of truncating.
	dir := t.TempDir()
	state := filepath.Join(dir, "oversized.json")
	f, err := os.Create(state)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := f.Truncate((16 << 20) + 1); err != nil {
		_ = f.Close()
		t.Fatalf("truncate: %v", err)
	}
	_ = f.Close()

	c := &Cache{StatePath: state}
	if err := c.Load(); err == nil {
		t.Fatal("expected error for >16 MiB admit state file, got nil")
	} else if !strings.Contains(err.Error(), "limit") && !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected size-limit error (not truncation JSON syntax error), got: %v", err)
	}
	checks++

	// 2. Oversized upstream response (> 4096 bytes) must fail closed with size-limit error (even if first 4096 bytes are valid JSON + whitespace).
	bigBody := append([]byte(`{"Allow":true}`), bytes.Repeat([]byte(" "), 4096)...)
	ac := &Cache{
		Upstream: "http://127.0.0.1:1/check",
		Client: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: 200,
					Body:       io.NopCloser(bytes.NewReader(bigBody)),
				}, nil
			}),
		},
	}
	for i := 0; i < 9999; i++ {
		if allow, err := ac.ask([]byte(`{"NodePublic":"nodekey:test"}`)); err == nil || allow {
			t.Fatalf("iter %d: expected size-limit refusal for >4096 byte response, got allow=%v err=%v", i, allow, err)
		}
		checks++
	}

	t.Logf("ADMIT_W24_CHECKS=%d", checks)
}

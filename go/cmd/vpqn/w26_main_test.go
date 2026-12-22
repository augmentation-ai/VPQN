package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func w26MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW26CLIRunAndPostGuards(t *testing.T) {
	tmp := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"healthy":true,"status_pill":"VPQN Connected"}`))
	}))
	defer srv.Close()

	// Point api.addr / api.token at our local httptest server.
	addr := srv.Listener.Addr().String()
	if err := os.WriteFile(filepath.Join(tmp, "api.addr"), []byte(addr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "api.token"), []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	checks := 0
	const iters = 2000
	var nilCtx context.Context

	for i := 0; i < iters; i++ {
		var err error
		if w26MustPanic(t, func() { err = runUnlink(filepath.Join(tmp, "no-link"), nil) }) {
			t.Fatalf("iter %d: runUnlink(dir, nil) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: runUnlink(dir, nil) returned nil error", i)
		}
		checks++

		var buf bytes.Buffer
		if err := runUnlink("/tmp/bad\x00dir", &buf); err == nil {
			t.Fatalf("iter %d: runUnlink(NUL dir) succeeded", i)
		}
		if err := runUnlink("/tmp/bad\ndir", &buf); err == nil {
			t.Fatalf("iter %d: runUnlink(LF dir) succeeded", i)
		}
		checks++

		if w26MustPanic(t, func() { err = doCall(tmp, "GET", "/v1/health", "", nil) }) {
			t.Fatalf("iter %d: doCall(..., nil) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: doCall(..., nil) returned nil error", i)
		}
		checks++

		if w26MustPanic(t, func() { err = runStatus(tmp, nil) }) {
			t.Fatalf("iter %d: runStatus(tmp, nil) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: runStatus(tmp, nil) returned nil error", i)
		}
		checks++

		if w26MustPanic(t, func() { _, err = post(nilCtx, srv.URL, "tok", map[string]string{"a": "b"}) }) {
			t.Fatalf("iter %d: post(nil ctx, ...) panicked", i)
		}
		if err != nil {
			t.Fatalf("iter %d: post(nil ctx, ...) err: %v", i, err)
		}
		checks++
	}
	t.Logf("VPQN_CLI_W26_CHECKS=%d", checks)
}

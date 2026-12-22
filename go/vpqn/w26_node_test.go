package vpqn

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestW26ServeAPINilGuards(t *testing.T) {
	dir := t.TempDir()
	n := &Node{
		cfg: Config{
			Dir:     dir,
			APIAddr: "127.0.0.1:0",
		},
		token: "w26-tok-" + strings.Repeat("p", 24),
		Left:  make(chan struct{}),
	}
	if err := n.serveAPI(); err != nil {
		t.Fatalf("serveAPI: %v", err)
	}
	t.Cleanup(func() { _ = n.Close() })

	addr := n.APIAddr()
	if addr == "" {
		t.Fatal("empty APIAddr")
	}
	client := &http.Client{Timeout: 3 * time.Second}
	checks := 0
	const iters = 2500

	for i := 0; i < iters; i++ {
		// POST /v1/fetch with nil n.srv (n.HTTPClient() == nil) must return clean JSON error, not panic/EOF.
		req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/fetch", strings.NewReader("http://"+netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+"/status"))
		if err != nil {
			t.Fatalf("iter %d: NewRequest: %v", i, err)
		}
		req.Header.Set("Authorization", "Bearer "+n.token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("iter %d: POST /v1/fetch transport error (handler panic?): %v", i, err)
		}
		var body bytes.Buffer
		_, _ = body.ReadFrom(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("iter %d: POST /v1/fetch status=%d want 500 body=%s", i, resp.StatusCode, body.String())
		}
		var m map[string]string
		if err := json.Unmarshal(body.Bytes(), &m); err != nil || m["error"] == "" {
			t.Fatalf("iter %d: POST /v1/fetch bad json body=%q err=%v", i, body.String(), err)
		}
		checks++

		// POST /v1/fetch with empty URL must return clean JSON error.
		req2, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/fetch", nil)
		req2.Header.Set("Authorization", "Bearer "+n.token)
		resp2, err := client.Do(req2)
		if err != nil {
			t.Fatalf("iter %d: POST /v1/fetch empty body err: %v", i, err)
		}
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusInternalServerError {
			t.Fatalf("iter %d: POST /v1/fetch empty body status=%d want 500", i, resp2.StatusCode)
		}
		checks++

		// POST /v1/heal with nil server must return JSON error, not panic.
		req3, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/heal", nil)
		req3.Header.Set("Authorization", "Bearer "+n.token)
		resp3, err := client.Do(req3)
		if err != nil {
			t.Fatalf("iter %d: POST /v1/heal err: %v", i, err)
		}
		_ = resp3.Body.Close()
		if resp3.StatusCode != http.StatusInternalServerError {
			t.Fatalf("iter %d: POST /v1/heal status=%d want 500", i, resp3.StatusCode)
		}
		checks++

		// POST /v1/exit-node with nil server must return JSON error, not panic.
		req4, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/exit-node", nil)
		req4.Header.Set("Authorization", "Bearer "+n.token)
		resp4, err := client.Do(req4)
		if err != nil {
			t.Fatalf("iter %d: POST /v1/exit-node err: %v", i, err)
		}
		_ = resp4.Body.Close()
		if resp4.StatusCode != http.StatusInternalServerError {
			t.Fatalf("iter %d: POST /v1/exit-node status=%d want 500", i, resp4.StatusCode)
		}
		checks++
	}

	// POST /v1/leave with nil n.srv must return clean JSON 200 (not panic/EOF).
	reqLeave, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/leave", nil)
	reqLeave.Header.Set("Authorization", "Bearer "+n.token)
	respLeave, err := client.Do(reqLeave)
	if err != nil {
		t.Fatalf("POST /v1/leave transport error (handler panic?): %v", err)
	}
	_ = respLeave.Body.Close()
	if respLeave.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/leave status=%d want 200", respLeave.StatusCode)
	}
	t.Logf("VPQN_NODE_W26_CHECKS=%d", checks)
}

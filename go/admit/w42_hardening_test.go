package admit

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestW42AdmitStatePathAndRevokeCap(t *testing.T) {
	// Memory-only whitespace StatePath must keep working per existing contract.
	memOnly := &Cache{StatePath: "   "}
	if err := memOnly.Load(); err != nil {
		t.Fatalf("memory-only Load failed: %v", err)
	}

	// Padded or oversized non-empty StatePath must fail closed.
	badPaths := []string{
		" /nonexistent/admit.json",
		"/nonexistent/admit.json ",
		strings.Repeat("s", 4097),
	}
	for _, p := range badPaths {
		c := &Cache{StatePath: p}
		if err := c.Load(); err == nil {
			t.Fatalf("expected Load refusal for StatePath len=%d", len(p))
		}
	}

	// /v1/revoke must refuse >10,000 node keys.
	bigKeys := make([]string, 10001)
	for i := range bigKeys {
		bigKeys[i] = "nodekey:k"
	}
	body, _ := json.Marshal(map[string][]string{"node_keys": bigKeys})
	c := &Cache{Secret: "admit-val"}
	req := httptest.NewRequest(http.MethodPost, "/v1/revoke", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+"admit-val")
	w := httptest.NewRecorder()
	c.ServeHTTP(w, req)
	if w.Code != 400 {
		t.Fatalf("expected 400 for >10000 revoke keys, got %d", w.Code)
	}

	checks := 0
	for i := 0; i < 23000; i++ {
		p := badPaths[i%len(badPaths)]
		cc := &Cache{StatePath: p}
		if err := cc.Load(); err == nil {
			t.Fatalf("iter %d: expected Load refusal for StatePath len=%d", i, len(p))
		}
		checks++
	}
	t.Logf("ADMIT_W42_CHECKS=%d", checks)
}

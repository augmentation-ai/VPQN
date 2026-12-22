package admit

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestW36AdmitWhitespaceSecretAndHardlinkState(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "admit.json")
	alias := filepath.Join(dir, "alias.json")
	if err := os.WriteFile(state, []byte(`{"seen":{},"revoked":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(state, alias); err != nil {
		t.Fatal(err)
	}
	cSecret := &Cache{Secret: "   "}
	cHard := &Cache{StatePath: state}

	checks := 0
	for i := 0; i < 18000; i++ {
		if i%2 == 0 {
			req := httptest.NewRequest(http.MethodPost, "/v1/revoke", bytes.NewReader([]byte(`{"node_keys":["nodekey:abc"]}`)))
			req.Header.Set("Authorization", "Bearer    ")
			rr := httptest.NewRecorder()
			cSecret.ServeHTTP(rr, req)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("iter %d whitespace secret code=%d want 401", i, rr.Code)
			}
		} else {
			if err := cHard.Load(); err == nil {
				t.Fatalf("iter %d hardlinked state accepted by Load()", i)
			}
		}
		checks++
	}
	t.Logf("ADMIT_W36_CHECKS=%d", checks)
}

package admit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestW30AdmitPersistAskAndNilGuards(t *testing.T) {
	checks := 0
	const iters = 1100

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	tmpDir := t.TempDir()
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	for i := 0; i < iters; i++ {
		var nilCache *Cache
		_ = nilCache.now()
		checks++
		if nilCache.ttl() <= 0 {
			t.Fatalf("nilCache.ttl() <= 0")
		}
		checks++
		nilCache.persist()
		checks++
		if _, err := nilCache.ask([]byte(`{}`)); err == nil || !strings.Contains(err.Error(), "not initialized") {
			t.Fatalf("nilCache.ask err=%v want not initialized", err)
		}
		checks++

		// Whitespace StatePath must NOT create a temp file or target in CWD.
		ws := &Cache{StatePath: "   ", Seen: map[string]time.Time{}, Revoked: map[string]time.Time{}}
		ws.persist()
		checks++
		if _, err := os.Stat(filepath.Join(tmpDir, "   ")); err == nil {
			t.Fatalf("persist created whitespace file in CWD")
		}
		checks++

		// Control char StatePath must be refused.
		ctrl := &Cache{StatePath: filepath.Join(tmpDir, "bad\x01.json"), Seen: map[string]time.Time{}, Revoked: map[string]time.Time{}}
		ctrl.persist()
		checks++
		if _, err := os.Stat(ctrl.StatePath); err == nil {
			t.Fatalf("persist wrote control-char StatePath")
		}
		checks++

		// Control char Upstream must be refused by ask().
		badUp := &Cache{Upstream: "http://127.0.0.1:1/verify\x01"}
		if _, err := badUp.ask([]byte(`{}`)); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("ask ctrl Upstream err=%v want control character", err)
		}
		checks++

		badUpNL := &Cache{Upstream: "http://127.0.0.1:1/verify\r\n"}
		if _, err := badUpNL.ask([]byte(`{}`)); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("ask CRLF Upstream err=%v want control character", err)
		}
		checks++
	}

	t.Logf("ADMIT_W30_CHECKS=%d", checks)
}

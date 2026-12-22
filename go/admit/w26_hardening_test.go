package admit

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestW26AdmitStatePathControlChars(t *testing.T) {
	tmp := t.TempDir()
	ctrl := &Cache{StatePath: filepath.Join(tmp, "bad\ncache.json")}
	nul := &Cache{StatePath: filepath.Join(tmp, "bad\x00cache.json")}
	ws := &Cache{StatePath: "   "}

	checks := 0
	const iters = 2000
	for i := 0; i < iters; i++ {
		if err := ctrl.Load(); err == nil || !strings.Contains(strings.ToLower(err.Error()), "control") {
			t.Fatalf("iter %d: ctrl.Load() err=%v want control char error", i, err)
		}
		checks++
		if err := nul.Load(); err == nil || !strings.Contains(strings.ToLower(err.Error()), "control") {
			t.Fatalf("iter %d: nul.Load() err=%v want control char error", i, err)
		}
		checks++
		if err := ws.Load(); err != nil {
			t.Fatalf("iter %d: whitespace-only Load() unexpected err: %v", i, err)
		}
		checks++
	}
	t.Logf("ADMIT_W26_CHECKS=%d", checks)
}

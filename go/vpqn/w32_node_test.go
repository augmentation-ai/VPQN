package vpqn

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW32NodeReadFileOverflowAndLoadTokenCtrl(t *testing.T) {
	checks := 0
	const iters = 5000

	dir := t.TempDir()
	want := []byte("w32-vpqn-file")
	fp := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(fp, want, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	tokCtrl := filepath.Join(dir, "tok.ctrl")
	if err := os.WriteFile(tokCtrl, []byte("abc\x01def\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	tokDel := filepath.Join(dir, "tok.del")
	if err := os.WriteFile(tokDel, []byte("abc\x7fdef\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	for i := 0; i < iters; i++ {
		got, err := readFileNoFollow(fp, math.MaxInt64)
		if err != nil {
			t.Fatalf("readFileNoFollow(MaxInt64) err=%v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("readFileNoFollow(MaxInt64) truncated: got %d want %d", len(got), len(want))
		}
		checks++

		if _, err := loadToken(tokCtrl); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("loadToken ctrl err=%v want control character", err)
		}
		checks++
		if _, err := loadToken(tokDel); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("loadToken DEL err=%v want control character", err)
		}
		checks++
	}

	t.Logf("VPQN_NODE_W32_CHECKS=%d", checks)
}

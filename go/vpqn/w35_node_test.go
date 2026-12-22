package vpqn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW35NodeStartRejectsCtrlConfigBeforeMkdir(t *testing.T) {
	checks := 0
	const iters = 6167

	base := t.TempDir()
	for i := 0; i < iters; i++ {
		d1 := filepath.Join(base, "d1")
		if _, err := Start(context.Background(), Config{Dir: d1, Hostname: "h", ControlURL: "https://coord\x01"}); err == nil || !strings.Contains(err.Error(), "ControlURL") {
			t.Fatalf("Start ctrl ControlURL err=%v want ControlURL error", err)
		}
		if _, err := os.Stat(d1); err == nil {
			t.Fatalf("Start created Dir before rejecting ctrl ControlURL")
		}
		checks++

		d2 := filepath.Join(base, "d2")
		if _, err := Start(context.Background(), Config{Dir: d2, Hostname: "h", ControlURL: "https://coord", AuthKey: "key\x7f"}); err == nil || !strings.Contains(err.Error(), "AuthKey") {
			t.Fatalf("Start ctrl AuthKey err=%v want AuthKey error", err)
		}
		checks++

		d3 := filepath.Join(base, "d3")
		if _, err := Start(context.Background(), Config{Dir: d3, Hostname: "h", ControlURL: "https://coord", APIAddr: "127.0.0.1:0\x01"}); err == nil || !strings.Contains(err.Error(), "APIAddr") {
			t.Fatalf("Start ctrl APIAddr err=%v want APIAddr error", err)
		}
		checks++
	}

	t.Logf("VPQN_NODE_W35_CHECKS=%d", checks)
}

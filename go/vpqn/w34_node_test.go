package vpqn

import (
	"strings"
	"testing"
)

func TestW34NodeServePQAndServeAPIGuards(t *testing.T) {
	checks := 0
	const iters = 4375

	var nilNode *Node
	badPort := &Node{cfg: Config{PQPort: 70000}}
	ctrlAPI := &Node{cfg: Config{APIAddr: "127.0.0.1:0\x01"}}

	for i := 0; i < iters; i++ {
		if err := nilNode.servePQ(); err == nil || !strings.Contains(err.Error(), "not initialized") {
			t.Fatalf("nilNode.servePQ err=%v", err)
		}
		checks++

		if err := badPort.servePQ(); err == nil || !strings.Contains(err.Error(), "port") {
			t.Fatalf("badPort.servePQ err=%v", err)
		}
		checks++

		if err := nilNode.serveAPI(); err == nil || !strings.Contains(err.Error(), "not initialized") {
			t.Fatalf("nilNode.serveAPI err=%v", err)
		}
		checks++

		if err := ctrlAPI.serveAPI(); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("ctrlAPI.serveAPI err=%v", err)
		}
		checks++
	}

	t.Logf("VPQN_NODE_W34_CHECKS=%d", checks)
}

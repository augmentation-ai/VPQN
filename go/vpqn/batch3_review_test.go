package vpqn

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestReviewLeaveAfterRelativeStart is Finding 10, residual 1: a node started
// with a relative Dir must still be able to wipe that directory on Leave. Start
// makes the directory absolute once, so every later use (Leave, the /v1/leave
// API, the saved paths) names the same place no matter what the process cwd
// does afterwards.
func TestReviewLeaveAfterRelativeStart(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	control := testControl(t, false)
	node, err := startFor(t, "state", control.HTTPTestServer.URL, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(node.cfg.Dir) {
		t.Fatalf("Start kept a relative Dir %q", node.cfg.Dir)
	}
	// The process moves elsewhere (an app changing its working directory).
	t.Chdir(t.TempDir())
	if err := node.Leave(); err != nil {
		t.Fatalf("accepted a relative start but cannot leave: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "state", "tsnet")); !os.IsNotExist(err) {
		t.Fatalf("Leave did not wipe the node state (err=%v)", err)
	}
}

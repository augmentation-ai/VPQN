package mobile

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/vpqn/vpqn"
)

// Stop during a join, then an immediate Start on the same directory: the
// second Start must wait its turn, never run beside the first one.
func TestStopThenStartDoesNotOverlap(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 4)
	startNode = func(ctx context.Context, c vpqn.Config) (*vpqn.Node, error) {
		entered <- struct{}{}
		<-ctx.Done()
		<-release // the first join is slow to unwind
		return nil, vpqn.ErrNeedsKey
	}
	t.Cleanup(func() { startNode = vpqn.Start })
	dir := t.TempDir()
	done := make(chan error, 1)
	go func() { done <- Start(dir, "", "", "x", "") }()
	<-entered
	Stop()
	if err := Start(dir, "", "", "x", ""); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("second Start while the first unwinds: want busy, got %v", err)
	}
	select {
	case <-entered:
		t.Fatal("two joins ran on one directory")
	default:
	}
	close(release)
	if err := <-done; err == nil {
		t.Fatal("stopped join reported success")
	}
	startNode = func(ctx context.Context, c vpqn.Config) (*vpqn.Node, error) { return nil, context.Canceled }
	if err := Start(dir, "", "", "x", ""); err == nil || strings.Contains(err.Error(), "busy") {
		t.Fatalf("after the first join ended, Start must run again: %v", err)
	}
	_ = time.Second
}

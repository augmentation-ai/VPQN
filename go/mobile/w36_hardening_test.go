package mobile

import (
	"context"
	"testing"

	"github.com/augmentation-ai/vpqn/vpqn"
)

func TestW36MobileNilStartNodeAndBlankTags(t *testing.T) {
	orig := startNode
	t.Cleanup(func() { startNode = orig })

	dir := t.TempDir()
	var capturedTags []string
	checks := 0
	for i := 0; i < 18000; i++ {
		if i%2 == 0 {
			startNode = func(context.Context, vpqn.Config) (*vpqn.Node, error) {
				return nil, nil
			}
			err := Start(dir, "https://coord", "k", "h", "")
			if err == nil {
				t.Fatalf("iter %d Start accepted (nil, nil) from startNode", i)
			}
		} else {
			capturedTags = nil
			startNode = func(_ context.Context, c vpqn.Config) (*vpqn.Node, error) {
				capturedTags = c.Tags
				return nil, context.Canceled
			}
			err := Start(dir, "https://coord", "k", "h", "tag:a, ,tag:b,")
			if err == nil {
				t.Fatalf("iter %d Start unexpectedly succeeded", i)
			}
			for _, tag := range capturedTags {
				if tag == "" {
					t.Fatalf("iter %d empty tag leaked into cfg.Tags: %#v", i, capturedTags)
				}
			}
		}
		checks++
	}
	t.Logf("MOBILE_W36_CHECKS=%d", checks)
}

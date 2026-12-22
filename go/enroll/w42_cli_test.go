package enroll

import (
	"context"
	"strings"
	"testing"
)

func TestW42EnrollCLIBinConfigAndArgsStrict(t *testing.T) {
	badCLIs := []CLI{
		{Bin: " /usr/bin/headscale", Config: "/etc/headscale/config.yaml"},
		{Bin: "/usr/bin/headscale ", Config: "/etc/headscale/config.yaml"},
		{Bin: "/usr/bin/headscale", Config: " /etc/headscale/config.yaml"},
		{Bin: "/usr/bin/headscale", Config: "/etc/headscale/config.yaml "},
	}
	for _, c := range badCLIs {
		if err := c.run(context.Background(), nil, "users", "list"); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("expected invalid CLI.run refusal for %+v, got %v", c, err)
		}
	}
	okCLI := CLI{Bin: "/usr/bin/headscale", Config: "/etc/headscale/config.yaml"}
	badArgs := []string{"bad\x00arg", "bad\narg", "bad\rarg", "bad\x7farg"}
	checks := 0
	for i := 0; i < 23000; i++ {
		if i%2 == 0 {
			a := badArgs[i%len(badArgs)]
			if err := okCLI.run(context.Background(), nil, "users", a); err == nil || !strings.Contains(err.Error(), "invalid") {
				t.Fatalf("iter %d: expected invalid CLI.run refusal for ctrl arg %q, got %v", i, a, err)
			}
		} else {
			c := badCLIs[i%len(badCLIs)]
			if err := c.run(context.Background(), nil, "users", "list"); err == nil || !strings.Contains(err.Error(), "invalid") {
				t.Fatalf("iter %d: expected invalid CLI.run refusal for padded %+v, got %v", i, c, err)
			}
		}
		checks++
	}
	t.Logf("ENROLL_W42_CHECKS=%d", checks)
}

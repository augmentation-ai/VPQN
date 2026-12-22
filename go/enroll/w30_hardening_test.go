package enroll

import (
	"context"
	"strings"
	"testing"
)

func TestW30EnrollCLIRunPathValidation(t *testing.T) {
	checks := 0
	const iters = 1375

	cases := []struct {
		name string
		cli  CLI
	}{
		{"empty_bin", CLI{Bin: "", Config: "/etc/headscale/config.yaml"}},
		{"space_bin", CLI{Bin: "   ", Config: "/etc/headscale/config.yaml"}},
		{"ctrl_bin", CLI{Bin: "/usr/bin/headscale\x01", Config: "/etc/headscale/config.yaml"}},
		{"nul_bin", CLI{Bin: "/usr/bin/headscale\x00", Config: "/etc/headscale/config.yaml"}},
		{"empty_cfg", CLI{Bin: "/usr/bin/headscale", Config: ""}},
		{"space_cfg", CLI{Bin: "/usr/bin/headscale", Config: "   "}},
		{"ctrl_cfg", CLI{Bin: "/usr/bin/headscale", Config: "/etc/hs\t.yaml"}},
		{"del_cfg", CLI{Bin: "/usr/bin/headscale", Config: "/etc/hs\x7f.yaml"}},
	}

	for i := 0; i < iters; i++ {
		for _, tc := range cases {
			err := tc.cli.run(context.Background(), nil, "users", "list")
			if err == nil || !strings.Contains(err.Error(), "invalid") {
				t.Fatalf("%s: run err=%v want invalid bin/config error", tc.name, err)
			}
			checks++
		}
	}

	t.Logf("ENROLL_W30_CHECKS=%d", checks)
}

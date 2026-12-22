package main

import (
	"context"
	"math/rand"
	"strings"
	"testing"
)

func TestW3_VPQN_W3_04_ProbeInvalidPortAndHost(t *testing.T) {
	cases := []struct {
		host string
		port int
	}{
		{"", 443},
		{"127.0.0.1", 0},
		{"127.0.0.1", -1},
		{"127.0.0.1", 65536},
		{"bad\x00host", 443},
		{"bad\nhost", 443},
		{"bad/host", 443},
	}
	for _, tc := range cases {
		msg, code := probe(tc.host, tc.port, true)
		if code != 2 || !strings.Contains(msg, "invalid") {
			t.Fatalf("probe(%q, %d) expected (invalid, 2), got (%q, %d)", tc.host, tc.port, msg, code)
		}
	}
}

func TestW3_FuzzDerpprobeProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122213))
	checks := 0
	const total = 500
	hosts := []string{"127.0.0.1", "::1", "203.0.113.10", "2001:db8::1"}
	for i := 0; i < total; i++ {
		if i%2 == 0 {
			badPort := -rng.Intn(1000)
			if rng.Intn(2) == 0 {
				badPort = 65536 + rng.Intn(10000)
			}
			_, code := probe("127.0.0.1", badPort, true)
			if code != 2 {
				t.Fatalf("expected rc=2 for bad port %d, got %d", badPort, code)
			}
		} else {
			h := hosts[rng.Intn(len(hosts))]
			n := buildProbeNode(context.Background(), h, 13340, true)
			if n.DERPPort != 13340 || n.HostName != h {
				t.Fatalf("buildProbeNode mismatch for %q: %+v", h, n)
			}
		}
		checks++
	}
	t.Logf("DERPPROBE_W3_CHECKS=%d", checks)
}

package main

import (
	mrand "math/rand"
	"strings"
	"testing"
)

func TestW7_VPQN_W7_08_ProbeRejectsUserinfoAndInvalidHosts(t *testing.T) {
	for _, bad := range []string{
		"evil@127.0.0.1",
		"user:pass@127.0.0.1",
		"127.0.0.1%eth0",
		"127.0.0.1:8080",
		"host/path",
		"host?q=1",
		"host#frag",
		"host\n",
		"host\x00",
		"",
	} {
		msg, code := probe(bad, 13340, true)
		if code != 2 || !strings.HasPrefix(msg, "invalid target") {
			t.Fatalf("probe accepted unsafe host %q: msg=%q code=%d", bad, msg, code)
		}
	}
}

func TestW7_FuzzProbeTargetValidation(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122278))
	badHosts := []string{"evil@127.0.0.1", "a%lo", "a:b", "a/b", "a\\b", "a?b", "a#b", "a b", "a\tb", ""}
	badPorts := []int{-100, -1, 0, 65536, 99999}
	checks := 0
	for i := 0; i < 1500; i++ {
		if i%2 == 0 {
			h := badHosts[rng.Intn(len(badHosts))]
			if msg, code := probe(h, 13340, true); code != 2 || !strings.HasPrefix(msg, "invalid target") {
				t.Fatalf("probe accepted unsafe host %q", h)
			}
		} else {
			p := badPorts[rng.Intn(len(badPorts))]
			if msg, code := probe("127.0.0.1", p, true); code != 2 || !strings.HasPrefix(msg, "invalid target") {
				t.Fatalf("probe accepted unsafe port %d", p)
			}
		}
		checks++
	}
	t.Logf("DERPPROBE_W7_CHECKS=%d", checks)
}

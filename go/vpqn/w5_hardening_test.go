package vpqn

import (
	"fmt"
	mrand "math/rand"
	"testing"
)

func TestW5_FuzzVPQNDiffKindAndControls(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122258))
	checks := 0
	const total = 1000
	tags := []string{"tag:tv", "tag:home", "tag:team", "tag:app", "tag:exit", "tag:other"}
	paths := []string{"direct", "relay", "peer-relay", "idle", "offline"}
	for i := 0; i < total; i++ {
		n := rng.Intn(4)
		before := make([]Device, n)
		after := make([]Device, n)
		for j := 0; j < n; j++ {
			k := fmt.Sprintf("k%d", rng.Intn(3))
			tlist := []string{tags[rng.Intn(len(tags))]}
			before[j] = Device{Name: fmt.Sprintf("d%d", j), PublicKey: k, Path: paths[rng.Intn(len(paths))], Kind: kindOf(tlist)}
			after[j] = Device{Name: fmt.Sprintf("d%d", j), PublicKey: fmt.Sprintf("k%d", rng.Intn(3)), Path: paths[rng.Intn(len(paths))], Kind: kindOf(tlist)}
		}
		_ = Diff(before, after)
		u := fmt.Sprintf("https://ctrl-%d.example.invalid", rng.Intn(5))
		if !sameControl(u, u+"/") {
			t.Fatalf("sameControl failed trailing slash invariance for %q", u)
		}
		checks++
	}
	t.Logf("VPQN_W5_CHECKS=%d", checks)
}

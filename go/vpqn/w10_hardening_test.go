package vpqn

import (
	mrand "math/rand"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
)

func TestW10_VPQN_W10_05_DoctorFutureLastSeenClamped(t *testing.T) {
	now := time.Unix(1_765_000_000, 0).UTC()
	future := now.Add(15 * time.Minute)
	st := &ipnstate.Status{BackendState: "Running"}
	findings := Doctor(DoctorInput{
		Status: st,
		Devices: []Device{
			{Name: "clock-skew-dev", Online: false, LastSeen: &future, PublicKey: "k1"},
		},
		Now: now,
	})
	for _, f := range findings {
		if f.Code == "offline" && strings.Contains(f.Says, "last seen -") {
			t.Fatalf("Doctor emitted negative offline duration: %q", f.Says)
		}
	}
}

func TestW10_FuzzDoctorAndEncryptionOf(t *testing.T) {
	rng := mrand.New(mrand.NewSource(20261222104))
	checks := 0
	for i := 0; i < 3000; i++ {
		if i%3 == 0 {
			if got := EncryptionOf(""); got != "no-session" {
				t.Fatalf("EncryptionOf(\"\") = %q", got)
			}
		} else if i%3 == 1 {
			if got := EncryptionOf(ipnstate.ProtocolWireGuardV1TSPQHybridV1); got != "post-quantum" {
				t.Fatalf("EncryptionOf(PQ) = %q", got)
			}
		} else {
			now := time.Unix(1_765_000_000, 0).UTC()
			future := now.Add(time.Duration(rng.Intn(3600)+60) * time.Second)
			fs := Doctor(DoctorInput{
				Status:  &ipnstate.Status{BackendState: "Running"},
				Devices: []Device{{Name: "d", Online: false, LastSeen: &future}},
				Now:     now,
			})
			for _, f := range fs {
				if f.Code == "offline" && strings.Contains(f.Says, "last seen -") {
					t.Fatalf("negative duration: %q", f.Says)
				}
			}
		}
		checks++
	}
	t.Logf("VPQN_W10_CHECKS=%d", checks)
}

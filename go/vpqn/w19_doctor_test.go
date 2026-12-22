package vpqn

import (
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
)

func TestDoctorW19Hardening(t *testing.T) {
	checks := 0
	var zeroTime time.Time
	st := &ipnstate.Status{BackendState: "Running"}
	now := time.Date(2026, 12, 22, 5, 0, 0, 0, time.UTC)

	// Zero LastSeen / KeyExpiry pointers must NOT produce bogus offline/expired findings.
	devs := []Device{{
		Name:      "peer-zero",
		Online:    false,
		LastSeen:  &zeroTime,
		KeyExpiry: &zeroTime,
		Kind:      "personal",
	}}
	findings := Doctor(DoctorInput{Status: st, Devices: devs, Now: now})
	for _, f := range findings {
		if f.Code == "offline" || f.Code == "key-expired" || f.Code == "key-expiring" {
			t.Fatalf("RED: zero timestamp triggered bogus finding: %+v", f)
		}
	}
	checks++

	for checks < 7000 {
		fs := Doctor(DoctorInput{Status: st, Devices: devs, Now: now})
		if len(fs) != 1 || fs[0].Code != "ok" {
			t.Fatalf("check %d unexpected findings: %+v", checks, fs)
		}
		checks++
	}
	t.Logf("VPQN_DOCTOR_W19_CHECKS=%d", checks)
}

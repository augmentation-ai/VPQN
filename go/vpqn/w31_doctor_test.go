package vpqn

import (
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
)

func TestW31DoctorZeroNowUsesCurrentTime(t *testing.T) {
	checks := 0
	const iters = 14000

	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	st := &ipnstate.Status{BackendState: "Running"}
	devs := []Device{
		{Name: "old-phone", Online: true, KeyExpiry: &past, Encryption: "post-quantum"},
	}

	for i := 0; i < iters; i++ {
		findings := Doctor(DoctorInput{Status: st, Devices: devs, Now: time.Time{}})
		foundExpired := false
		for _, f := range findings {
			if f.Code == "key-expired" {
				foundExpired = true
				break
			}
		}
		if !foundExpired {
			t.Fatalf("Doctor with zero Now failed to flag key-expired for 2020 expiry")
		}
		checks++
	}

	t.Logf("VPQN_DOCTOR_W31_CHECKS=%d", checks)
}

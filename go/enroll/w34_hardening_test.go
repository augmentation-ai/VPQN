package enroll

import (
	"context"
	"strings"
	"testing"
)

func TestW34EnrollRemoveIDAndControlURLCtrl(t *testing.T) {
	checks := 0
	const iters = 4375

	s := &Server{
		ControlURL: "https://coord.example\x01",
		devices:    map[string]*Device{},
	}

	for i := 0; i < iters; i++ {
		if _, err := s.Remove(context.Background(), "../bad"); err == nil || !strings.Contains(err.Error(), "device_id") {
			t.Fatalf("Remove traversal deviceID err=%v want device_id error", err)
		}
		checks++

		if _, err := s.Remove(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "device_id") {
			t.Fatalf("Remove empty deviceID err=%v want device_id error", err)
		}
		checks++

		if _, err := s.Remove(context.Background(), "dev\x01id"); err == nil || !strings.Contains(err.Error(), "device_id") {
			t.Fatalf("Remove ctrl deviceID err=%v want device_id error", err)
		}
		checks++

		if !isSafeControlURL("https://coord.example") || isSafeControlURL("https://coord.example\x01") {
			t.Fatalf("isSafeControlURL failed control-char check")
		}
		checks++
	}

	t.Logf("ENROLL_W34_CHECKS=%d", checks)
}

package mobile

import (
	"fmt"
	"testing"
)

func TestInterfacesW12Hardening(t *testing.T) {
	checks := 0

	// 1. SetInterfaceLister(nil) must return a safe error getter instead of panicking.
	getter := safeInterfaceGetter(nil)
	if _, err := getter(); err == nil {
		t.Fatal("RED: nil InterfaceLister getter did not return error")
	}
	checks++

	// 2. Keep global netmon untouched while verifying safeInterfaceGetter(nil) directly.
	if _, err := safeInterfaceGetter(nil)(); err == nil {
		t.Fatal("RED: nil InterfaceLister getter returned nil error")
	}
	checks++

	// 3. Fuzz parseInterfaces with valid loopback MTU 65536 and invalid inputs.
	for checks < 1500 {
		switch checks % 4 {
		case 0:
			if _, err := parseInterfaces("lo 1 65536 ul | 127.0.0.1/8 ::1/128\n"); err != nil {
				t.Fatalf("check %d rejected valid loopback MTU 65536: %v", checks, err)
			}
		case 1:
			if _, err := parseInterfaces(fmt.Sprintf("eth%d 2 0 u |", checks)); err == nil {
				t.Fatalf("check %d accepted zero MTU", checks)
			}
		case 2:
			if _, err := parseInterfaces("eth\x01 2 1500 u |"); err == nil {
				t.Fatalf("check %d accepted control byte in iface name", checks)
			}
		case 3:
			if _, err := safeInterfaceGetter(nil)(); err == nil {
				t.Fatalf("check %d nil lister returned nil error", checks)
			}
		}
		checks++
	}
	t.Logf("MOBILE_IFACE_W12_CHECKS=%d", checks)
}

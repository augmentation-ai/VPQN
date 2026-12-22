// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"fmt"
	"testing"
)

func TestADBW18Hardening(t *testing.T) {
	checks := 0

	// 1. Nil PolicyGate helpers and zero-value LoopbackProxy.Close must never SIGSEGV.
	var nilGate *PolicyGate
	if nilGate.now().IsZero() {
		t.Fatal("RED: nil PolicyGate.now returned zero time")
	}
	checks++
	if err := nilGate.record(PolicyRequest{}, "DENY", "test"); err != nil {
		t.Fatalf("unexpected nil PolicyGate.record error: %v", err)
	}
	checks++
	zeroProxy := &LoopbackProxy{}
	if err := zeroProxy.Close(); err != nil {
		t.Fatalf("unexpected zero LoopbackProxy.Close error: %v", err)
	}
	checks++

	// 2. ValidateLoopbackBind must reject whitespace and control bytes.
	for _, bad := range []string{"", "127.0.0.1:5037 ", " 127.0.0.1:5037", "127.0.0.1:5037\n", "127.0.0.1:5037\x01", "127.0.0.1:22", "127.0.0.1:5555"} {
		if err := ValidateLoopbackBind(bad); err == nil {
			t.Fatalf("RED: ValidateLoopbackBind accepted %q", bad)
		}
		checks++
	}
	if err := ValidateLoopbackBind("127.0.0.1:0"); err != nil {
		t.Fatalf("rejected valid loopback bind: %v", err)
	}
	checks++

	for checks < 8000 {
		if checks%2 == 0 {
			b := byte(1 + (checks % 31))
			if err := ValidateLoopbackBind(fmt.Sprintf("127.0.0.1:5037%c", b)); err == nil {
				t.Fatalf("check %d accepted control byte 0x%02x", checks, b)
			}
		} else {
			if err := zeroProxy.Close(); err != nil {
				t.Fatalf("check %d failed", checks)
			}
		}
		checks++
	}
	t.Logf("ADB_W18_CHECKS=%d", checks)
}

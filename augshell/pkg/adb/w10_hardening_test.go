// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"context"
	"fmt"
	mrand "math/rand"
	"net/netip"
	"testing"
	"time"
)

func TestW10_VPQN_W10_02_03_NilGuardsHostSanitizationAndBridge(t *testing.T) {
	// 1. Nil PolicyGate and LoopbackProxy must fail closed instead of panicking.
	var nilGate *PolicyGate
	if err := nilGate.Authorize(PolicyRequest{Scope: "adb.logcat"}); err == nil {
		t.Fatalf("nil PolicyGate.Authorize must return error")
	}
	var nilProxy *LoopbackProxy
	if err := nilProxy.Close(); err == nil {
		t.Fatalf("nil LoopbackProxy.Close must return error")
	}
	// 2. Register must reject URL-like userinfo / path / whitespace in endpoint host.
	reg := NewDeviceRegistry()
	for _, ep := range []string{"evil@127.0.0.1:8443", "host/path:8443", "host?q:8443", "host#f:8443", "host name:8443"} {
		if err := reg.Register("d", "node-a", ep); err == nil {
			t.Fatalf("Register accepted unsafe endpoint %q", ep)
		}
	}
	// 3. BridgeContext must safely no-op on nil endpoints instead of panicking.
	BridgeContext(context.Background(), nil, nil, 10*time.Millisecond)
}

func TestW10_FuzzADBEndpointsAndBind(t *testing.T) {
	reg := NewDeviceRegistry()
	rng := mrand.New(mrand.NewSource(20261222102))
	badEPs := []string{
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":22",
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":5555",
		"evil@127.0.0.1:8443",
		"host/path:8443",
		"host?q:8443",
		"host#f:8443",
		"host space:8443",
		":8443",
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":0",
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":70000",
	}
	checks := 0
	for i := 0; i < 3500; i++ {
		if i%2 == 0 {
			if err := reg.Register(fmt.Sprintf("dev-%d", i%16), "node-a", badEPs[rng.Intn(len(badEPs))]); err == nil {
				t.Fatalf("Register accepted unsafe endpoint")
			}
		} else {
			if err := ValidateLoopbackBind(fmt.Sprintf("127.0.0.%d:8443", rng.Intn(250)+2)); err == nil {
				t.Fatalf("ValidateLoopbackBind accepted non-127.0.0.1 IP")
			}
		}
		checks++
	}
	t.Logf("ADB_W10_CHECKS=%d", checks)
}

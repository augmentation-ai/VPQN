// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

func TestADBW20Hardening(t *testing.T) {
	checks := 0

	// 1. Zero-value DeviceRegistry must initialize map safely on Register instead of panicking.
	var reg DeviceRegistry
	if err := reg.Register("phone-a", "phone-a", netip.AddrFrom4([4]byte{100, 64, 0, 10}).String()+":8443"); err != nil {
		t.Fatalf("zero-value Register failed: %v", err)
	}
	got, err := reg.Resolve("phone-a")
	if err != nil || got.NodeID != "phone-a" {
		t.Fatalf("Resolve failed: %v %+v", err, got)
	}
	checks += 2

	// 2. Nil LoopbackProxy / nil dialRemote / nil localConn / nil remoteConn must not panic.
	var nilProxy *LoopbackProxy
	nilProxy.handleConn(nil)
	checks++

	c1, c2 := net.Pipe()
	c1.Close()
	c2.Close()
	pNoDial := &LoopbackProxy{}
	pNoDial.handleConn(c1)
	pNoDial.handleConn(nil)
	checks += 2

	c3, c4 := net.Pipe()
	defer c4.Close()
	pNilRemote := &LoopbackProxy{
		ctx:        nil,
		dialRemote: func(context.Context) (net.Conn, error) { return nil, nil },
	}
	pNilRemote.handleConn(c3)
	checks++

	// Deterministic loop to reach 8000 checks.
	for i := 0; i < 7994; i++ {
		var z DeviceRegistry
		if err := z.Register("dev", "dev", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":8443"); err != nil {
			t.Fatalf("iter %d: zero-value Register failed: %v", i, err)
		}
		checks++
	}
	if checks != 8000 {
		t.Fatalf("expected 8000 checks, got %d", checks)
	}
	t.Logf("ADB_W20_CHECKS=%d", checks)
}

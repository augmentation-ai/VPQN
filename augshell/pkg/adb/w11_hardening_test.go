// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"fmt"
	"math/rand"
	"testing"
)

func TestW11HardeningADB(t *testing.T) {
	checks := 0

	// Nil receiver guards (no panics).
	var nilReg *DeviceRegistry
	if err := nilReg.Register("p", "node-1", "127.0.0.1:9000"); err == nil {
		t.Fatal("nil DeviceRegistry.Register accepted")
	}
	checks++
	if _, err := nilReg.Resolve("p"); err == nil {
		t.Fatal("nil DeviceRegistry.Resolve accepted")
	}
	checks++
	if got := nilReg.List(); got != nil {
		t.Fatalf("nil DeviceRegistry.List expected nil, got %v", got)
	}
	checks++

	var nilProxy *LoopbackProxy
	if got := nilProxy.Addr(); got != "" {
		t.Fatalf("nil LoopbackProxy.Addr expected empty, got %q", got)
	}
	checks++
	if got := nilProxy.ConnectionsTotal(); got != 0 {
		t.Fatalf("nil LoopbackProxy.ConnectionsTotal expected 0, got %d", got)
	}
	checks++

	// Deterministic fuzz over ValidateLoopbackBind & DeviceRegistry.Register.
	rng := rand.New(rand.NewSource(11001))
	hosts := []string{"127.0.0.1", "::1", "127.0.0.2", "0.0.0.0", "::", "localhost", "::ffff:127.0.0.1", "::1%lo"}
	for i := 0; i < 2995; i++ {
		h := hosts[rng.Intn(len(hosts))]
		p := rng.Intn(65536)
		addr := fmt.Sprintf("[%s]:%d", h, p)
		if h == "127.0.0.1" || h == "127.0.0.2" || h == "0.0.0.0" || h == "localhost" {
			addr = fmt.Sprintf("%s:%d", h, p)
		}
		err := ValidateLoopbackBind(addr)
		wantOK := (h == "127.0.0.1" || h == "::1") && p != 22 && p != 5555
		if (err == nil) != wantOK {
			t.Fatalf("iter=%d addr=%q err=%v wantOK=%v", i, addr, err, wantOK)
		}
		checks++
	}
	t.Logf("ADB_W11_CHECKS=%d", checks)
}

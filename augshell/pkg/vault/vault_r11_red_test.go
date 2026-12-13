// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

// AutoRotator.GetCertificate must tolerate a transient augvaultd restart inside the renewLead window
// while the cached certificate is still valid and unrevoked.
func TestR11RedVaultAutoRotatorToleratesTransientRestart(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ca, err := cert.NewCA("vault-rot-r11", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	vsrv, err := StartLoopback("127.0.0.1:0", ServerConfig{
		Grants: []Grant{{
			Name:         "cli",
			Token:        "rot-r11-bearer-token-0123456789",
			CallerNodeID: "node-rot-r11",
			Scopes:       []string{capability.ScopeExecReadonly},
		}},
		CA:    ca,
		NowFn: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := NewLoopbackClient("http://"+vsrv.Addr(), "rot-r11-bearer-token-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	rot, err := NewAutoRotator(context.Background(), cli, ca, "node-rot-r11", 10*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
	if err != nil {
		t.Fatal(err)
	}
	rot.nowFn = func() time.Time { return now }

	// Advance into renewLead window (90s before expiry, so cert is still valid for 90s) and stop vault.
	now = now.Add(8*time.Minute + 30*time.Second)
	_ = vsrv.Close()

	got, err := rot.GetCertificate()
	if err != nil || got == nil || got.Leaf == nil {
		t.Fatalf("AutoRotator.GetCertificate failed while cached cert still had 90s validity during vault restart: cert=%v err=%v", got, err)
	}
}

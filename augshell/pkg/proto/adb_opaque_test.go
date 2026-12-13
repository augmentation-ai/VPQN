// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

// The ADB gate binds the action the caller DECLARES (scope, action, target digest, biometric), but the bridge then
// copies the bytes of the adb protocol without looking at them. Until the daemon can bind the approved operation to
// the delivered bytes, adb_connect is refused by default: the local adb server is never dialled, the caller gets
// ErrADBOpaque, and the refusal is in the audit chain.
func TestADBConnectIsRefusedUnlessTheOpaqueStreamIsEnabled(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	ca, err := cert.NewCA("adb-opaque-ca", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "device-opaque", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBLogcat})
	if err != nil {
		t.Fatal(err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-opaque-cli", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBLogcat})
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := audit.Open(auditPath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int32
	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID: "device-opaque", CA: ca, Rotator: srvRot, IssuerPub: issuerPub, Audit: logger, NowFn: func() time.Time { return now },
		ADBDialLocal: func(ctx context.Context) (net.Conn, error) {
			dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, "tcp", "127.0.0.1:9")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	tok, err := capability.Mint(issuerPriv, "operator", "node-opaque-cli", "device-opaque", []string{capability.ScopeADBLogcat}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	cli := &Client{CA: ca, Rotator: cliRot, ExpectedServerID: "device-opaque"}
	conn, err := cli.DialADB(context.Background(), srv.Addr(), tok, nil, capability.ScopeADBLogcat, "logcat", "")
	if err == nil {
		_ = conn.Close()
		t.Fatal("adb_connect accepted although the opaque stream is not enabled")
	}
	if !strings.Contains(err.Error(), "opaque stream not enabled") {
		t.Fatalf("want the opaque-stream refusal, got %v", err)
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("the local adb server was dialled %d time(s) for a refused request", n)
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "DENY") || !strings.Contains(string(raw), "adb:logcat") {
		t.Fatalf("the refusal is not in the audit chain: %s", raw)
	}
}

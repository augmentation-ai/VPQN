// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/audit"
)

func TestAugshCLISubcommands(t *testing.T) {
	var out, errBuf bytes.Buffer
	if rc := run([]string{"--help"}, &out, &errBuf); rc != 0 {
		t.Fatalf("--help rc=%d", rc)
	}
	if !strings.Contains(out.String(), "AugShell Phase 5 CLI") {
		t.Fatalf("unexpected help output: %q", out.String())
	}

	out.Reset()
	if rc := run([]string{"info"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "X25519MLKEM768") {
		t.Fatalf("info rc=%d out=%q", rc, out.String())
	}

	out.Reset()
	if rc := run([]string{"hash-cmd", "adb", "install", "-r", "app.apk"}, &out, &errBuf); rc != 0 {
		t.Fatalf("hash-cmd rc=%d err=%q", rc, errBuf.String())
	}
	h := strings.TrimSpace(out.String())
	if len(h) != 64 {
		t.Fatalf("expected 64-hex hash, got %q", h)
	}

	dir := t.TempDir()
	sample := filepath.Join(dir, "sample.bin")
	if err := os.WriteFile(sample, []byte("augshell-phase1-sample"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	out.Reset()
	if rc := run([]string{"hash-file", sample}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "sample.bin") || !strings.Contains(out.String(), "blake3=") {
		t.Fatalf("hash-file rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	out.Reset()
	if rc := run([]string{"hash-blake3", sample}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "sha256=") {
		t.Fatalf("hash-blake3 rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	out.Reset()
	if rc := run([]string{"transfer-plan", sample}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "file_blake3") {
		t.Fatalf("transfer-plan rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	fleetPath := filepath.Join(dir, "fleet.json")
	if err := os.WriteFile(fleetPath, []byte(`{"version":1,"peers":[{"name":"lab-node","node_id":"lab-node","addr":"100.64.0.10:8443"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if rc := run([]string{"fleet-check", fleetPath}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "FLEET_CHECK_OK peers=1") {
		t.Fatalf("fleet-check rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"sandbox-check", "uname", "-a"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "SANDBOX_ALLOW_READONLY") {
		t.Fatalf("sandbox-check allow rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"sandbox-check", "sh", "-c", "id"}, &out, &errBuf); rc == 0 {
		t.Fatalf("sandbox-check sh -c should fail closed, got rc=0")
	}

	auditPath := filepath.Join(dir, "audit.jsonl")
	l, err := audit.Open(auditPath, time.Now)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	if _, err := l.Append(audit.Entry{CallerNodeID: "n1", TargetNodeID: "n2", Principal: "op", Scope: "exec.readonly", Action: "uname", Decision: "ALLOW"}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	out.Reset()
	if rc := run([]string{"audit-verify", auditPath}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "AUDIT_CHAIN_OK entries=1") {
		t.Fatalf("audit-verify rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	out.Reset()
	if rc := run([]string{"cert-demo", "node-mobile"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "CERT_DEMO_OK node=node-mobile") {
		t.Fatalf("cert-demo rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
}

func TestLoopbackListenIsExactly127001Or1(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:0": true, "[::1]:0": true, "127.0.0.2:0": false, "[::ffff:127.0.0.1]:0": false, "localhost:0": false} {
		if got := validateLoopbackListen(addr) == nil; got != want {
			t.Errorf("validateLoopbackListen(%q) accepted=%v, want %v", addr, got, want)
		}
	}
}

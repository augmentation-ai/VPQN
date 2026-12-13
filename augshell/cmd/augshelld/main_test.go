// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestAugshelldCLISubcommands(t *testing.T) {
	var out, errBuf bytes.Buffer
	if rc := run([]string{"--help"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "Break-glass") {
		t.Fatalf("--help rc=%d out=%q", rc, out.String())
	}

	out.Reset()
	if rc := run([]string{"info"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "X25519MLKEM768") {
		t.Fatalf("info rc=%d out=%q", rc, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"check-listen", "127.0.0.1:22"}, &out, &errBuf); rc == 0 {
		t.Fatalf("port 22 must be refused, got rc=0")
	}

	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"check-listen", "127.0.0.1:5555"}, &out, &errBuf); rc == 0 {
		t.Fatalf("port 5555 must be refused, got rc=0")
	}

	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"check-listen", "127.0.0.1:8443"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "LISTEN_ADDR_OK") {
		t.Fatalf("127.0.0.1:8443 should pass, rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	dir := t.TempDir()
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"check-sandbox", dir}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "SANDBOX_ROOT_OK") {
		t.Fatalf("check-sandbox valid dir failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	sym := filepath.Join(t.TempDir(), "symroot")
	if err := os.Symlink(dir, sym); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"check-sandbox", sym}, &out, &errBuf); rc == 0 {
		t.Fatalf("check-sandbox symlink must fail closed, got rc=0")
	}

	// Serve subcommand refuses port 22 and boots cleanly with --self-test-ca on ephemeral port.
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"serve", "--listen", "127.0.0.1:22", "--node-id", "lab-node", "--sandbox-root", dir, "--self-test-ca"}, &out, &errBuf); rc == 0 {
		t.Fatalf("serve on port 22 must fail closed, got rc=0")
	}

	stopCh := make(chan os.Signal, 1)
	stopCh <- syscall.SIGTERM
	out.Reset()
	errBuf.Reset()
	rc := runWithStop([]string{
		"serve",
		"--listen", "127.0.0.1:0",
		"--node-id", "lab-node",
		"--sandbox-root", dir,
		"--audit-log", filepath.Join(t.TempDir(), "audit.jsonl"),
		"--self-test-ca",
	}, &out, &errBuf, stopCh)
	if rc != 0 || !strings.Contains(out.String(), "AUGSHELLD_READY") || !strings.Contains(out.String(), "AUGSHELLD_STOPPED") {
		t.Fatalf("serve self-test failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	// Verify hardened reference systemd unit keeps OpenSSH untouched and has required sandbox directives.
	unitRaw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "augshelld.service.example"))
	if err != nil {
		t.Fatalf("read systemd unit example: %v", err)
	}
	unit := string(unitRaw)
	for _, want := range []string{"NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "CapabilityBoundingSet=", "--require-dual-blake3"} {
		if !strings.Contains(unit, want) {
			t.Fatalf("systemd unit missing hardening directive %q", want)
		}
	}
	if strings.Contains(unit, ":22") || strings.Contains(unit, ":5555") {
		t.Fatalf("systemd unit must never bind port 22 or 5555")
	}
}

func TestServeFleetPolicyFlag(t *testing.T) {
	dir := t.TempDir()
	goodPolicy := filepath.Join(t.TempDir(), "fleet.json")
	valid := `{"version":1,"peers":[{"name":"node-a","node_id":"node-a","addr":"100.64.0.10:8443","allowed_scopes":["exec.readonly"]}]}`
	if err := os.WriteFile(goodPolicy, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Valid --fleet-policy boots cleanly and reports fleet_policy=true.
	stopCh := make(chan os.Signal, 1)
	stopCh <- syscall.SIGTERM
	var out, errBuf bytes.Buffer
	rc := runWithStop([]string{
		"serve",
		"--listen", "127.0.0.1:0",
		"--node-id", "lab-node",
		"--sandbox-root", dir,
		"--fleet-policy", goodPolicy,
		"--self-test-ca",
	}, &out, &errBuf, stopCh)
	if rc != 0 || !strings.Contains(out.String(), "fleet_policy=true") || !strings.Contains(out.String(), "AUGSHELLD_STOPPED") {
		t.Fatalf("serve --fleet-policy valid failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	// 2. Trailing-garbage manifest fails closed with FLEET_POLICY_REFUSED.
	badPolicy := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badPolicy, []byte(valid+" trailing"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "lab-node", "--sandbox-root", dir, "--fleet-policy", badPolicy, "--self-test-ca"}, &out, &errBuf); rc == 0 || !strings.Contains(errBuf.String(), "FLEET_POLICY_REFUSED") {
		t.Fatalf("trailing-garbage --fleet-policy must fail closed: rc=%d err=%q", rc, errBuf.String())
	}

	// 3. Symlinked manifest fails closed with FLEET_POLICY_REFUSED.
	symPolicy := filepath.Join(t.TempDir(), "sym.json")
	if err := os.Symlink(goodPolicy, symPolicy); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "lab-node", "--sandbox-root", dir, "--fleet-policy", symPolicy, "--self-test-ca"}, &out, &errBuf); rc == 0 || !strings.Contains(errBuf.String(), "FLEET_POLICY_REFUSED") {
		t.Fatalf("symlink --fleet-policy must fail closed: rc=%d err=%q", rc, errBuf.String())
	}
}

func TestAdbTargetLoopbackIsExactly127001Or1(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:5037": true, "[::1]:5037": true, "127.0.0.2:5037": false, "[::ffff:127.0.0.1]:5037": false, "localhost:5037": false} {
		if got := validateLoopbackADBTarget(addr) == nil; got != want {
			t.Errorf("validateLoopbackADBTarget(%q) accepted=%v, want %v", addr, got, want)
		}
	}
}

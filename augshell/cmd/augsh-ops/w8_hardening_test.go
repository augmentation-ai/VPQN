// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	mrand "math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestW8_VPQN_W8_04_WriteAtomicNoSymlinkDirAndMintTTLBounds(t *testing.T) {
	// 1. writeAtomicFile must refuse symlink parent directory.
	realDir := t.TempDir()
	symDir := filepath.Join(t.TempDir(), "sym")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(filepath.Join(symDir, "secret.key"), []byte("x"), 0o600); err == nil {
		t.Fatalf("writeAtomicFile followed symlink parent directory")
	}
	// 2. cmdMintClient must fail fast on ttl <= 0 or ttl > 15m.
	for _, ttl := range []string{"0s", "-5m", "16m", "24h"} {
		var out, errBuf bytes.Buffer
		rc := cmdMintClient([]string{
			"--vault-unix", "/nonexistent.sock",
			"--ca-cert", "/nonexistent.pem",
			"--issuer-pub", "00",
			"--server-id", "srv",
			"--out-dir", t.TempDir(),
			"--ttl", ttl,
		}, &out, &errBuf)
		if rc != 2 {
			t.Fatalf("cmdMintClient accepted bad ttl=%s with rc=%d stderr=%s", ttl, rc, errBuf.String())
		}
	}
}

func TestW8_FuzzAugshOpsBindCheck(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122283))
	bad := []string{"0.0.0.0:8443", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":22", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":5555", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":0", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":65536", "198.51.100.1:8443", "127.0.0.1:8443"}
	checks := 0
	for i := 0; i < 2500; i++ {
		if err := checkVPQNBind(bad[rng.Intn(len(bad))], false); err == nil {
			t.Fatalf("checkVPQNBind accepted unsafe address")
		}
		checks++
	}
	t.Logf("AUGSH_OPS_W8_CHECKS=%d", checks)
}

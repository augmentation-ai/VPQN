// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestW7_VPQN_W7_05_ServeRefusesSymlinkTransferRootAndBadBioKeyID(t *testing.T) {
	sb := t.TempDir()
	realDir := t.TempDir()
	symRoot := filepath.Join(t.TempDir(), "sym-transfer")
	if err := os.Symlink(realDir, symRoot); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := runServe([]string{
		"--listen", "127.0.0.1:0",
		"--node-id", "node-w7",
		"--sandbox-root", sb,
		"--transfer-root", symRoot,
		"--self-test-ca",
	}, &out, &errBuf, make(chan os.Signal))
	if code == 0 {
		t.Fatalf("runServe accepted symlink --transfer-root")
	}

	out.Reset()
	errBuf.Reset()
	code = runServe([]string{
		"--listen", "127.0.0.1:0",
		"--node-id", "node-w7",
		"--sandbox-root", sb,
		"--bio-key-id", "bad\nkey",
		"--self-test-ca",
	}, &out, &errBuf, make(chan os.Signal))
	if code == 0 {
		t.Fatalf("runServe accepted control character in --bio-key-id")
	}
}

func TestW7_FuzzAugshelldADBTarget(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122275))
	bad := []string{
		"127.0.0.1:22",
		"127.0.0.1:5555",
		"[::1]:22",
		"[::1]:5555",
		"0.0.0.0:5037",
		"127.0.0.2:5037",
		"localhost:5037",
		"127.0.0.1:0",
		"127.0.0.1:65536",
	}
	checks := 0
	for i := 0; i < 1000; i++ {
		if err := validateLoopbackADBTarget(bad[rng.Intn(len(bad))]); err == nil {
			t.Fatalf("validateLoopbackADBTarget accepted bad target")
		}
		checks++
	}
	t.Logf("AUGSHELLD_W7_CHECKS=%d", checks)
}

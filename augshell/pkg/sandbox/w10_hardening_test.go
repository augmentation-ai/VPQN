// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package sandbox

import (
	"fmt"
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestW10_VPQN_W10_01_RootControlCharsAndSpecialPermBits(t *testing.T) {
	// 1. ValidateRootDir must reject control characters.
	if _, err := ValidateRootDir("/tmp/bad\ndir"); err == nil {
		t.Fatalf("ValidateRootDir accepted newline")
	}
	if _, err := ValidateRootDir("/tmp/bad\x00dir"); err == nil {
		t.Fatalf("ValidateRootDir accepted NUL byte")
	}
	// 2. WriteFileAtomic must reject setuid/setgid/sticky permission bits.
	dir := t.TempDir()
	cfs, err := OpenConfinedFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cfs.Close()
	for _, perm := range []os.FileMode{0o4755, 0o2755, 0o1755, 0o6777} {
		if err := cfs.WriteFileAtomic("bad.bin", []byte("x"), perm); err == nil {
			t.Fatalf("WriteFileAtomic accepted special mode bits %#o", perm)
		}
	}
	if err := cfs.WriteFileAtomic("ok.bin", []byte("hello"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic valid write failed: %v", err)
	}
	if got, err := cfs.ReadFile("ok.bin", 64); err != nil || string(got) != "hello" {
		t.Fatalf("ReadFile valid read failed: got=%q err=%v", got, err)
	}
	_ = filepath.Join(dir, "ok.bin")
}

func TestW10_FuzzSandboxPathsAndArgv(t *testing.T) {
	rng := mrand.New(mrand.NewSource(20261222101))
	badPaths := []string{"", ".", "..", "../a", "a/../../b", "/etc/passwd", "a\\b", "a\x00b", "a\nb"}
	badArgv := [][]string{
		{},
		{"/bin/sh", "-c", "id"},
		{"rm", "-rf", "/"},
		{"systemctl", "restart", "sshd"},
		{"systemctl", "status", "--host=evil"},
		{"echo", "ok;id"},
		{"echo", "$(id)"},
		{"echo", "a|b"},
	}
	checks := 0
	for i := 0; i < 3500; i++ {
		if i%2 == 0 {
			if _, err := ValidateRelativePath(badPaths[rng.Intn(len(badPaths))]); err == nil {
				t.Fatalf("ValidateRelativePath accepted unsafe path")
			}
		} else {
			argv := badArgv[rng.Intn(len(badArgv))]
			if err := ValidateReadonlyArgv(argv); err == nil {
				t.Fatalf("ValidateReadonlyArgv accepted unsafe argv %q", argv)
			}
		}
		checks++
	}
	t.Logf("SANDBOX_W10_CHECKS=%d", checks)
	_ = fmt.Sprintf("done=%d", checks)
}

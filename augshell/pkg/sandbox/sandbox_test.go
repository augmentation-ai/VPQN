// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestConfinedFSBlocksTraversalSymlinksAndFIFO(t *testing.T) {
	base := t.TempDir()
	rootDir := filepath.Join(base, "jail")
	outsideDir := filepath.Join(base, "outside")
	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("outside-data"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfs, err := OpenConfinedFS(rootDir)
	if err != nil {
		t.Fatalf("OpenConfinedFS: %v", err)
	}
	defer cfs.Close()

	// Write & Read normal nested file.
	if err := cfs.WriteFileAtomic("sub/hello.txt", []byte("hello-sandbox"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	got, err := cfs.ReadFile("sub/hello.txt", 1024)
	if err != nil || string(got) != "hello-sandbox" {
		t.Fatalf("ReadFile got=%q err=%v", string(got), err)
	}

	// Refuse oversized file.
	if _, err := cfs.ReadFile("sub/hello.txt", 4); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge, got %v", err)
	}

	// Refuse path traversal and absolute paths.
	for _, bad := range []string{"../outside/secret.txt", "/etc/passwd", "sub/../../outside/secret.txt", "a\x00b", "."} {
		if _, err := cfs.ReadFile(bad, 1024); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("ReadFile(%q) expected ErrPathEscape, got %v", bad, err)
		}
		if err := cfs.WriteFileAtomic(bad, []byte("x"), 0o600); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("WriteFileAtomic(%q) expected ErrPathEscape, got %v", bad, err)
		}
	}

	// Refuse planted symlink file pointing outside root.
	symFile := filepath.Join(rootDir, "link.txt")
	if err := os.Symlink(outsideFile, symFile); err != nil {
		t.Fatal(err)
	}
	if _, err := cfs.ReadFile("link.txt", 1024); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("symlink ReadFile expected ErrSymlinkRefused, got %v", err)
	}
	if err := cfs.WriteFileAtomic("link.txt", []byte("overwrite"), 0o600); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("symlink WriteFileAtomic expected ErrSymlinkRefused, got %v", err)
	}

	// Refuse planted symlink directory.
	symDir := filepath.Join(rootDir, "escape")
	if err := os.Symlink(outsideDir, symDir); err != nil {
		t.Fatal(err)
	}
	if _, err := cfs.ReadFile("escape/secret.txt", 1024); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("symlink dir ReadFile expected ErrSymlinkRefused, got %v", err)
	}

	// Refuse hardlink pointing to a file outside the jail (st_nlink != 1).
	hardlinkPath := filepath.Join(rootDir, "hardlink.txt")
	if err := os.Link(outsideFile, hardlinkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := cfs.ReadFile("hardlink.txt", 1024); !errors.Is(err, ErrHardlinkRefused) {
		t.Fatalf("hardlink ReadFile expected ErrHardlinkRefused, got %v", err)
	}
	if err := cfs.WriteFileAtomic("hardlink.txt", []byte("overwrite"), 0o600); !errors.Is(err, ErrHardlinkRefused) {
		t.Fatalf("hardlink WriteFileAtomic expected ErrHardlinkRefused, got %v", err)
	}

	// Refuse named pipe (FIFO) without blocking.
	fifoPath := filepath.Join(rootDir, "trap.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cfs.ReadFile("trap.fifo", 1024); !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("FIFO ReadFile expected ErrNotRegularFile, got %v", err)
	}
}

func TestExecSandboxReadonlyPolicyEnvScrubAndTimeout(t *testing.T) {
	// Reject dangerous binaries and mutating systemctl subcommands.
	badCases := [][]string{
		{"sh", "-c", "id"},
		{"rm", "-rf", "/"},
		{"/bin/uname", "-a"},
		{"systemctl", "restart", "sshd"},
		{"echo", "ok;id"},
		{"echo", "bad\x00arg"},
	}
	for _, argv := range badCases {
		if err := ValidateReadonlyArgv(argv); err == nil {
			t.Fatalf("expected policy refusal for %v", argv)
		}
	}
	if err := ValidateReadonlyArgv([]string{"systemctl", "status", "augshelld"}); err != nil {
		t.Fatalf("expected systemctl status allowed, got %v", err)
	}

	// Set a canary env var in parent and verify sandbox scrubs it completely.
	t.Setenv("AUGSHELL_CANARY_TOKEN", "should-never-leak-to-child")

	sb := &ExecSandbox{
		WorkDir:        t.TempDir(),
		Timeout:        2 * time.Second,
		MaxOutputBytes: 64,
	}
	res, err := sb.RunReadonly(context.Background(), []string{"uname", "-s"})
	if err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" {
		t.Fatalf("RunReadonly uname failed: res=%+v err=%v", res, err)
	}

	// Privileged env inspection must NOT see parent's canary env var.
	envRes, err := sb.RunPrivileged(context.Background(), []string{"env"})
	if err != nil {
		t.Fatalf("RunPrivileged env: %v", err)
	}
	if strings.Contains(envRes.Stdout, "AUGSHELL_CANARY_TOKEN") {
		t.Fatalf("parent env leaked into sandbox: %q", envRes.Stdout)
	}

	// Output bound truncation works cleanly.
	longArg := strings.Repeat("A", 200)
	truncRes, err := sb.RunReadonly(context.Background(), []string{"echo", longArg})
	if err != nil {
		t.Fatalf("RunReadonly echo: %v", err)
	}
	if !truncRes.Truncated || len(truncRes.Stdout) != 64 {
		t.Fatalf("expected Truncated=true len=64, got truncated=%v len=%d", truncRes.Truncated, len(truncRes.Stdout))
	}

	// Process-group timeout kills child cleanly.
	fastSB := &ExecSandbox{
		WorkDir:        t.TempDir(),
		Timeout:        150 * time.Millisecond,
		MaxOutputBytes: 1024,
	}
	tRes, err := fastSB.RunPrivileged(context.Background(), []string{"sleep", "5"})
	if !errors.Is(err, context.DeadlineExceeded) || !tRes.TimedOut || tRes.ExitCode != 124 {
		t.Fatalf("expected timeout exit 124, got res=%+v err=%v", tRes, err)
	}
}

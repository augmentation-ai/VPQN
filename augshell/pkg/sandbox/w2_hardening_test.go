// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package sandbox

import (
	"errors"
	"math/rand"
	"strings"
	"testing"
)

func TestW2_VPQN_W2_08_BackslashPathAndSystemctlFlags(t *testing.T) {
	// 1. Internal backslashes must be rejected in ValidateRelativePath.
	for _, bad := range []string{`foo\bar`, `foo\..\bar`, `sub\a.txt`, `a\`} {
		if _, err := ValidateRelativePath(bad); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("ValidateRelativePath(%q) expected ErrPathEscape, got %v", bad, err)
		}
	}

	// 2. Remote/root-redirect systemctl flags must be refused.
	badArgvs := [][]string{
		{"systemctl", "status", "--root=/etc", "augshelld"},
		{"systemctl", "status", "--root", "/etc", "augshelld"},
		{"systemctl", "status", "-H", "root@remote", "augshelld"},
		{"systemctl", "status", "--host=root@remote", "augshelld"},
		{"systemctl", "status", "--host", "root@remote", "augshelld"},
		{"systemctl", "status", "-M", "container", "augshelld"},
		{"systemctl", "status", "--machine=container", "augshelld"},
		{"systemctl", "status", "--machine", "container", "augshelld"},
	}
	for _, argv := range badArgvs {
		if err := ValidateReadonlyArgv(argv); !errors.Is(err, ErrCommandRefused) {
			t.Fatalf("ValidateReadonlyArgv(%v) expected ErrCommandRefused, got %v", argv, err)
		}
	}

	// 3. Normal local systemctl status must remain allowed.
	if err := ValidateReadonlyArgv([]string{"systemctl", "status", "augshelld"}); err != nil {
		t.Fatalf("legitimate systemctl status refused: %v", err)
	}
}

func TestW2_FuzzSandboxProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122204))
	checks := 0
	const total = 1000
	parts := []string{"a", "sub", "..", ".", "file.txt", "a\\b", "/etc", "x\x00y", "z\x7f"}
	bins := []string{"uname", "systemctl", "echo", "sh", "rm", "/bin/id", "stat", "ls"}
	sysArgs := []string{"status", "is-active", "restart", "--root=/", "-H", "--host=x", "-M", "--machine=c", "augshelld", "a;b", "--no-pager"}
	for i := 0; i < total; i++ {
		if i < total/2 {
			n := rng.Intn(4) + 1
			segs := make([]string, n)
			for j := 0; j < n; j++ {
				segs[j] = parts[rng.Intn(len(parts))]
			}
			rel := strings.Join(segs, "/")
			cleaned, err := ValidateRelativePath(rel)
			if err == nil {
				if strings.ContainsRune(rel, '\\') {
					t.Fatalf("backslash leaked through ValidateRelativePath(%q) -> %q", rel, cleaned)
				}
				if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
					t.Fatalf("escape leaked through ValidateRelativePath(%q) -> %q", rel, cleaned)
				}
			}
		} else {
			bin := bins[rng.Intn(len(bins))]
			argv := []string{bin}
			extra := rng.Intn(4)
			for j := 0; j < extra; j++ {
				argv = append(argv, sysArgs[rng.Intn(len(sysArgs))])
			}
			err := ValidateReadonlyArgv(argv)
			if err == nil && bin == "systemctl" {
				for _, a := range argv[1:] {
					if a == "-H" || a == "-M" || a == "--root" || a == "--host" || a == "--machine" ||
						strings.HasPrefix(a, "--root=") || strings.HasPrefix(a, "--host=") || strings.HasPrefix(a, "--machine=") {
						t.Fatalf("dangerous systemctl flag leaked: %v", argv)
					}
				}
			}
		}
		checks++
	}
	t.Logf("SANDBOX_W2_CHECKS=%d", checks)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package sandbox

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
)

func TestW11HardeningSandbox(t *testing.T) {
	checks := 0

	// Nil receiver and nil ctx guards (no panics).
	var nilFS *ConfinedFS
	if got := nilFS.RootDir(); got != "" {
		t.Fatalf("nil ConfinedFS.RootDir=%q", got)
	}
	checks++
	if _, err := nilFS.ReadFile("a", 64); err == nil {
		t.Fatal("nil ConfinedFS.ReadFile accepted")
	}
	checks++
	if err := nilFS.WriteFileAtomic("a", []byte("x"), 0o600); err == nil {
		t.Fatal("nil ConfinedFS.WriteFileAtomic accepted")
	}
	checks++

	var nilSB *ExecSandbox
	if _, err := nilSB.RunReadonly(context.Background(), []string{"echo", "ok"}); err == nil {
		t.Fatal("nil ExecSandbox.RunReadonly accepted")
	}
	checks++
	if _, err := nilSB.RunPrivileged(context.Background(), []string{"echo", "ok"}); err == nil {
		t.Fatal("nil ExecSandbox.RunPrivileged accepted")
	}
	checks++

	sb := &ExecSandbox{}
	var nilCtx context.Context
	if _, err := sb.RunReadonly(nilCtx, []string{"echo", "ok"}); err == nil {
		t.Fatal("nil ctx RunReadonly accepted")
	}
	checks++

	// ValidateRootDir control chars.
	for _, c := range []byte{0x00, 0x07, 0x09, 0x0a, 0x0d, 0x1b, 0x7f} {
		if _, err := ValidateRootDir("/tmp/x" + string(c) + "y"); err == nil {
			t.Fatalf("ValidateRootDir accepted control byte 0x%02x", c)
		}
		checks++
	}

	// systemctl GNU long-option abbreviation bypasses must be refused.
	badFlags := []string{
		"--root", "--roo", "--root=/", "--roo=/",
		"--host", "--hos", "--ho", "--host=x", "--hos=x", "--ho=x",
		"--machine", "--machin", "--machi", "--mach", "--mac", "--ma",
		"--machine=x", "--mac=x", "--ma=x", "-Hfoo", "-Mfoo",
	}
	for _, bf := range badFlags {
		if err := ValidateReadonlyArgv([]string{"systemctl", "status", bf}); err == nil {
			t.Fatalf("ValidateReadonlyArgv allowed systemctl flag %q", bf)
		}
		checks++
	}
	// Legitimate readonly systemctl flags remain accepted.
	goodFlags := []string{"--no-pager", "--all", "--full", "--lines=10", "--user", "--system", "--plain", "--quiet"}
	for _, gf := range goodFlags {
		if err := ValidateReadonlyArgv([]string{"systemctl", "status", gf, "ssh"}); err != nil {
			t.Fatalf("ValidateReadonlyArgv rejected valid flag %q: %v", gf, err)
		}
		checks++
	}

	// Deterministic fuzz over ValidateRelativePath & ValidateReadonlyArgv.
	rng := rand.New(rand.NewSource(11002))
	safeBins := []string{"uname", "uptime", "df", "free", "ls", "stat", "id", "hostname", "date", "ps", "ss", "echo"}
	badToks := []string{";", "|", "&", "`", "$", "<", ">"}
	for i := 0; i < 2958; i++ {
		if i%2 == 0 {
			b := safeBins[rng.Intn(len(safeBins))]
			if i%6 == 0 {
				tok := badToks[rng.Intn(len(badToks))]
				if err := ValidateReadonlyArgv([]string{b, "a" + tok + "b"}); err == nil {
					t.Fatalf("iter=%d accepted shell metachar %q", i, tok)
				}
			} else {
				if err := ValidateReadonlyArgv([]string{b, fmt.Sprintf("arg-%d", i)}); err != nil {
					t.Fatalf("iter=%d rejected valid readonly argv: %v", i, err)
				}
			}
		} else {
			if i%5 == 0 {
				if _, err := ValidateRelativePath(fmt.Sprintf("../escape-%d", i)); err == nil {
					t.Fatalf("iter=%d accepted traversal", i)
				}
			} else {
				if _, err := ValidateRelativePath(fmt.Sprintf("dir/file-%d.txt", i)); err != nil {
					t.Fatalf("iter=%d rejected valid rel path: %v", i, err)
				}
			}
		}
		checks++
	}
	t.Logf("SANDBOX_W11_CHECKS=%d", checks)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestW32AugshelldBioKeyIDCtrl(t *testing.T) {
	checks := 0
	const iters = 7500
	closed := make(chan os.Signal)
	close(closed)
	sb := t.TempDir()

	for i := 0; i < iters; i++ {
		var out, errBuf bytes.Buffer
		rc := runServe([]string{
			"--listen", "127.0.0.1:0",
			"--node-id", "node-a",
			"--sandbox-root", sb,
			"--bio-key-id", "bio\x01id",
			"--self-test-ca",
		}, &out, &errBuf, closed)
		if rc != 2 || !strings.Contains(errBuf.String(), "--bio-key-id") {
			t.Fatalf("runServe ctrl bio-key-id rc=%d stderr=%q want rc=2 --bio-key-id", rc, errBuf.String())
		}
		checks++

		errBuf.Reset()
		rc = runServe([]string{
			"--listen", "127.0.0.1:0",
			"--node-id", "node-a",
			"--sandbox-root", sb,
			"--bio-key-id", "bio\x7fid",
			"--self-test-ca",
		}, &out, &errBuf, closed)
		if rc != 2 || !strings.Contains(errBuf.String(), "--bio-key-id") {
			t.Fatalf("runServe DEL bio-key-id rc=%d stderr=%q want rc=2 --bio-key-id", rc, errBuf.String())
		}
		checks++
	}

	t.Logf("AUGSHELLD_W32_CHECKS=%d", checks)
}

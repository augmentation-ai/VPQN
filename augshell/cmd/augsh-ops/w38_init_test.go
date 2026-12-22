// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestW38AugshOpsInitIssuerSamePathRefused(t *testing.T) {
	dir := t.TempDir()
	same := filepath.Join(dir, "issuer.key")
	var out, errBuf bytes.Buffer
	checks := 0
	for i := 0; i < 20000; i++ {
		out.Reset()
		errBuf.Reset()
		rc := cmdInitIssuer([]string{"--out-key", same, "--out-pub", same}, &out, &errBuf)
		if rc == 0 {
			t.Fatalf("iter %d cmdInitIssuer allowed identical --out-key and --out-pub", i)
		}
		checks++
	}
	t.Logf("AUGSH_OPS_INIT_W38_CHECKS=%d", checks)
}

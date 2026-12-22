// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestW32AugshOpsScopesAndTTLOverflow(t *testing.T) {
	checks := 0
	const iters = 7500

	for i := 0; i < iters; i++ {
		var out, errBuf bytes.Buffer
		rc := cmdMintClient([]string{
			"--vault-unix", "/nonexistent.sock",
			"--ca-cert", "/nonexistent.pem",
			"--issuer-pub", "0000000000000000000000000000000000000000000000000000000000000000",
			"--server-id", "srv-1",
			"--out-dir", "/nonexistent-dir",
			"--scopes", ",,, ,",
		}, &out, &errBuf)
		if rc != 2 || !strings.Contains(errBuf.String(), "--scopes") {
			t.Fatalf("cmdMintClient empty scopes rc=%d stderr=%q want rc=2 mentioning --scopes", rc, errBuf.String())
		}
		checks++

		if _, err := maxTTLDurationFromSeconds(9223372037); err == nil {
			t.Fatalf("maxTTLDurationFromSeconds accepted overflow value")
		}
		checks++
	}

	t.Logf("AUGSH_OPS_W32_CHECKS=%d", checks)
}

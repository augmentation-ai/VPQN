// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW42VaultSecretfilePathBounds(t *testing.T) {
	dir := t.TempDir()
	okFile := filepath.Join(dir, "tok")
	if err := os.WriteFile(okFile, []byte("secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStrictSecretFile(okFile); err != nil {
		t.Fatalf("valid ReadStrictSecretFile failed: %v", err)
	}

	badPaths := []string{
		" " + okFile,
		okFile + " ",
		"\t" + okFile,
		strings.Repeat("a", 4097),
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		p := badPaths[i%len(badPaths)]
		if _, err := readDescriptor(p, kindSecret); err == nil {
			t.Fatalf("iter %d: expected readDescriptor refusal for len=%d", i, len(p))
		}
		checks++
	}
	t.Logf("VAULT_SECRETFILE_W42_CHECKS=%d", checks)
}

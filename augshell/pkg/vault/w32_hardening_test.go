// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW32VaultStrictSecretFileControlChars(t *testing.T) {
	checks := 0
	const iters = 5000

	dir := t.TempDir()
	fTab := filepath.Join(dir, "tab.sec")
	fCtrl := filepath.Join(dir, "ctrl.sec")
	fDel := filepath.Join(dir, "del.sec")
	for p, val := range map[string]string{
		fTab:  "tok\tval\n",
		fCtrl: "tok\x01val\n",
		fDel:  "tok\x7fval\n",
	} {
		if err := os.WriteFile(p, []byte(val), 0o600); err != nil {
			t.Fatalf("WriteFile %s: %v", p, err)
		}
	}

	for i := 0; i < iters; i++ {
		for _, p := range []string{fTab, fCtrl, fDel} {
			if _, err := ReadStrictSecretFile(p); err == nil || !strings.Contains(err.Error(), "control character") {
				t.Fatalf("ReadStrictSecretFile(%s) err=%v want control character", p, err)
			}
			checks++
		}
	}

	t.Logf("VAULT_SECRET_W32_CHECKS=%d", checks)
}

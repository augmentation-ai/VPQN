// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW39VaultParseEd25519PubSpecLowercaseOnly(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lower := hex.EncodeToString(pub)
	upper := strings.ToUpper(lower)
	upperFile := filepath.Join(t.TempDir(), "upper.pub")
	if err := os.WriteFile(upperFile, []byte(upper+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checks := 0
	for i := 0; i < 21000; i++ {
		if i%2 == 0 {
			if _, err := ParseEd25519PubSpec(upper); err == nil {
				t.Fatalf("iter %d ParseEd25519PubSpec accepted uppercase inline hex", i)
			}
		} else {
			if _, err := ParseEd25519PubSpec(upperFile); err == nil {
				t.Fatalf("iter %d ParseEd25519PubSpec accepted uppercase hex file", i)
			}
		}
		checks++
	}
	if got, err := ParseEd25519PubSpec(lower); err != nil || len(got) != 32 {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("VAULT_SF_W39_CHECKS=%d", checks)
}

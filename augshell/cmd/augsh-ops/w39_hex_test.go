// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW39AugshOpsParseIssuerPrivLowercaseOnly(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	lowerPath := filepath.Join(dir, "lower.key")
	upperPath := filepath.Join(dir, "upper.key")
	if err := os.WriteFile(lowerPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upperPath, []byte(strings.ToUpper(hex.EncodeToString(priv))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checks := 0
	for i := 0; i < 21000; i++ {
		if _, _, err := parseIssuerPrivFile(upperPath); err == nil {
			t.Fatalf("iter %d parseIssuerPrivFile accepted uppercase hex key", i)
		}
		checks++
	}
	if _, _, err := parseIssuerPrivFile(lowerPath); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("AUGSH_OPS_HEX_W39_CHECKS=%d", checks)
}

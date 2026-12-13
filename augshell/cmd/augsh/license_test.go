// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRepoIsAGPLOnly enforces the AGPL-3.0-or-later relicense: LICENSE carries the AGPL text,
// every source file / manifest / doc carries the SPDX identifier, and no AugShell-owned
// source file still claims MIT.
func TestRepoIsAGPLOnly(t *testing.T) {
	root := filepath.Join("..", "..")
	lic, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lic), "GNU AFFERO GENERAL PUBLIC LICENSE") || !strings.Contains(string(lic), "Version 3, 19 November 2007") {
		t.Fatalf("LICENSE is not the GNU AGPL v3 text")
	}
	if strings.Contains(string(lic), "Permission is hereby granted, free of charge") {
		t.Fatalf("LICENSE still contains MIT grant text")
	}
	const spdx = "SPDX-License-Identifier: AGPL-3.0-or-later"
	seen := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		base := d.Name()
		isSrc := strings.HasSuffix(base, ".go") || base == "go.mod" || strings.HasSuffix(base, ".md") ||
			strings.HasSuffix(base, ".example") || base == ".gitignore"
		if !isSrc {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		head := string(raw)
		if len(head) > 400 {
			head = head[:400]
		}
		if !strings.Contains(head, spdx) {
			t.Errorf("%s missing %q header", path, spdx)
		}
		if strings.HasSuffix(base, ".go") && strings.Contains(head, "Licensed under the MIT License") {
			t.Errorf("%s still claims MIT", path)
		}
		seen++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 30 {
		t.Fatalf("license walk saw only %d files; wrong root?", seen)
	}
}

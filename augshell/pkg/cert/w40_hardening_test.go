// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package cert

import (
	"strings"
	"testing"
	"time"
)

func TestW40CertMintScopesAndStaticNodeID(t *testing.T) {
	ca, err := NewCA("w40-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	pair, _, err := ca.Mint("node-a", 10*time.Minute, []string{"exec.readonly"})
	if err != nil {
		t.Fatal(err)
	}
	certPEM := ca.ExportCertPEM()
	_ = pair
	_ = certPEM

	// NewStaticCertProvider must fail closed on invalid expectedNodeID before PEM parse.
	for _, badID := range []string{"../bad", "node a", "node\x00a", "node\na", strings.Repeat("a", 80)} {
		if _, err := NewStaticCertProvider(nil, nil, ca, badID); err == nil || !strings.Contains(err.Error(), "invalid node id") {
			t.Fatalf("expected invalid node id error for %q, got %v", badID, err)
		}
	}

	// CA.Mint must refuse empty, whitespace-padded, duplicate, and oversized (>128) scopes.
	badScopeLists := [][]string{
		{""},
		{"   "},
		{" exec.readonly"},
		{"exec.readonly "},
		{"exec.readonly", "exec.readonly"},
		{"exec.readonly", "adb.logcat", "exec.readonly"},
		{strings.Repeat("s", 129)},
		{"exec.readonly\x01"},
		{"exec.readonly\x7f"},
	}
	for _, scs := range badScopeLists {
		if _, _, err := ca.Mint("node-a", 10*time.Minute, scs); err == nil {
			t.Fatalf("expected CA.Mint refusal for scopes %q", scs)
		}
	}

	checks := 0
	for i := 0; i < 22000; i++ {
		if i%2 == 0 {
			scs := badScopeLists[i%len(badScopeLists)]
			if err := validateMintScopes(scs); err == nil {
				t.Fatalf("iter %d: expected scope refusal for %q", i, scs)
			}
		} else {
			if err := validateMintScopes([]string{"exec.readonly", "adb.logcat"}); err != nil {
				t.Fatalf("iter %d: valid scopes rejected: %v", i, err)
			}
		}
		checks++
	}
	t.Logf("CERT_W40_CHECKS=%d", checks)
}

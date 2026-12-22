// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package cert

import (
	"bytes"
	"strings"
	"testing"
)

func TestW34CertPEMSizeBounds(t *testing.T) {
	checks := 0
	const iters = 8750

	huge := bytes.Repeat([]byte("A"), (1<<20)+1)
	ca, err := NewCA("w34-ca", nil)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}

	for i := 0; i < iters; i++ {
		if _, err := LoadVerifyCA(huge, nil); err == nil || !strings.Contains(err.Error(), "size limit") {
			t.Fatalf("LoadVerifyCA oversized PEM err=%v want size limit", err)
		}
		checks++

		if _, err := NewStaticCertProvider(huge, []byte("k"), ca, "n1"); err == nil || !strings.Contains(err.Error(), "size limit") {
			t.Fatalf("NewStaticCertProvider oversized certPEM err=%v want size limit", err)
		}
		checks++
	}

	t.Logf("CERT_W34_CHECKS=%d", checks)
}

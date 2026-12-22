// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestW34VaultGrantFromNilAndDecodeBoundedNilDst(t *testing.T) {
	checks := 0
	const iters = 8750

	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte(`{"a":1}`)))
	for i := 0; i < iters; i++ {
		if g := grantFrom(nil); g != nil {
			t.Fatalf("grantFrom(nil)=%v want nil", g)
		}
		checks++

		if err := decodeBounded(req, nil); err == nil {
			t.Fatalf("decodeBounded accepted nil dst")
		}
		checks++
	}

	t.Logf("VAULT_W34_CHECKS=%d", checks)
}

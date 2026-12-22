// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestW33VaultClientDoJSONValidation(t *testing.T) {
	checks := 0
	const iters = 4000

	c := &Client{
		baseURL:     "http://127.0.0.1:1",
		bearerToken: "good-" + strings.Repeat("a", 12),
		httpClient:  &http.Client{},
	}
	cBadTok := &Client{
		baseURL:     "http://127.0.0.1:1",
		bearerToken: "bad\x01" + strings.Repeat("b", 12),
		httpClient:  &http.Client{},
	}

	for i := 0; i < iters; i++ {
		if err := c.doJSON(context.Background(), "", PathCAInfo, nil, nil); err == nil || !strings.Contains(err.Error(), "method") {
			t.Fatalf("doJSON empty method err=%v", err)
		}
		checks++

		if err := c.doJSON(context.Background(), "GET\x01", PathCAInfo, nil, nil); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("doJSON ctrl method err=%v", err)
		}
		checks++

		if err := c.doJSON(context.Background(), http.MethodGet, "/v1/x\x7f", nil, nil); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("doJSON ctrl path err=%v", err)
		}
		checks++

		if err := cBadTok.doJSON(context.Background(), http.MethodGet, PathCAInfo, nil, nil); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("doJSON ctrl bearerToken err=%v", err)
		}
		checks++
	}

	t.Logf("VAULT_CLI_W33_CHECKS=%d", checks)
}

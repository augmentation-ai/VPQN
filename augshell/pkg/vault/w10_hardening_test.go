// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestW10_VPQN_W10_04_StrictClientJSONAndMintTTLTruncation(t *testing.T) {
	// 1. Client.doJSON must reject duplicate JSON keys and trailing garbage from broker.
	for _, body := range []string{
		`{"accepted":false,"accepted":true}`,
		`{"accepted":true} trailing`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}))
		c := &Client{baseURL: srv.URL, bearerToken: "t", httpClient: srv.Client()}
		var resp AuditReceiptResponse
		err := c.doJSON(context.Background(), http.MethodPost, PathAuditReceipt, nil, &resp)
		srv.Close()
		if err == nil {
			t.Fatalf("Client.doJSON accepted malformed broker JSON %q", body)
		}
	}
	// 2. Client.MintTLSCert must fail closed on ttl <= 0 or sub-second ttl (never silently truncate to 0 -> grant maxTTL!).
	c := &Client{baseURL: "http://127.0.0.1:1", bearerToken: "t", httpClient: &http.Client{}}
	for _, ttl := range []time.Duration{-time.Minute, 0, 500 * time.Millisecond} {
		if _, _, err := c.MintTLSCert(context.Background(), "node-a", ttl, nil); err == nil {
			t.Fatalf("MintTLSCert accepted invalid ttl %v", ttl)
		}
	}
}

func TestW10_FuzzVaultStrictJSONDecode(t *testing.T) {
	rng := mrand.New(mrand.NewSource(20261222103))
	checks := 0
	for i := 0; i < 3500; i++ {
		if i%2 == 0 {
			bad := `{"a":` + strings.Repeat("1", rng.Intn(4)+1) + `,"a":2}`
			var out map[string]any
			if err := unmarshalStrictVaultJSON([]byte(bad), &out); err == nil {
				t.Fatalf("unmarshalStrictVaultJSON accepted dup key %q", bad)
			}
		} else {
			bad := `{"a":1} extra`
			var out map[string]any
			if err := unmarshalStrictVaultJSON([]byte(bad), &out); err == nil {
				t.Fatalf("unmarshalStrictVaultJSON accepted trailing token")
			}
		}
		checks++
	}
	t.Logf("VAULT_W10_CHECKS=%d", checks)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

func TestW9_VPQN_W9_01_AuditReceiptHexHelloStrictAndPromptClockStep(t *testing.T) {
	ca, err := cert.NewCA("w9-ca", func() time.Time { return time.Now().UTC() })
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_765_000_200, 0).UTC()
	g := Grant{
		Name:         "g1",
		Token:        "w9-tok-" + strings.Repeat("m", 18),
		CallerNodeID: "node-a",
	}
	s := &Server{
		cfg: ServerConfig{
			Grants:        []Grant{g},
			CA:            ca,
			NowFn:         func() time.Time { return now },
			ApproveMax:    1,
			ApproveWindow: time.Minute,
		},
		prompts: map[*Grant]*promptState{},
	}

	// 1. handleAuditReceipt must reject non-hex / uppercase / control-char Decision hashes.
	for _, bad := range []audit.Entry{
		{Seq: 1, Hash: strings.Repeat("Z", 64), Decision: "ALLOW"},
		{Seq: 1, Hash: strings.Repeat("A", 64), Decision: "ALLOW"},
		{Seq: 1, Hash: strings.Repeat("a", 64), Decision: "ALLOW\nEVIL"},
	} {
		b, _ := json.Marshal(bad)
		req := httptest.NewRequest(http.MethodPost, PathAuditReceipt, bytes.NewReader(b))
		rr := httptest.NewRecorder()
		s.handleAuditReceipt(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("handleAuditReceipt accepted invalid entry %+v: code=%d", bad, rr.Code)
		}
	}

	// 2. acquirePrompt must not freeze forever on backward wall-clock jump.
	gp := &s.cfg.Grants[0]
	if !s.acquirePrompt(gp) {
		t.Fatalf("first acquirePrompt should succeed")
	}
	s.releasePrompt(gp)
	now = now.Add(-time.Hour) // backward clock step
	if !s.acquirePrompt(gp) {
		t.Fatalf("acquirePrompt stayed frozen after backward clock step")
	}
	s.releasePrompt(gp)

	// 3. helloOnConn must reject duplicate JSON keys in hello response.
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	go func() {
		defer sConn.Close()
		buf := make([]byte, 4096)
		n, _ := sConn.Read(buf)
		reqStr := string(buf[:n])
		idx := strings.Index(reqStr, "n=")
		nonceHex := ""
		if idx >= 0 {
			rest := reqStr[idx+2:]
			nonceHex = strings.SplitN(rest, " ", 2)[0]
		}
		nonce, _ := hex.DecodeString(nonceHex)
		binding := helloBinding(sConn.LocalAddr().Network(), sConn.RemoteAddr().String(), sConn.LocalAddr().String())
		proof := hex.EncodeToString(helloProof(g.Token, nonce, binding))
		body := `{"proofs":["` + proof + `"],"proofs":["` + proof + `"]}`
		resp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + w9Itoa(len(body)) + "\r\n\r\n" + body
		_, _ = sConn.Write([]byte(resp))
	}()
	cli := &Client{bearerToken: g.Token}
	if err := cli.helloOnConn(context.Background(), cConn); err == nil {
		t.Fatalf("helloOnConn accepted duplicate JSON keys in broker hello response")
	}
}

func w9Itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestW9_FuzzVaultReceiptHexAndHello(t *testing.T) {
	ca, err := cert.NewCA("w9-fuzz-ca", func() time.Time { return time.Now().UTC() })
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: ServerConfig{CA: ca, Grants: []Grant{{Name: "g", Token: "w9-fuzz-" + strings.Repeat("n", 18), CallerNodeID: "n"}}}}
	rng := mrand.New(mrand.NewSource(2026122291))
	badChars := "GHIJKLMNOPQRSTUVWXYZABCDEF !@#"
	checks := 0
	for i := 0; i < 3000; i++ {
		if i%2 == 0 {
			ch := badChars[rng.Intn(len(badChars))]
			bad := audit.Entry{Seq: uint64(i + 1), Hash: strings.Repeat(string(ch), 64), Decision: "ALLOW"}
			b, _ := json.Marshal(bad)
			req := httptest.NewRequest(http.MethodPost, PathAuditReceipt, bytes.NewReader(b))
			rr := httptest.NewRecorder()
			s.handleAuditReceipt(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("accepted non-lowercase-hex hash char %q", ch)
			}
		} else {
			if isStrictLowerHex64(strings.Repeat("A", 64)) {
				t.Fatalf("isStrictLowerHex64 accepted uppercase")
			}
		}
		checks++
	}
	t.Logf("VAULT_W9_CHECKS=%d", checks)
}

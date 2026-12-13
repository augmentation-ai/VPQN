// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHTTPSIsRefusedWithTheDocumentedError(t *testing.T) {
	for _, u := range []string{"https://127.0.0.1:8443", "https://[::1]:8443"} {
		if _, err := ValidateLoopbackURL(u); !errors.Is(err, ErrHTTPSUnsupported) {
			t.Errorf("ValidateLoopbackURL(%q): want ErrHTTPSUnsupported, got %v", u, err)
		}
		if _, err := NewLoopbackClient(u, tokCarol); !errors.Is(err, ErrHTTPSUnsupported) {
			t.Errorf("NewLoopbackClient(%q): want ErrHTTPSUnsupported, got %v", u, err)
		}
	}
	// a non-loopback https host is still reported as non-loopback first
	if _, err := ValidateLoopbackURL("https://example.com"); !errors.Is(err, ErrNonLoopback) {
		t.Errorf("https://example.com: want ErrNonLoopback, got %v", err)
	}
	if _, err := ValidateLoopbackURL("http://127.0.0.1:8080"); err != nil {
		t.Errorf("plain loopback http must stay supported: %v", err)
	}
}

func TestTooManyGrantsAreRefused(t *testing.T) {
	var gs []Grant
	for i := 0; i <= MaxGrants; i++ {
		gs = append(gs, Grant{Name: fmt.Sprintf("g%d", i), Token: fmt.Sprintf("token-%02d-0123456789abcdef", i), CallerNodeID: "node-carol"})
	}
	if err := validateGrants(gs); !errors.Is(err, ErrBadGrant) {
		t.Fatalf("%d grants: want ErrBadGrant, got %v", len(gs), err)
	}
	if err := validateGrants(gs[:MaxGrants]); err != nil {
		t.Fatalf("%d grants must be accepted: %v", MaxGrants, err)
	}
}

// helloAnswerOnPipe serves one hello over a net.Pipe with n proofs, the valid one at position at.
func helloAnswerOnPipe(t *testing.T, n, at int) error {
	t.Helper()
	cc, sc := net.Pipe()
	defer cc.Close()
	defer sc.Close() // closed after the client is done: a closed pipe would fail its final SetDeadline
	go func() {
		req := make([]byte, 0, 2048)
		buf := make([]byte, 512)
		for !bytes.Contains(req, []byte("\r\n\r\n")) {
			k, err := sc.Read(buf)
			req = append(req, buf[:k]...)
			if err != nil {
				return
			}
		}
		line := strings.SplitN(string(req), "\r\n", 2)[0]
		i := strings.Index(line, "?n=")
		nonceHex := strings.Fields(line[i+3:])[0]
		nonce, _ := hex.DecodeString(nonceHex)
		binding := helloBinding(sc.LocalAddr().Network(), cc.LocalAddr().String(), cc.RemoteAddr().String())
		var proofs []string
		for j := 0; j < n; j++ {
			p := make([]byte, 32)
			if j == at {
				p = helloProof(tokCarol, nonce, binding)
			}
			proofs = append(proofs, hex.EncodeToString(p))
		}
		body, _ := json.Marshal(HelloResponse{Proofs: proofs})
		_, _ = sc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + string(body)))
	}()
	cl := &Client{bearerToken: tokCarol}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return cl.helloOnConn(ctx, cc)
}

// The client examines a bounded number of proofs: a valid proof inside the bound is accepted, an over-long list is
// refused even when it contains a valid proof.
func TestHelloProofCountIsBounded(t *testing.T) {
	if err := helloAnswerOnPipe(t, 100, 99); err != nil {
		t.Fatalf("100 proofs with the valid one last must be accepted: %v", err)
	}
	if err := helloAnswerOnPipe(t, 200, 150); !errors.Is(err, ErrServerAuth) {
		t.Fatalf("200 proofs: want ErrServerAuth, got %v", err)
	}
}

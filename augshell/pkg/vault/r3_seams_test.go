// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/audit"
)

// A file owned by someone else must be refused. No second uid exists here, so the identity the files must belong to
// is swapped (euidFn): the test file, owned by the real euid, then looks foreign.
func TestForeignOwnerIsRefusedForCredentialsAndTrustPins(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root owns everything a trust pin may be owned by")
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "tok")
	pin := filepath.Join(dir, "pin")
	for p, m := range map[string]os.FileMode{secret: 0o600, pin: 0o644} {
		if err := os.WriteFile(p, []byte("value-0123456789abcdef\n"), m); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ReadStrictSecretFile(secret); err != nil {
		t.Fatalf("own secret refused: %v", err)
	}
	if _, err := ReadTrustFile(pin); err != nil {
		t.Fatalf("own pin refused: %v", err)
	}
	orig := euidFn
	euidFn = func() int { return os.Geteuid() + 4242 }
	defer func() { euidFn = orig }()
	if _, err := ReadStrictSecretFile(secret); err != ErrCredentialOwner {
		t.Fatalf("foreign-owned secret: want ErrCredentialOwner, got %v", err)
	}
	if _, err := ReadTrustFile(pin); err != ErrTrustFileOwner {
		t.Fatalf("foreign-owned pin: want ErrTrustFileOwner, got %v", err)
	}
}

func TestReceiptCapKeepsTheNewest(t *testing.T) {
	e := startR3(t, func(c *ServerConfig) { c.MaxReceipts = 5 }, nil)
	for i := 1; i <= 12; i++ {
		ent := audit.Entry{Seq: uint64(i), Hash: strings.Repeat("b", 64), Decision: "allow"}
		if st, body := rawPost(t, e.url, PathAuditReceipt, tokCarol, ent); st != http.StatusOK {
			t.Fatalf("receipt %d: %d %s", i, st, body)
		}
	}
	got := e.srv.Receipts()
	if len(got) != 5 || got[0].Seq != 8 || got[4].Seq != 12 {
		t.Fatalf("want newest 5 (8..12), got %d entries first=%v", len(got), got)
	}
}

func TestPromptRateLimitRecoversAfterTheWindow(t *testing.T) {
	e := startR3(t, func(c *ServerConfig) { c.ApproveMax = 2; c.ApproveWindow = 30 * time.Second }, nil)
	post := func() int {
		st, _ := rawPost(t, e.url, PathBiometricApprove, tokCarol, approveReq(10, okSHA))
		return st
	}
	if post() != 200 || post() != 200 {
		t.Fatal("first two prompts must pass")
	}
	if st := post(); st != http.StatusTooManyRequests {
		t.Fatalf("third prompt in the window: %d", st)
	}
	e.setNow(e.now().Add(31 * time.Second))
	if st := post(); st != 200 {
		t.Fatalf("after the window: %d", st)
	}
	if e.prompts.get() != 3 {
		t.Fatalf("prompts=%d want 3", e.prompts.get())
	}
}

func TestClientDoesNotTrustABrokerWithOtherGrantsProof(t *testing.T) {
	e := startR3(t, nil, nil)
	c, err := NewLoopbackClient(e.url, "not-carol-not-dave-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.FetchCAInfo(context.Background()); err == nil || !strings.Contains(err.Error(), ErrServerAuth.Error()) {
		t.Fatalf("want ErrServerAuth, got %v", err)
	}
	good, _ := NewLoopbackClient(e.url, tokCarol)
	if _, err := good.FetchCAInfo(context.Background()); err != nil {
		t.Fatalf("a client holding a real grant must work: %v", err)
	}
}

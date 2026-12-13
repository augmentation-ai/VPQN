// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

type grantEnv struct {
	ca        *cert.CA
	srv       *Server
	url       string
	issuerPub ed25519.PublicKey
	bioPub    ed25519.PublicKey
	now       time.Time
}

const (
	tokAlice = "alice-bearer-token-0123456789"
	tokBob   = "bob-bearer-token-0123456789ab"
)

func startGrantEnv(t *testing.T) *grantEnv {
	t.Helper()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	ca, err := cert.NewCA("grant-test-ca", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	ip, ipriv, _ := ed25519.GenerateKey(rand.Reader)
	bp, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	srv, err := StartLoopback("127.0.0.1:0", ServerConfig{
		Grants: []Grant{
			{
				Name: "alice", Token: tokAlice, CallerNodeID: "node-alice",
				Principals: []string{"operator"}, TargetNodeIDs: []string{"node-target"},
				Scopes: []string{capability.ScopeExecReadonly, capability.ScopeADBLogcat}, MaxTTL: 5 * time.Minute,
			},
			{
				Name: "bob", Token: tokBob, CallerNodeID: "node-bob", MintNodeIDs: []string{"node-bob-2"},
				Principals: []string{"agent:bob"}, TargetNodeIDs: []string{"node-target", "node-other"},
				Scopes: []string{capability.ScopeFSRead, capability.ScopeADBInstall},
			},
		},
		CA: ca, IssuerPriv: ipriv, BioKeyID: "hw-1", BioPriv: bpriv, NowFn: func() time.Time { return now },
		Approver: func(context.Context, BiometricApproveRequest) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return &grantEnv{ca: ca, srv: srv, url: "http://" + srv.Addr(), issuerPub: ip, bioPub: bp, now: now}
}

func (e *grantEnv) client(t *testing.T, tok string) *Client {
	t.Helper()
	c, err := NewLoopbackClient(e.url, tok)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func wantDenied(t *testing.T, label string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), ErrGrantDenied.Error()) {
		t.Fatalf("%s: want grant denial, got %v", label, err)
	}
}

func TestIssueTokenIsBoundToTheCallersGrant(t *testing.T) {
	e := startGrantEnv(t)
	ctx := context.Background()
	alice, bob := e.client(t, tokAlice), e.client(t, tokBob)

	// alice gets exactly what her grant allows, and the token verifies under the issuer key.
	tok, err := alice.IssueToken(ctx, IssueTokenRequest{Principal: "operator", NodeID: "node-alice", TargetNodeID: "node-target", Scopes: []string{capability.ScopeExecReadonly}, TTLSeconds: 120})
	if err != nil {
		t.Fatalf("allowed issue: %v", err)
	}
	if err := tok.Verify(e.issuerPub, e.now.Add(time.Second), "node-alice", "node-target", capability.ScopeExecReadonly); err != nil {
		t.Fatal(err)
	}
	base := IssueTokenRequest{Principal: "operator", NodeID: "node-alice", TargetNodeID: "node-target", Scopes: []string{capability.ScopeExecReadonly}, TTLSeconds: 120}
	cases := []struct {
		name string
		edit func(r *IssueTokenRequest)
	}{
		{"acting as another node (bob's id)", func(r *IssueTokenRequest) { r.NodeID = "node-bob" }},
		{"principal bob owns", func(r *IssueTokenRequest) { r.Principal = "agent:bob" }},
		{"target outside the grant", func(r *IssueTokenRequest) { r.TargetNodeID = "node-other" }},
		{"scope bob owns", func(r *IssueTokenRequest) { r.Scopes = []string{capability.ScopeFSRead} }},
		{"privileged scope", func(r *IssueTokenRequest) { r.Scopes = []string{capability.ScopeExecPrivileged} }},
		{"one allowed scope plus one not", func(r *IssueTokenRequest) {
			r.Scopes = []string{capability.ScopeExecReadonly, capability.ScopeADBInstall}
		}},
		{"empty scopes", func(r *IssueTokenRequest) { r.Scopes = nil }},
		{"ttl above the grant ceiling (5m)", func(r *IssueTokenRequest) { r.TTLSeconds = 600 }},
	}
	for _, c := range cases {
		r := base
		c.edit(&r)
		_, err := alice.IssueToken(ctx, r)
		wantDenied(t, "alice "+c.name, err)
	}
	// bob cannot borrow alice's authority either.
	_, err = bob.IssueToken(ctx, IssueTokenRequest{Principal: "operator", NodeID: "node-alice", TargetNodeID: "node-target", Scopes: []string{capability.ScopeExecReadonly}})
	wantDenied(t, "bob as alice", err)
	if _, err := bob.IssueToken(ctx, IssueTokenRequest{Principal: "agent:bob", NodeID: "node-bob", TargetNodeID: "node-other", Scopes: []string{capability.ScopeFSRead}}); err != nil {
		t.Fatalf("bob's own grant: %v", err)
	}
	// a zero ttl falls back to the grant ceiling (alice: 5m), never above it.
	r := base
	r.TTLSeconds = 0
	t0, err := alice.IssueToken(ctx, r)
	if err != nil || time.Duration(t0.ExpiresAtUnix-t0.IssuedAtUnix)*time.Second != 5*time.Minute {
		t.Fatalf("default ttl must be the grant ceiling: %v ttl=%ds", err, t0.ExpiresAtUnix-t0.IssuedAtUnix)
	}
}

func TestMintCertAndBiometricAreBoundToTheCallersGrant(t *testing.T) {
	e := startGrantEnv(t)
	ctx := context.Background()
	alice, bob := e.client(t, tokAlice), e.client(t, tokBob)

	if _, leaf, err := alice.MintTLSCert(ctx, "node-alice", 5*time.Minute, []string{capability.ScopeExecReadonly}); err != nil {
		t.Fatalf("own cert: %v", err)
	} else if _, err := e.ca.VerifyLeaf(leaf, "node-alice"); err != nil {
		t.Fatal(err)
	}
	_, _, err := alice.MintTLSCert(ctx, "node-bob", 5*time.Minute, []string{capability.ScopeExecReadonly})
	wantDenied(t, "alice minting bob's identity", err)
	_, _, err = alice.MintTLSCert(ctx, "node-target", 5*time.Minute, nil)
	wantDenied(t, "alice minting the target's identity", err)
	_, _, err = alice.MintTLSCert(ctx, "node-alice", 5*time.Minute, []string{capability.ScopeFSRead})
	wantDenied(t, "alice cert scope outside the grant", err)
	_, _, err = alice.MintTLSCert(ctx, "node-alice", 10*time.Minute, []string{capability.ScopeExecReadonly})
	wantDenied(t, "alice cert ttl above her 5m ceiling", err)
	if _, _, err := bob.MintTLSCert(ctx, "node-bob-2", 10*time.Minute, []string{capability.ScopeFSRead}); err != nil {
		t.Fatalf("bob's explicit MintNodeIDs: %v", err)
	}

	bio := func(c *Client, caller, target, scope string) error {
		_, err := c.RequestBiometricStepUp(ctx, BiometricApproveRequest{Scope: scope, CallerNodeID: caller, TargetNodeID: target, TargetSHA256: strings.Repeat("a", 64), TTLSeconds: 30})
		return err
	}
	if err := bio(bob, "node-bob", "node-target", capability.ScopeADBInstall); err != nil {
		t.Fatalf("bob's own approval: %v", err)
	}
	wantDenied(t, "bob approving as alice", bio(bob, "node-alice", "node-target", capability.ScopeADBInstall))
	wantDenied(t, "bob approving outside his targets", bio(bob, "node-bob", "node-nowhere", capability.ScopeADBInstall))
	wantDenied(t, "bob approving a scope he lacks", bio(bob, "node-bob", "node-target", capability.ScopeADBShell))
	wantDenied(t, "alice has no install scope", bio(alice, "node-alice", "node-target", capability.ScopeADBInstall))
}

func TestUnknownBearerAndBadGrantsRefused(t *testing.T) {
	e := startGrantEnv(t)
	const unknownTok = "not-a-granted-bearer-0123456789"
	c := e.client(t, unknownTok)
	// The client now authenticates the broker first; a bearer the broker does not know cannot, so no request is sent.
	if _, err := c.FetchCAInfo(context.Background()); !errors.Is(err, ErrServerAuth) {
		t.Fatalf("unknown bearer: %v", err)
	}
	// A raw request with an unknown bearer is still refused 401 by the server.
	req, _ := http.NewRequest(http.MethodGet, e.url+PathCAInfo, nil)
	req.Header.Set("Authorization", "Bearer "+unknownTok)
	resp, err2 := http.DefaultClient.Do(req)
	if err2 != nil {
		t.Fatal(err2)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("raw unknown bearer status %d", resp.StatusCode)
	}
	ca, _ := cert.NewCA("x", nil)
	good := Grant{Name: "g", Token: "good-grant-token-0123456789", CallerNodeID: "node-a", Scopes: []string{capability.ScopeExecReadonly}}
	for name, grants := range map[string][]Grant{
		"none":               nil,
		"short token":        {{Name: "s", Token: "short", CallerNodeID: "node-a"}},
		"duplicate token":    {good, {Name: "dup", Token: good.Token, CallerNodeID: "node-b"}},
		"bad caller id":      {{Name: "b", Token: "another-grant-token-0123456789", CallerNodeID: "bad id!"}},
		"unknown scope":      {{Name: "u", Token: "another-grant-token-0123456789", CallerNodeID: "node-a", Scopes: []string{"root.everything"}}},
		"bad mint node id":   {{Name: "m", Token: "another-grant-token-0123456789", CallerNodeID: "node-a", MintNodeIDs: []string{"x y"}}},
		"bad target node id": {{Name: "t", Token: "another-grant-token-0123456789", CallerNodeID: "node-a", TargetNodeIDs: []string{""}}},
	} {
		if s, err := StartLoopback("127.0.0.1:0", ServerConfig{Grants: grants, CA: ca}); err == nil || !errors.Is(err, ErrBadGrant) {
			if s != nil {
				_ = s.Close()
			}
			t.Fatalf("%s: want ErrBadGrant got %v", name, err)
		}
	}
	// issuer and biometric signer must be independent keys.
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	if s, err := StartLoopback("127.0.0.1:0", ServerConfig{Grants: []Grant{good}, CA: ca, IssuerPriv: k, BioPriv: k, BioKeyID: "k"}); err == nil {
		_ = s.Close()
		t.Fatal("identical issuer and biometric keys must be refused")
	}
	// the bearer middleware also rejects the wrong HTTP method before any grant lookup.
	req, _ = http.NewRequest(http.MethodGet, e.url+PathIssueToken, nil)
	req.Header.Set("Authorization", "Bearer "+tokAlice)
	resp, err2 = http.DefaultClient.Do(req)
	if err2 != nil {
		t.Fatal(err2)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET on issue-token: %d", resp.StatusCode)
	}
}

func TestFetchVerifiedCAInfoPinsAreIndependentOfTheVault(t *testing.T) {
	e := startGrantEnv(t)
	ctx := context.Background()
	c := e.client(t, tokAlice)
	good := TrustPins{CACertPEM: e.ca.ExportCertPEM(), IssuerPub: e.issuerPub, BioKeyID: "hw-1", BioPub: e.bioPub}
	if _, err := c.FetchVerifiedCAInfo(ctx, good); err != nil {
		t.Fatalf("matching pins: %v", err)
	}
	otherCA, _ := cert.NewCA("other", nil)
	otherKey, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, p := range map[string]TrustPins{
		"missing CA pin":     {IssuerPub: e.issuerPub},
		"missing issuer pin": {CACertPEM: e.ca.ExportCertPEM()},
		"different CA":       {CACertPEM: otherCA.ExportCertPEM(), IssuerPub: e.issuerPub},
		"different issuer":   {CACertPEM: e.ca.ExportCertPEM(), IssuerPub: otherKey},
		"different bio key":  {CACertPEM: e.ca.ExportCertPEM(), IssuerPub: e.issuerPub, BioKeyID: "hw-1", BioPub: otherKey},
		"different bio id":   {CACertPEM: e.ca.ExportCertPEM(), IssuerPub: e.issuerPub, BioKeyID: "hw-2", BioPub: e.bioPub},
		"not a PEM":          {CACertPEM: []byte("junk"), IssuerPub: e.issuerPub},
	} {
		if _, err := c.FetchVerifiedCAInfo(ctx, p); err == nil {
			t.Fatalf("%s must be refused", name)
		}
	}
	if _, err := c.FetchVerifiedCAInfo(ctx, TrustPins{CACertPEM: otherCA.ExportCertPEM(), IssuerPub: e.issuerPub}); !errors.Is(err, ErrTrustMismatch) {
		t.Fatalf("CA swap must be ErrTrustMismatch, got %v", err)
	}
}

// A vault that mints from a CA other than the pinned one cannot get its certificates accepted.
func TestAutoRotatorRejectsCertificatesNotChainingToThePinnedCA(t *testing.T) {
	e := startGrantEnv(t)
	c := e.client(t, tokAlice)
	pinned, err := cert.LoadVerifyCA(e.ca.ExportCertPEM(), func() time.Time { return e.now })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAutoRotator(context.Background(), c, pinned, "node-alice", 5*time.Minute, time.Minute, []string{capability.ScopeExecReadonly}); err != nil {
		t.Fatalf("minted from the pinned CA: %v", err)
	}
	attackerCA, _ := cert.NewCA("attacker", func() time.Time { return e.now })
	wrong, err := cert.LoadVerifyCA(attackerCA.ExportCertPEM(), func() time.Time { return e.now })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAutoRotator(context.Background(), c, wrong, "node-alice", 5*time.Minute, time.Minute, []string{capability.ScopeExecReadonly}); err == nil {
		t.Fatal("certificate from a CA that is not the pinned one must be rejected")
	}
	if _, err := NewAutoRotator(context.Background(), c, nil, "node-alice", 5*time.Minute, time.Minute, nil); err == nil {
		t.Fatal("nil pinned CA must be refused")
	}
}

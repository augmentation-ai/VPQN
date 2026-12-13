// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package capability implements Ed25519-signed least-privilege capability tokens
// for AugShell agents and operators.
package capability

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	ScopeExecReadonly   = "exec.readonly"
	ScopeFSRead         = "fs.read"
	ScopeFSPut          = "fs.put"
	ScopeSvcStatus      = "svc.status"
	ScopeDeployBundle   = "deploy.bundle"
	ScopeADBLogcat      = "adb.logcat"
	ScopeADBDumpsys     = "adb.dumpsys"
	ScopeADBInstall     = "adb.install"
	ScopeADBShell       = "adb.shell"
	ScopeExecPrivileged = "exec.privileged"

	MaxTokenTTL = 15 * time.Minute
)

var (
	knownScopes = map[string]bool{
		ScopeExecReadonly:   false,
		ScopeFSRead:         false,
		ScopeSvcStatus:      false,
		ScopeADBLogcat:      false,
		ScopeADBDumpsys:     false,
		ScopeFSPut:          true,
		ScopeDeployBundle:   true,
		ScopeADBInstall:     true,
		ScopeADBShell:       true,
		ScopeExecPrivileged: true,
	}

	ErrUnknownScope   = errors.New("capability: unknown scope")
	ErrEmptyScopes    = errors.New("capability: at least one scope required")
	ErrTokenExpired   = errors.New("capability: token expired")
	ErrTokenBadTTL    = errors.New("capability: token TTL must be in (0, 15m]")
	ErrBadSignature   = errors.New("capability: invalid Ed25519 signature")
	ErrScopeDenied    = errors.New("capability: required scope not granted")
	ErrTargetMismatch = errors.New("capability: token target node mismatch")
	ErrNodeMismatch   = errors.New("capability: token caller node mismatch")
)

// IsValidScope reports whether scope is in the explicit AugShell allowlist.
func IsValidScope(scope string) bool {
	_, ok := knownScopes[scope]
	return ok
}

// RequiresBiometric reports whether executing scope requires a 60s biometric step-up assertion.
func RequiresBiometric(scope string) bool {
	req, ok := knownScopes[scope]
	if !ok {
		return true // Fail closed on unknown scope.
	}
	return req
}

// Token is an Ed25519-signed least-privilege capability token.
type Token struct {
	TokenID       string   `json:"token_id"`
	Principal     string   `json:"principal"`
	NodeID        string   `json:"node_id"`
	TargetNodeID  string   `json:"target_node_id"`
	Scopes        []string `json:"scopes"`
	IssuedAtUnix  int64    `json:"issued_at_unix"`
	ExpiresAtUnix int64    `json:"expires_at_unix"`
	NonceHex      string   `json:"nonce_hex"`
	SignatureHex  string   `json:"signature_hex"`
}

// Mint signs a new capability token using issuerPriv.
func Mint(issuerPriv ed25519.PrivateKey, principal, nodeID, targetNodeID string, scopes []string, now time.Time, ttl time.Duration) (Token, error) {
	if len(issuerPriv) != ed25519.PrivateKeySize {
		return Token{}, errors.New("capability: invalid issuer private key")
	}
	if strings.TrimSpace(principal) == "" || strings.TrimSpace(nodeID) == "" || strings.TrimSpace(targetNodeID) == "" {
		return Token{}, errors.New("capability: principal, node_id, and target_node_id are required")
	}
	if ttl <= 0 || ttl > MaxTokenTTL {
		return Token{}, fmt.Errorf("%w: got %v", ErrTokenBadTTL, ttl)
	}
	if len(scopes) == 0 {
		return Token{}, ErrEmptyScopes
	}
	uniq := make(map[string]struct{}, len(scopes))
	clean := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if !IsValidScope(s) {
			return Token{}, fmt.Errorf("%w: %q", ErrUnknownScope, s)
		}
		if _, dup := uniq[s]; !dup {
			uniq[s] = struct{}{}
			clean = append(clean, s)
		}
	}
	sort.Strings(clean)
	var idBuf [8]byte
	var nonceBuf [16]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return Token{}, err
	}
	if _, err := rand.Read(nonceBuf[:]); err != nil {
		return Token{}, err
	}
	iat := now.UTC().Unix()
	exp := now.UTC().Add(ttl).Unix()
	tok := Token{
		TokenID:       "cap-" + hex.EncodeToString(idBuf[:]),
		Principal:     principal,
		NodeID:        nodeID,
		TargetNodeID:  targetNodeID,
		Scopes:        clean,
		IssuedAtUnix:  iat,
		ExpiresAtUnix: exp,
		NonceHex:      hex.EncodeToString(nonceBuf[:]),
	}
	sig := ed25519.Sign(issuerPriv, tok.canonicalBytes())
	tok.SignatureHex = hex.EncodeToString(sig)
	return tok, nil
}

// Verify checks signature, TTL bounds, expiry, node bindings, and requiredScope membership.
func (t Token) Verify(issuerPub ed25519.PublicKey, now time.Time, callerNodeID, targetNodeID, requiredScope string) error {
	if len(issuerPub) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	if !IsValidScope(requiredScope) {
		return fmt.Errorf("%w: %q", ErrUnknownScope, requiredScope)
	}
	if len(t.Scopes) == 0 {
		return ErrEmptyScopes
	}
	for _, s := range t.Scopes {
		if !IsValidScope(s) {
			return fmt.Errorf("%w: %q", ErrUnknownScope, s)
		}
	}
	if t.ExpiresAtUnix <= t.IssuedAtUnix || time.Duration(t.ExpiresAtUnix-t.IssuedAtUnix)*time.Second > MaxTokenTTL {
		return ErrTokenBadTTL
	}
	nowUnix := now.UTC().Unix()
	if nowUnix > t.ExpiresAtUnix || nowUnix < t.IssuedAtUnix-30 {
		return ErrTokenExpired
	}
	if callerNodeID != "" && t.NodeID != callerNodeID {
		return fmt.Errorf("%w: token=%q peer=%q", ErrNodeMismatch, t.NodeID, callerNodeID)
	}
	if targetNodeID != "" && t.TargetNodeID != targetNodeID {
		return fmt.Errorf("%w: token=%q target=%q", ErrTargetMismatch, t.TargetNodeID, targetNodeID)
	}
	sig, err := hex.DecodeString(t.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	if !ed25519.Verify(issuerPub, t.canonicalBytes(), sig) {
		return ErrBadSignature
	}
	for _, s := range t.Scopes {
		if s == requiredScope {
			return nil
		}
	}
	return fmt.Errorf("%w: need %q", ErrScopeDenied, requiredScope)
}

func (t Token) canonicalBytes() []byte {
	var b strings.Builder
	write := func(s string) {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
		b.WriteByte(';')
	}
	write("augshell-cap-v1")
	write(t.TokenID)
	write(t.Principal)
	write(t.NodeID)
	write(t.TargetNodeID)
	write(strings.Join(t.Scopes, ","))
	write(strconv.FormatInt(t.IssuedAtUnix, 10))
	write(strconv.FormatInt(t.ExpiresAtUnix, 10))
	write(t.NonceHex)
	return []byte(b.String())
}

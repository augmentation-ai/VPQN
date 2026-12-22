// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package biometric implements hardware biometric step-up assertions (Android Keystore /
// WebAuthn / Ed25519) bound strictly to normalized command or APK/bundle SHA-256 hash,
// a <= 60s TTL, and a concurrency-safe single-use replay protection cache.
package biometric

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

const MaxBiometricTTL = 60 * time.Second

var (
	ErrTTLTooLong     = errors.New("biometric: TTL exceeds 60s hard maximum")
	ErrExpired        = errors.New("biometric: assertion expired")
	ErrHashMismatch   = errors.New("biometric: target SHA-256 hash mismatch")
	ErrReplayDetected = errors.New("biometric: single-use nonce replay detected")
	ErrBadSignature   = errors.New("biometric: invalid hardware Ed25519 signature")
	ErrScopeMismatch  = errors.New("biometric: assertion scope mismatch")
	ErrTargetMismatch = errors.New("biometric: assertion target node mismatch")
	ErrInvalidHash    = errors.New("biometric: target hash must be 64-hex SHA-256")
)

// NormalizeCommand produces a canonical length-prefixed UTF-8 representation of argv
// and returns its lowercase 64-hex SHA-256 digest.
func NormalizeCommand(argv []string) (string, error) {
	if len(argv) == 0 {
		return "", errors.New("biometric: empty command argv")
	}
	h := sha256.New()
	h.Write([]byte("augshell-cmd-v1:"))
	for _, arg := range argv {
		clean := strings.TrimSpace(arg)
		if clean == "" {
			return "", errors.New("biometric: blank command argument")
		}
		for i := 0; i < len(clean); i++ {
			if clean[i] < 0x20 || clean[i] == 0x7f {
				return "", errors.New("biometric: control character in command argument")
			}
		}
		h.Write([]byte(strconv.Itoa(len(clean))))
		h.Write([]byte{':'})
		h.Write([]byte(clean))
		h.Write([]byte{';'})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashPayload returns the lowercase 64-hex SHA-256 digest of an APK or bundle payload.
func HashPayload(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isHexLower(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isHex64(s string) bool {
	return isHexLower(s, 64)
}

// Assertion is a single-use hardware-signed biometric approval bound to an exact SHA-256 hash.
type Assertion struct {
	KeyID         string `json:"key_id"`
	Scope         string `json:"scope"`
	CallerNodeID  string `json:"caller_node_id"`
	TargetNodeID  string `json:"target_node_id"`
	TargetSHA256  string `json:"target_sha256"`
	IssuedAtUnix  int64  `json:"issued_at_unix"`
	ExpiresAtUnix int64  `json:"expires_at_unix"`
	NonceHex      string `json:"nonce_hex"`
	SignatureHex  string `json:"signature_hex"`
}

// Sign mints a new hardware biometric assertion with TTL strictly in (0, 60s].
func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func Sign(hwPriv ed25519.PrivateKey, keyID, scope, callerNodeID, targetNodeID, targetSHA256 string, now time.Time, ttl time.Duration) (Assertion, error) {
	if len(hwPriv) != ed25519.PrivateKeySize {
		return Assertion{}, ErrBadSignature
	}
	if keyID == "" || strings.TrimSpace(keyID) != keyID ||
		callerNodeID == "" || strings.TrimSpace(callerNodeID) != callerNodeID ||
		targetNodeID == "" || strings.TrimSpace(targetNodeID) != targetNodeID {
		return Assertion{}, errors.New("biometric: key_id, caller_node_id, and target_node_id are required without outer whitespace")
	}
	if hasControlChar(keyID) || hasControlChar(callerNodeID) || hasControlChar(targetNodeID) {
		return Assertion{}, errors.New("biometric: control character in assertion identity field")
	}
	if !capability.IsValidScope(scope) {
		return Assertion{}, fmt.Errorf("%w: %q", ErrScopeMismatch, scope)
	}
	if !isHex64(targetSHA256) {
		return Assertion{}, ErrInvalidHash
	}
	if ttl <= 0 || ttl > MaxBiometricTTL {
		return Assertion{}, fmt.Errorf("%w: got %v", ErrTTLTooLong, ttl)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Assertion{}, err
	}
	a := Assertion{
		KeyID:         keyID,
		Scope:         scope,
		CallerNodeID:  callerNodeID,
		TargetNodeID:  targetNodeID,
		TargetSHA256:  targetSHA256,
		IssuedAtUnix:  now.UTC().Unix(),
		ExpiresAtUnix: now.UTC().Add(ttl).Unix(),
		NonceHex:      hex.EncodeToString(nonce[:]),
	}
	a.SignatureHex = hex.EncodeToString(ed25519.Sign(hwPriv, a.canonicalBytes()))
	return a, nil
}

func (a Assertion) canonicalBytes() []byte {
	var b strings.Builder
	w := func(s string) {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
		b.WriteByte(';')
	}
	w("augshell-bio-v1")
	w(a.KeyID)
	w(a.Scope)
	w(a.CallerNodeID)
	w(a.TargetNodeID)
	w(a.TargetSHA256)
	w(strconv.FormatInt(a.IssuedAtUnix, 10))
	w(strconv.FormatInt(a.ExpiresAtUnix, 10))
	w(a.NonceHex)
	return []byte(b.String())
}

// Verifier validates biometric assertions against trusted hardware keys and prevents nonce replay.
type Verifier struct {
	mu    sync.Mutex
	nowFn func() time.Time
	keys  map[string]ed25519.PublicKey
	used  map[string]int64
}

// NewVerifier creates a Verifier with trusted hardware public keys (map[keyID]ed25519.PublicKey).
func NewVerifier(keys map[string]ed25519.PublicKey, nowFn func() time.Time) *Verifier {
	if nowFn == nil {
		nowFn = time.Now
	}
	cp := make(map[string]ed25519.PublicKey, len(keys))
	for k, v := range keys {
		if strings.TrimSpace(k) == "" || hasControlChar(k) || len(v) != ed25519.PublicKeySize {
			continue
		}
		cp[k] = append(ed25519.PublicKey(nil), v...)
	}
	return &Verifier{
		nowFn: nowFn,
		keys:  cp,
		used:  make(map[string]int64),
	}
}

// Verify checks signature, 60s TTL ceiling, expiry, scope, node bindings, exact hash, and consumes nonce.
func (v *Verifier) Verify(a Assertion, expectedScope, expectedCaller, expectedTarget, expectedSHA256 string) error {
	if v == nil || v.nowFn == nil {
		return ErrBadSignature
	}
	if a.KeyID == "" || strings.TrimSpace(a.KeyID) != a.KeyID ||
		a.CallerNodeID == "" || strings.TrimSpace(a.CallerNodeID) != a.CallerNodeID ||
		a.TargetNodeID == "" || strings.TrimSpace(a.TargetNodeID) != a.TargetNodeID {
		return ErrBadSignature
	}
	if hasControlChar(a.KeyID) || hasControlChar(a.CallerNodeID) || hasControlChar(a.TargetNodeID) {
		return ErrBadSignature
	}
	if !isHex64(expectedSHA256) || !isHex64(a.TargetSHA256) {
		return ErrInvalidHash
	}
	if !capability.IsValidScope(expectedScope) || !capability.IsValidScope(a.Scope) || a.Scope != expectedScope {
		return fmt.Errorf("%w: got %q want %q", ErrScopeMismatch, a.Scope, expectedScope)
	}
	if a.CallerNodeID != expectedCaller || a.TargetNodeID != expectedTarget {
		return fmt.Errorf("%w: got %s->%s want %s->%s", ErrTargetMismatch, a.CallerNodeID, a.TargetNodeID, expectedCaller, expectedTarget)
	}
	if a.TargetSHA256 != expectedSHA256 {
		return fmt.Errorf("%w: got %s want %s", ErrHashMismatch, a.TargetSHA256[:12], expectedSHA256[:12])
	}
	if a.IssuedAtUnix <= 0 || a.ExpiresAtUnix <= a.IssuedAtUnix {
		return fmt.Errorf("%w: invalid timestamp range", ErrTTLTooLong)
	}
	// Overflow-free TTL check in seconds (avoids int64/time.Duration wrap-around).
	if uint64(a.ExpiresAtUnix)-uint64(a.IssuedAtUnix) > uint64(MaxBiometricTTL/time.Second) {
		return fmt.Errorf("%w: lifetime exceeds %v", ErrTTLTooLong, MaxBiometricTTL)
	}
	nowUnix := v.nowFn().UTC().Unix()
	if nowUnix > a.ExpiresAtUnix || (a.IssuedAtUnix > 5 && nowUnix < a.IssuedAtUnix-5) {
		return ErrExpired
	}
	if !isHexLower(a.NonceHex, 32) {
		return ErrReplayDetected
	}
	if !isHexLower(a.SignatureHex, ed25519.SignatureSize*2) {
		return ErrBadSignature
	}
	sig, err := hex.DecodeString(a.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	pub, ok := v.keys[a.KeyID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, a.canonicalBytes(), sig) {
		return ErrBadSignature
	}
	// Prune expired nonces (overflow-safe) and reject any replay.
	for n, exp := range v.used {
		if exp < math.MaxInt64-60 && nowUnix > exp+60 {
			delete(v.used, n)
		}
	}
	if _, replayed := v.used[a.NonceHex]; replayed {
		return ErrReplayDetected
	}
	if v.used == nil {
		v.used = make(map[string]int64)
	}
	v.used[a.NonceHex] = a.ExpiresAtUnix
	return nil
}

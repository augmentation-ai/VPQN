// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package cert implements the AugShell ephemeral X.509 certificate authority,
// enforcing 5-15 minute TTLs, 30s clock-skew bounds, serial revocation,
// VPQN/AugNet node SPIFFE URI identity binding, and concurrency-safe rotation.
package cert

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	MinTTL          = 5 * time.Minute
	MaxTTL          = 15 * time.Minute
	MaxClockSkew    = 30 * time.Second
	DefaultRenewBy  = 2 * time.Minute
	NodeURIScheme   = "spiffe"
	NodeURIHost     = "vpqn.local"
	NodeURIPathPref = "/node/"
)

var (
	ErrInvalidNodeID = errors.New("cert: invalid node id")
	ErrTTLOutOfRange = errors.New("cert: ephemeral TTL must be within [5m, 15m]")
	ErrCertExpired   = errors.New("cert: certificate expired")
	ErrCertNotYet    = errors.New("cert: certificate not yet valid (clock skew exceeded)")
	ErrCertRevoked   = errors.New("cert: certificate serial revoked")
	ErrCertUntrusted = errors.New("cert: certificate not signed by trusted CA")
	ErrMissingNodeID = errors.New("cert: certificate missing spiffe://vpqn.local/node/<id> SAN")
	nodeIDPattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
)

// ValidateNodeID checks that nodeID is safe and canonical.
func ValidateNodeID(nodeID string) error {
	if !nodeIDPattern.MatchString(nodeID) {
		return fmt.Errorf("%w: %q", ErrInvalidNodeID, nodeID)
	}
	return nil
}

// NodeURI builds the canonical SPIFFE URI bound to a VPQN/AugNet node identity.
func NodeURI(nodeID string) (*url.URL, error) {
	if err := ValidateNodeID(nodeID); err != nil {
		return nil, err
	}
	return &url.URL{
		Scheme: NodeURIScheme,
		Host:   NodeURIHost,
		Path:   NodeURIPathPref + nodeID,
	}, nil
}

// ExtractNodeID extracts the single canonical VPQN/AugNet node identity from a leaf certificate.
// Multiple spiffe://vpqn.local/node/ SAN URIs are refused as ambiguous.
func ExtractNodeID(leaf *x509.Certificate) (string, error) {
	if leaf == nil {
		return "", ErrMissingNodeID
	}
	var found string
	for _, u := range leaf.URIs {
		if u == nil {
			continue
		}
		if u.Scheme == NodeURIScheme && u.Host == NodeURIHost && strings.HasPrefix(u.Path, NodeURIPathPref) {
			if u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
				return "", fmt.Errorf("%w: impure node SAN URI", ErrMissingNodeID)
			}
			id := strings.TrimPrefix(u.Path, NodeURIPathPref)
			if err := ValidateNodeID(id); err != nil {
				return "", fmt.Errorf("%w: invalid SAN node id", ErrMissingNodeID)
			}
			if found != "" {
				return "", fmt.Errorf("%w: ambiguous multiple node SANs", ErrMissingNodeID)
			}
			found = id
		}
	}
	if found == "" {
		return "", ErrMissingNodeID
	}
	return found, nil
}

// CA is an ephemeral Ed25519 certificate authority (modeling augvaultd/coordinator CA).
type CA struct {
	mu      sync.RWMutex
	nowFn   func() time.Time
	root    *x509.Certificate
	rootKey ed25519.PrivateKey
	pool    *x509.CertPool
	revoked map[string]time.Time
}

// NewCA creates a new Ed25519 coordinator CA using optional clock injection (nil => time.Now).
func NewCA(commonName string, nowFn func() time.Time) (*CA, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	if strings.TrimSpace(commonName) == "" {
		commonName = "augshell-coordinator-ca"
	}
	for i := 0; i < len(commonName); i++ {
		if commonName[i] < 0x20 || commonName[i] == 0x7f {
			return nil, errors.New("cert: control character in CA common name")
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := nowFn().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"AugShell"}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return &CA{
		nowFn:   nowFn,
		root:    parsed,
		rootKey: priv,
		pool:    pool,
		revoked: make(map[string]time.Time),
	}, nil
}

// RootCert returns the CA root certificate.
func (c *CA) RootCert() *x509.Certificate {
	if c == nil {
		return nil
	}
	return c.root
}

// Pool returns an x509.CertPool containing this CA root.
func (c *CA) Pool() *x509.CertPool {
	if c == nil {
		return nil
	}
	return c.pool
}

// Now returns the CA's current UTC timestamp.
func (c *CA) Now() time.Time {
	if c == nil || c.nowFn == nil {
		return time.Now().UTC()
	}
	return c.nowFn().UTC()
}

func validateMintScopes(scopes []string) error {
	seen := make(map[string]struct{}, len(scopes))
	for _, sc := range scopes {
		if sc == "" || strings.TrimSpace(sc) != sc {
			return errors.New("cert: scope must not be empty or have outer whitespace")
		}
		if len(sc) > 128 {
			return errors.New("cert: scope exceeds 128 byte limit")
		}
		for i := 0; i < len(sc); i++ {
			if sc[i] < 0x20 || sc[i] == 0x7f {
				return errors.New("cert: control character in scope")
			}
		}
		if _, dup := seen[sc]; dup {
			return fmt.Errorf("cert: duplicate scope %q", sc)
		}
		seen[sc] = struct{}{}
	}
	return nil
}

// Mint issues a short-lived Ed25519 TLS certificate for nodeID with TTL strictly in [5m, 15m].
func (c *CA) Mint(nodeID string, ttl time.Duration, scopes []string) (tls.Certificate, *x509.Certificate, error) {
	if c == nil || len(c.rootKey) != ed25519.PrivateKeySize || c.root == nil {
		return tls.Certificate{}, nil, errors.New("cert: verify-only CA cannot mint certificates")
	}
	if ttl < MinTTL || ttl > MaxTTL {
		return tls.Certificate{}, nil, fmt.Errorf("%w: got %v", ErrTTLOutOfRange, ttl)
	}
	nodeURI, err := NodeURI(nodeID)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := c.Now()
	if err := validateMintScopes(scopes); err != nil {
		return tls.Certificate{}, nil, err
	}
	uris := []*url.URL{nodeURI}
	for _, sc := range scopes {
		uris = append(uris, &url.URL{Scheme: "augshell-scope", Path: sc})
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: nodeID, Organization: []string{"AugShell"}},
		NotBefore:             now,
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		URIs:                  uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.root, pub, c.rootKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der, c.root.Raw},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
	return tlsCert, leaf, nil
}

// Revoke marks a certificate serial revoked immediately.
func (c *CA) Revoke(serial *big.Int) {
	if c == nil || serial == nil {
		return
	}
	c.mu.Lock()
	if c.revoked == nil {
		c.revoked = make(map[string]time.Time)
	}
	if c.nowFn == nil {
		c.revoked[serial.Text(16)] = time.Now().UTC()
	} else {
		c.revoked[serial.Text(16)] = c.nowFn().UTC()
	}
	c.mu.Unlock()
}

// IsRevoked reports whether a serial has been revoked.
func (c *CA) IsRevoked(serial *big.Int) bool {
	if c == nil || serial == nil {
		return true
	}
	c.mu.RLock()
	_, ok := c.revoked[serial.Text(16)]
	c.mu.RUnlock()
	return ok
}

// VerifyLeaf validates signature chain, TTL ceiling, clock-skew bounds, expiry, revocation, and node SAN.
func (c *CA) VerifyLeaf(leaf *x509.Certificate, expectedNodeID string) (string, error) {
	if c == nil || c.pool == nil || leaf == nil {
		return "", ErrCertUntrusted
	}
	if leaf.IsCA {
		return "", fmt.Errorf("%w: CA certificate cannot be used as peer leaf", ErrCertUntrusted)
	}
	if c.IsRevoked(leaf.SerialNumber) {
		return "", ErrCertRevoked
	}
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	if life < MinTTL || life > MaxTTL {
		return "", fmt.Errorf("%w: cert lifetime %v", ErrTTLOutOfRange, life)
	}
	now := c.Now()
	if now.Before(leaf.NotBefore.Add(-MaxClockSkew)) {
		return "", fmt.Errorf("%w: now=%s notBefore=%s", ErrCertNotYet, now.Format(time.RFC3339), leaf.NotBefore.Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter.Add(MaxClockSkew)) {
		return "", fmt.Errorf("%w: now=%s notAfter=%s", ErrCertExpired, now.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339))
	}
	// Verify cryptographic signature against CA root using a timestamp clamped inside [NotBefore, NotAfter]
	// after our explicit MaxClockSkew check above.
	verifyTime := now
	if verifyTime.Before(leaf.NotBefore) {
		verifyTime = leaf.NotBefore
	}
	if verifyTime.After(leaf.NotAfter) {
		verifyTime = leaf.NotAfter
	}
	opts := x509.VerifyOptions{
		Roots:       c.pool,
		CurrentTime: verifyTime,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	if _, err := leaf.Verify(opts); err != nil {
		return "", fmt.Errorf("%w: %v", ErrCertUntrusted, err)
	}
	nodeID, err := ExtractNodeID(leaf)
	if err != nil {
		return "", err
	}
	if expectedNodeID != "" && nodeID != expectedNodeID {
		return "", fmt.Errorf("cert: peer node mismatch: got %q want %q", nodeID, expectedNodeID)
	}
	return nodeID, nil
}

// CertProvider supplies an active client/server mTLS certificate (e.g. local AutoRotator,
// vault AutoRotator, or verified static leaf pair).
type CertProvider interface {
	GetCertificate() (*tls.Certificate, error)
}

// ExportCertPEM returns the PEM-encoded CA certificate.
func (c *CA) ExportCertPEM() []byte {
	if c == nil || c.root == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.root.Raw})
}

const maxCertPEMBytes = 1 << 20

// LoadVerifyCA parses a PEM-encoded CA root certificate into a verify-only CA
// (without the CA signing private key).
func LoadVerifyCA(caCertPEM []byte, nowFn func() time.Time) (*CA, error) {
	if len(caCertPEM) > maxCertPEMBytes {
		return nil, errors.New("cert: CA certificate PEM exceeds size limit")
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	block, rest := pem.Decode(caCertPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("cert: invalid CA certificate PEM")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if !root.IsCA {
		return nil, errors.New("cert: certificate is not a CA")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &CA{
		nowFn:   nowFn,
		root:    root,
		pool:    pool,
		revoked: make(map[string]time.Time),
	}, nil
}

// StaticCertProvider serves a pre-verified leaf certificate and private key.
type StaticCertProvider struct {
	cert tls.Certificate
}

// NewStaticCertProvider loads and verifies a PEM leaf certificate + private key against verifyCA.
func NewStaticCertProvider(certPEM, keyPEM []byte, verifyCA *CA, expectedNodeID string) (*StaticCertProvider, error) {
	if verifyCA == nil {
		return nil, errors.New("cert: verify CA required")
	}
	if expectedNodeID != "" {
		if err := ValidateNodeID(expectedNodeID); err != nil {
			return nil, err
		}
	}
	if len(certPEM) > maxCertPEMBytes || len(keyPEM) > maxCertPEMBytes {
		return nil, errors.New("cert: static PEM exceeds size limit")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	if len(pair.Certificate) == 0 {
		return nil, ErrCertUntrusted
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if _, err := verifyCA.VerifyLeaf(leaf, expectedNodeID); err != nil {
		return nil, err
	}
	pair.Leaf = leaf
	return &StaticCertProvider{cert: pair}, nil
}

// GetCertificate returns the pre-loaded verified leaf certificate.
func (s *StaticCertProvider) GetCertificate() (*tls.Certificate, error) {
	if s == nil {
		return nil, ErrCertUntrusted
	}
	c := s.cert
	return &c, nil
}

// AutoRotator caches an ephemeral certificate and rotates it automatically before expiry.
type AutoRotator struct {
	mu        sync.RWMutex
	ca        *CA
	nodeID    string
	ttl       time.Duration
	renewLead time.Duration
	scopes    []string
	current   tls.Certificate
	leaf      *x509.Certificate
	rotations int
}

// NewAutoRotator initializes an AutoRotator and immediately mints the first ephemeral cert.
func NewAutoRotator(ca *CA, nodeID string, ttl, renewLead time.Duration, scopes []string) (*AutoRotator, error) {
	if ca == nil {
		return nil, errors.New("cert: nil CA")
	}
	if err := ValidateNodeID(nodeID); err != nil {
		return nil, err
	}
	if ttl < MinTTL || ttl > MaxTTL {
		return nil, fmt.Errorf("%w: got %v", ErrTTLOutOfRange, ttl)
	}
	if renewLead <= 0 || renewLead >= ttl {
		renewLead = DefaultRenewBy
		if renewLead >= ttl {
			renewLead = ttl / 3
		}
	}
	r := &AutoRotator{
		ca:        ca,
		nodeID:    nodeID,
		ttl:       ttl,
		renewLead: renewLead,
		scopes:    append([]string(nil), scopes...),
	}
	if err := r.rotateLocked(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *AutoRotator) rotateLocked() error {
	if r == nil || r.ca == nil {
		return errors.New("cert: rotator not initialized")
	}
	tc, leaf, err := r.ca.Mint(r.nodeID, r.ttl, r.scopes)
	if err != nil {
		return err
	}
	r.current = tc
	r.leaf = leaf
	r.rotations++
	return nil
}

// GetCertificate returns a valid certificate, auto-rotating if within renewLead of expiry or revoked.
func (r *AutoRotator) GetCertificate() (*tls.Certificate, error) {
	if r == nil || r.ca == nil {
		return nil, ErrCertUntrusted
	}
	now := r.ca.Now()
	r.mu.RLock()
	needRotate := r.leaf == nil || now.After(r.leaf.NotAfter.Add(-r.renewLead)) || r.ca.IsRevoked(r.leaf.SerialNumber)
	if !needRotate {
		c := r.current
		r.mu.RUnlock()
		return &c, nil
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	now = r.ca.Now()
	if r.leaf == nil || now.After(r.leaf.NotAfter.Add(-r.renewLead)) || r.ca.IsRevoked(r.leaf.SerialNumber) {
		if err := r.rotateLocked(); err != nil {
			return nil, err
		}
	}
	c := r.current
	return &c, nil
}

// Rotations returns the total number of certificates minted by this rotator.
func (r *AutoRotator) Rotations() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.rotations
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	s, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if s.Sign() <= 0 {
		s.SetInt64(1)
	}
	return s, nil
}

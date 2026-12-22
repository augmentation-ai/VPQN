// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package vault implements the local augvaultd / Hardware Keystore / WebAuthn broker
// protocol for AugShell over AF_UNIX sockets (0600, symlink-refusing) or strict
// loopback HTTP (127.0.0.1 / ::1 only):
//   - POST /v1/augshell/mint-cert         (mints 5-15m ephemeral X.509 cert)
//   - POST /v1/augshell/biometric-approve (issues <=60s command/APK-bound assertion)
//   - POST /v1/augshell/audit-receipt     (ingests chained SHA-256 audit receipts)
package vault

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/netaddr"
)

const (
	MaxBodyBytes = 1 * 1024 * 1024

	PathMintCert         = "/v1/augshell/mint-cert"
	PathBiometricApprove = "/v1/augshell/biometric-approve"
	PathAuditReceipt     = "/v1/augshell/audit-receipt"
	PathCAInfo           = "/v1/augshell/ca-info"
	PathIssueToken       = "/v1/augshell/issue-token"
	PathHello            = "/v1/augshell/hello"

	// DefaultMaxReceipts bounds the in-memory audit receipts the broker keeps (oldest dropped first).
	DefaultMaxReceipts = 10000
	// DefaultApproveMax prompts per grant per DefaultApproveWindow (a prompt is a real phone fingerprint request).
	DefaultApproveMax    = 6
	DefaultApproveWindow = time.Minute
)

var (
	ErrUnauthorized     = errors.New("vault: unauthorized bearer token")
	ErrNonLoopback      = errors.New("vault: non-loopback HTTP endpoint refused")
	ErrSymlinkRefused   = errors.New("vault: symlink socket path refused")
	ErrBiometricDenied  = errors.New("vault: biometric step-up denied by hardware approver")
	ErrResponseTooLarge = errors.New("vault: response exceeds max size")
	ErrServerAuth       = errors.New("vault: broker did not prove it knows the bearer secret; no credential was sent")
	ErrPeerUntrusted    = errors.New("vault: the broker process is not the current user or root; no credential was sent")
	ErrHTTPSUnsupported = errors.New("vault: https is not supported by the broker client (supported: AF_UNIX, and plain http on 127.0.0.1/::1 with the connection-bound hello)")
	ErrSocketLocation   = errors.New("vault: socket or its directory is not owned by the current user or root, or is group/world writable")
	ErrApprovalBusy     = errors.New("vault: a biometric prompt for this grant is already pending or the prompt rate limit is reached")
)

// MintCertRequest asks the vault/coordinator to mint a short-lived X.509 cert.
type MintCertRequest struct {
	NodeID     string   `json:"node_id"`
	TTLSeconds int      `json:"ttl_seconds"`
	Scopes     []string `json:"scopes,omitempty"`
}

// MintCertResponse returns PEM-encoded ephemeral certificate and PKCS8 private key.
type MintCertResponse struct {
	NodeID       string `json:"node_id"`
	SerialHex    string `json:"serial_hex"`
	NotAfterUnix int64  `json:"not_after_unix"`
	CertPEM      string `json:"cert_pem"`
	KeyPEM       string `json:"key_pem"`
}

// BiometricApproveRequest asks the hardware keystore / WebAuthn approver for
// a 60-second single-use assertion bound to an exact command or payload SHA-256.
type BiometricApproveRequest struct {
	Scope        string `json:"scope"`
	CallerNodeID string `json:"caller_node_id"`
	TargetNodeID string `json:"target_node_id"`
	TargetSHA256 string `json:"target_sha256"`
	TTLSeconds   int    `json:"ttl_seconds"`
	Reason       string `json:"reason,omitempty"`
}

// BiometricApproveResponse wraps the signed hardware biometric assertion.
type BiometricApproveResponse struct {
	Assertion biometric.Assertion `json:"assertion"`
}

// CAInfoResponse publishes the pinned CA certificate PEM and Ed25519 public keys
// needed by nodes and operators to boot against augvaultd fail-closed.
type CAInfoResponse struct {
	CACertPEM    string `json:"ca_cert_pem"`
	IssuerPubHex string `json:"issuer_pub_hex,omitempty"`
	BioKeyID     string `json:"bio_key_id,omitempty"`
	BioPubHex    string `json:"bio_pub_hex,omitempty"`
}

// IssueTokenRequest asks the vault/coordinator to sign an ephemeral capability token.
type IssueTokenRequest struct {
	Principal    string   `json:"principal"`
	NodeID       string   `json:"node_id"`
	TargetNodeID string   `json:"target_node_id"`
	Scopes       []string `json:"scopes"`
	TTLSeconds   int      `json:"ttl_seconds"`
}

// IssueTokenResponse returns the signed least-privilege capability token.
type IssueTokenResponse struct {
	Token capability.Token `json:"token"`
}

// AuditReceiptResponse acknowledges receipt ingestion.
type AuditReceiptResponse struct {
	Accepted bool   `json:"accepted"`
	Count    int    `json:"count"`
	Hash     string `json:"hash"`
}

// ApproverFunc simulates or connects to Hardware Keystore / WebAuthn 1-tap approval.
// Returning false or an error denies the step-up fail-closed.
type ApproverFunc func(ctx context.Context, req BiometricApproveRequest) (bool, error)

// ServerConfig configures a local augvaultd-compatible broker server.
type ServerConfig struct {
	// Grants binds each bearer token to ONE caller identity and the exact certificates, tokens and biometric
	// approvals that caller may obtain. There is no all-powerful shared token.
	Grants     []Grant
	CA         *cert.CA
	IssuerPriv ed25519.PrivateKey
	IssuerPub  ed25519.PublicKey
	BioKeyID   string
	BioPriv    ed25519.PrivateKey
	Approver   ApproverFunc
	NowFn      func() time.Time

	// MaxReceipts caps retained audit receipts (0 = DefaultMaxReceipts); the oldest are dropped first.
	MaxReceipts int
	// ApproveMax / ApproveWindow limit biometric prompts per grant (0 = defaults).
	ApproveMax    int
	ApproveWindow time.Duration
}

// Grant is the per-caller authority behind one bearer token. A request is refused unless it names the grant's own
// caller identity and stays inside the listed nodes, principals, targets, scopes and TTL ceiling.
type Grant struct {
	Name          string        // label for receipts and errors; never the secret
	Token         string        // bearer secret, at least 16 bytes, unique across grants
	CallerNodeID  string        // the only node ID this bearer may act as (issue-token node_id, biometric caller)
	MintNodeIDs   []string      // node IDs it may mint certificates for (empty means only CallerNodeID)
	Principals    []string      // principals it may put in an issued capability token (empty means none)
	TargetNodeIDs []string      // peers it may be issued tokens or approvals for (empty means none)
	Scopes        []string      // scope ceiling for certificates, tokens and approvals (empty means none)
	MaxTTL        time.Duration // 0 means capability.MaxTokenTTL
}

var (
	ErrGrantDenied = errors.New("vault: request outside the caller's grant")
	ErrBadGrant    = errors.New("vault: invalid grant")
)

func inList(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (g *Grant) maxTTL() time.Duration {
	if g == nil || g.MaxTTL <= 0 || g.MaxTTL > capability.MaxTokenTTL {
		return capability.MaxTokenTTL
	}
	return g.MaxTTL
}

func (g *Grant) allowsScopes(scopes []string) bool {
	if g == nil {
		return false
	}
	for _, sc := range scopes {
		if !inList(g.Scopes, sc) {
			return false
		}
	}
	return true
}

func validateGrants(grants []Grant) error {
	if len(grants) == 0 {
		return fmt.Errorf("%w: at least one grant is required", ErrBadGrant)
	}
	if len(grants) > MaxGrants {
		return fmt.Errorf("%w: at most %d grants (the hello answer must stay small)", ErrBadGrant, MaxGrants)
	}
	seen := map[string]bool{}
	for i := range grants {
		g := &grants[i]
		for j := 0; j < len(g.Name); j++ {
			if g.Name[j] < 0x20 || g.Name[j] == 0x7f {
				return fmt.Errorf("%w: grant name contains control character", ErrBadGrant)
			}
		}
		if len(g.Token) < 16 {
			return fmt.Errorf("%w: grant %q bearer token must be at least 16 bytes", ErrBadGrant, g.Name)
		}
		for j := 0; j < len(g.Token); j++ {
			if g.Token[j] <= 0x20 || g.Token[j] >= 0x7f {
				return fmt.Errorf("%w: grant %q bearer token must not contain whitespace, non-ASCII, or control characters", ErrBadGrant, g.Name)
			}
		}
		if seen[g.Token] {
			return fmt.Errorf("%w: grant %q reuses another grant's bearer token", ErrBadGrant, g.Name)
		}
		seen[g.Token] = true
		if err := cert.ValidateNodeID(g.CallerNodeID); err != nil {
			return fmt.Errorf("%w: grant %q caller node id: %v", ErrBadGrant, g.Name, err)
		}
		for _, n := range append(append([]string(nil), g.MintNodeIDs...), g.TargetNodeIDs...) {
			if err := cert.ValidateNodeID(n); err != nil {
				return fmt.Errorf("%w: grant %q node id %q: %v", ErrBadGrant, g.Name, n, err)
			}
		}
		for _, p := range g.Principals {
			if strings.TrimSpace(p) == "" {
				return fmt.Errorf("%w: grant %q principal must not be empty", ErrBadGrant, g.Name)
			}
			for j := 0; j < len(p); j++ {
				if p[j] < 0x20 || p[j] == 0x7f {
					return fmt.Errorf("%w: grant %q principal contains control character", ErrBadGrant, g.Name)
				}
			}
		}
		if g.MaxTTL < 0 || g.MaxTTL > capability.MaxTokenTTL {
			return fmt.Errorf("%w: grant %q max TTL must be in [0, %v]", ErrBadGrant, g.Name, capability.MaxTokenTTL)
		}
		seenScopes := make(map[string]struct{}, len(g.Scopes))
		for _, sc := range g.Scopes {
			if !capability.IsValidScope(sc) {
				return fmt.Errorf("%w: grant %q unknown scope %q", ErrBadGrant, g.Name, sc)
			}
			if _, dup := seenScopes[sc]; dup {
				return fmt.Errorf("%w: grant %q duplicate scope %q", ErrBadGrant, g.Name, sc)
			}
			seenScopes[sc] = struct{}{}
		}
	}
	return nil
}

type grantCtxKey struct{}

// Server serves the AugShell vault broker endpoints over AF_UNIX or 127.0.0.1.
type Server struct {
	cfg      ServerConfig
	httpSrv  *http.Server
	ln       net.Listener
	unixPath string

	mu       sync.Mutex
	receipts []audit.Entry
	prompts  map[*Grant]*promptState
}

type promptState struct {
	inflight bool
	recent   []time.Time
}

func validateUnixPathNoSymlink(sockPath string) error {
	if sockPath == "" || !filepath.IsAbs(sockPath) {
		return errors.New("vault: unix socket path must be absolute without control characters")
	}
	for i := 0; i < len(sockPath); i++ {
		if sockPath[i] < 0x20 || sockPath[i] == 0x7f {
			return errors.New("vault: unix socket path must be absolute without control characters")
		}
	}
	dir := filepath.Dir(sockPath)
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return ErrSymlinkRefused
	}
	if !fi.IsDir() {
		return errors.New("vault: unix socket parent is not a directory")
	}
	if sfi, err := os.Lstat(sockPath); err == nil {
		if sfi.Mode()&os.ModeSymlink != 0 {
			return ErrSymlinkRefused
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ValidateLoopbackURL ensures the broker URL is plain http strictly targeting 127.0.0.1 or ::1 (https is refused:
// ErrHTTPSUnsupported).
func ValidateLoopbackURL(rawURL string) (*url.URL, error) {
	for i := 0; i < len(rawURL); i++ {
		if rawURL[i] < 0x20 || rawURL[i] == 0x7f {
			return nil, fmt.Errorf("%w: control character in URL", ErrNonLoopback)
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: query and fragment not allowed", ErrNonLoopback)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrNonLoopback, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo not allowed", ErrNonLoopback)
	}
	host := u.Hostname()
	if !netaddr.IsStrictLoopbackHost(host) {
		return nil, fmt.Errorf("%w: host %q is not 127.0.0.1 or ::1", ErrNonLoopback, host)
	}
	if u.Scheme == "https" {
		// The broker serves plain HTTP and the hello runs before any TLS could be verified, so an https URL
		// would send the hello in clear text under a name that promises more. Refuse it up front.
		return nil, ErrHTTPSUnsupported
	}
	return u, nil
}

// StartUnix starts the vault broker on a 0600 AF_UNIX socket.
func StartUnix(sockPath string, cfg ServerConfig) (*Server, error) {
	if err := validateUnixPathNoSymlink(sockPath); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	s, err := startWithListener(ln, sockPath, cfg)
	if err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	return s, nil
}

// StartLoopback starts the vault broker on exactly 127.0.0.1:<port> or [::1]:<port>.
func StartLoopback(listenAddr string, cfg ServerConfig) (*Server, error) {
	if strings.TrimSpace(listenAddr) == "" {
		return nil, errors.New("vault: listen address is empty")
	}
	for i := 0; i < len(listenAddr); i++ {
		if listenAddr[i] < 0x20 || listenAddr[i] == 0x7f {
			return nil, errors.New("vault: listen address contains control character")
		}
	}
	host, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, err
	}
	if portStr == "" {
		return nil, fmt.Errorf("vault: invalid listen port %q", portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return nil, fmt.Errorf("vault: invalid listen port %q", portStr)
		}
	}
	if !netaddr.IsStrictLoopbackHost(host) {
		return nil, fmt.Errorf("%w: %q", ErrNonLoopback, listenAddr)
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	s, err := startWithListener(ln, "", cfg)
	if err != nil {
		// A rejected configuration must not leave the port bound: close the listener now (the Unix path does the same).
		_ = ln.Close()
		return nil, err
	}
	return s, nil
}

func startWithListener(ln net.Listener, unixPath string, cfg ServerConfig) (*Server, error) {
	if err := validateGrants(cfg.Grants); err != nil {
		return nil, err
	}
	if len(cfg.IssuerPriv) == ed25519.PrivateKeySize && len(cfg.BioPriv) == ed25519.PrivateKeySize &&
		subtle.ConstantTimeCompare(cfg.IssuerPriv, cfg.BioPriv) == 1 {
		return nil, fmt.Errorf("%w: capability issuer and biometric signer must be independent keys", ErrBadGrant)
	}
	if cfg.CA == nil {
		return nil, errors.New("vault: CA is required")
	}
	if cfg.NowFn == nil {
		cfg.NowFn = cfg.CA.Now
	}
	if cfg.IssuerPub == nil && len(cfg.IssuerPriv) == ed25519.PrivateKeySize {
		cfg.IssuerPub = cfg.IssuerPriv.Public().(ed25519.PublicKey)
	}
	s := &Server{
		cfg:      cfg,
		ln:       ln,
		unixPath: unixPath,
		prompts:  map[*Grant]*promptState{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc(PathHello, s.handleHello)
	mux.HandleFunc(PathCAInfo, s.withMethodAuth(http.MethodGet, s.handleCAInfo))
	mux.HandleFunc(PathMintCert, s.withMethodAuth(http.MethodPost, s.handleMintCert))
	mux.HandleFunc(PathIssueToken, s.withMethodAuth(http.MethodPost, s.handleIssueToken))
	mux.HandleFunc(PathBiometricApprove, s.withMethodAuth(http.MethodPost, s.handleBiometricApprove))
	mux.HandleFunc(PathAuditReceipt, s.withMethodAuth(http.MethodPost, s.handleAuditReceipt))

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() { _ = s.httpSrv.Serve(ln) }()
	return s, nil
}

// Addr returns the listening address or Unix socket path.
func (s *Server) Addr() string {
	if s == nil {
		return ""
	}
	if s.unixPath != "" {
		return s.unixPath
	}
	if s.ln == nil {
		return ""
	}
	addr := s.ln.Addr()
	if addr == nil {
		return ""
	}
	return addr.String()
}

// Receipts returns a copy of accepted audit receipts.
func (s *Server) Receipts() []audit.Entry {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]audit.Entry, len(s.receipts))
	copy(out, s.receipts)
	return out
}

// Close shuts down the vault broker and cleans up any Unix socket file.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	var err error
	if s.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = s.httpSrv.Shutdown(ctx)
	}
	if s.unixPath != "" {
		_ = os.Remove(s.unixPath)
	}
	return err
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	if w == nil {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) withMethodAuth(method string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if w == nil {
			return
		}
		if s == nil || next == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vault not initialized"})
			return
		}
		if r == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		if r.Method != method {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": method + " required"})
			return
		}
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		var matched *Grant
		if ok {
			// compare against every grant (no early exit) so timing does not reveal which token matched.
			for i := range s.cfg.Grants {
				if subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.Grants[i].Token)) == 1 {
					matched = &s.cfg.Grants[i]
				}
			}
		}
		if matched == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": ErrUnauthorized.Error()})
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), grantCtxKey{}, matched)))
	}
}

func grantFrom(r *http.Request) *Grant {
	if r == nil {
		return nil
	}
	g, _ := r.Context().Value(grantCtxKey{}).(*Grant)
	return g
}

func deny(w http.ResponseWriter, why string) {
	writeJSON(w, http.StatusForbidden, map[string]string{"error": ErrGrantDenied.Error() + ": " + why})
}

func decodeBounded(r *http.Request, dst any) error {
	if r == nil || r.Body == nil {
		return errors.New("vault: request body is missing")
	}
	if dst == nil {
		return errors.New("vault: decode destination is nil")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > MaxBodyBytes {
		return ErrResponseTooLarge
	}
	chk := json.NewDecoder(bytes.NewReader(raw))
	tok, err := chk.Token()
	if err != nil {
		return err
	}
	if err := scanVaultJSONNoDup(chk, tok); err != nil {
		return err
	}
	if extra, err := chk.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

const maxVaultJSONDepth = 64

func scanVaultJSONNoDup(dec *json.Decoder, tok json.Token) error {
	return scanVaultJSONNoDupDepth(dec, tok, 0)
}

func scanVaultJSONNoDupDepth(dec *json.Decoder, tok json.Token, depth int) error {
	if depth > maxVaultJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds maximum %d", maxVaultJSONDepth)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		seenFold := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := kt.(string)
			if !ok {
				return errors.New("expected string JSON key")
			}
			if _, dup := seen[k]; dup {
				return fmt.Errorf("duplicate JSON key %q", k)
			}
			lk := strings.ToLower(k)
			if _, dup := seenFold[lk]; dup {
				return fmt.Errorf("duplicate JSON key (case-folded) %q", k)
			}
			seen[k] = struct{}{}
			seenFold[lk] = struct{}{}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanVaultJSONNoDupDepth(dec, vt, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanVaultJSONNoDupDepth(dec, vt, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

const helloLabel = "augshell-vault-hello/1"

// helloProof is HMAC-SHA256(bearer, label || 0x00 || nonce). Only a party that knows the bearer can compute it, and it
// reveals nothing usable about the bearer, so a client can authenticate the broker BEFORE it sends the bearer.
func helloProof(token string, nonce []byte, binding string) []byte {
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte(helloLabel))
	m.Write([]byte{0})
	m.Write(nonce)
	m.Write([]byte{0})
	m.Write([]byte(binding))
	return m.Sum(nil)
}

// helloBinding ties a proof to the one TCP connection it was made on: the client's address and the broker's address
// as the CLIENT sees them equal what the broker sees on a direct connection, but a relay that opens its own connection
// to the real broker produces a different pair, so a relayed proof does not verify. AF_UNIX has no such pair; there
// the per-connection SO_PEERCRED check carries the binding.
func helloBinding(network, clientAddr, serverAddr string) string {
	if network == "unix" || network == "unixpacket" {
		return "unix"
	}
	return "c=" + clientAddr + "|s=" + serverAddr
}

// HelloResponse carries one proof per configured grant (the broker cannot know which bearer the client holds),
// padded with random entries to at least helloMinProofs so the number of grants is not disclosed.
type HelloResponse struct {
	Proofs []string `json:"proofs"`
}

const helloMinProofs = 8

// Bounds on what an UNAUTHENTICATED broker may make the client read before the proof is checked.
const (
	// MaxGrants keeps the hello answer small: MaxGrants proofs are about 4.4 KiB of JSON.
	MaxGrants = 64
	// helloMaxHeaderBytes is the most response header bytes (status line included) the client reads.
	helloMaxHeaderBytes = 8 << 10
	// helloMaxBodyBytes is the most body bytes the client reads.
	helloMaxBodyBytes = 16 << 10
	// helloMaxProofs is the most proofs the client examines (padding plus MaxGrants).
	helloMaxProofs = 128
)

func (s *Server) handleHello(w http.ResponseWriter, r *http.Request) {
	if w == nil {
		return
	}
	if s == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vault not initialized"})
		return
	}
	if r == nil || r.URL == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	rawNonce := r.URL.Query().Get("n")
	if len(rawNonce)%2 != 0 || len(rawNonce) < 32 || len(rawNonce) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "n must be 16-64 random bytes in lowercase hex"})
		return
	}
	for i := 0; i < len(rawNonce); i++ {
		c := rawNonce[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "n must be 16-64 random bytes in lowercase hex"})
			return
		}
	}
	nonce, err := hex.DecodeString(rawNonce)
	if err != nil || len(nonce) < 16 || len(nonce) > 64 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "n must be 16-64 random bytes in hex"})
		return
	}
	network, local := "tcp", ""
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && la != nil {
		network, local = la.Network(), la.String()
	}
	binding := helloBinding(network, r.RemoteAddr, local)
	resp := HelloResponse{}
	for i := range s.cfg.Grants {
		resp.Proofs = append(resp.Proofs, hex.EncodeToString(helloProof(s.cfg.Grants[i].Token, nonce, binding)))
	}
	for len(resp.Proofs) < helloMinProofs {
		pad := make([]byte, sha256.Size)
		_, _ = rand.Read(pad)
		resp.Proofs = append(resp.Proofs, hex.EncodeToString(pad))
	}
	// Shuffle-free but position-independent: the client checks every entry.
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCAInfo(w http.ResponseWriter, _ *http.Request) {
	if w == nil {
		return
	}
	if s == nil || s.cfg.CA == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vault CA not initialized"})
		return
	}
	resp := CAInfoResponse{
		CACertPEM: string(s.cfg.CA.ExportCertPEM()),
		BioKeyID:  s.cfg.BioKeyID,
	}
	if len(s.cfg.IssuerPub) == ed25519.PublicKeySize {
		resp.IssuerPubHex = hex.EncodeToString(s.cfg.IssuerPub)
	}
	if len(s.cfg.BioPriv) == ed25519.PrivateKeySize {
		bioPub := s.cfg.BioPriv.Public().(ed25519.PublicKey)
		resp.BioPubHex = hex.EncodeToString(bioPub)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleIssueToken(w http.ResponseWriter, r *http.Request) {
	if w == nil {
		return
	}
	if s == nil || len(s.cfg.IssuerPriv) != ed25519.PrivateKeySize {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "capability issuer not configured"})
		return
	}
	if r == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing request"})
		return
	}
	var req IssueTokenRequest
	if err := decodeBounded(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	g := grantFrom(r)
	if g == nil {
		deny(w, "no grant")
		return
	}
	if req.NodeID != g.CallerNodeID {
		deny(w, "node_id is not this caller")
		return
	}
	if !inList(g.Principals, req.Principal) {
		deny(w, "principal not granted")
		return
	}
	if !inList(g.TargetNodeIDs, req.TargetNodeID) {
		deny(w, "target not granted")
		return
	}
	if len(req.Scopes) == 0 || !g.allowsScopes(req.Scopes) {
		deny(w, "scope not granted")
		return
	}
	ttl, ok := ttlFromSeconds(req.TTLSeconds, g.maxTTL())
	if !ok {
		deny(w, "ttl outside the grant ceiling")
		return
	}
	if ttl == 0 {
		ttl = g.maxTTL()
	}
	nowFn := s.cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	tok, err := capability.Mint(s.cfg.IssuerPriv, req.Principal, req.NodeID, req.TargetNodeID, req.Scopes, nowFn(), ttl)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, IssueTokenResponse{Token: tok})
}

func (s *Server) handleMintCert(w http.ResponseWriter, r *http.Request) {
	if w == nil {
		return
	}
	if s == nil || s.cfg.CA == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vault CA not initialized"})
		return
	}
	if r == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing request"})
		return
	}
	var req MintCertRequest
	if err := decodeBounded(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	g := grantFrom(r)
	if g == nil {
		deny(w, "no grant")
		return
	}
	if req.NodeID != g.CallerNodeID && !inList(g.MintNodeIDs, req.NodeID) {
		deny(w, "node_id not granted for certificate minting")
		return
	}
	if !g.allowsScopes(req.Scopes) {
		deny(w, "certificate scope not granted")
		return
	}
	ttl, ok := ttlFromSeconds(req.TTLSeconds, g.maxTTL())
	if !ok {
		deny(w, "ttl outside the grant ceiling")
		return
	}
	tlsCert, leaf, err := s.cfg.CA.Mint(req.NodeID, ttl, req.Scopes)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(tlsCert.PrivateKey)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	writeJSON(w, http.StatusOK, MintCertResponse{
		NodeID:       req.NodeID,
		SerialHex:    leaf.SerialNumber.Text(16),
		NotAfterUnix: leaf.NotAfter.Unix(),
		CertPEM:      string(certPEM),
		KeyPEM:       string(keyPEM),
	})
}

func (s *Server) handleBiometricApprove(w http.ResponseWriter, r *http.Request) {
	if w == nil {
		return
	}
	if s == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vault server not initialized"})
		return
	}
	if r == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing request"})
		return
	}
	var req BiometricApproveRequest
	if err := decodeBounded(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !capability.IsValidScope(req.Scope) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": capability.ErrScopeDenied.Error()})
		return
	}
	g := grantFrom(r)
	if g == nil {
		deny(w, "no grant")
		return
	}
	if req.CallerNodeID != g.CallerNodeID {
		deny(w, "caller_node_id is not this caller")
		return
	}
	if !inList(g.TargetNodeIDs, req.TargetNodeID) {
		deny(w, "target not granted")
		return
	}
	if !g.allowsScopes([]string{req.Scope}) {
		deny(w, "scope not granted")
		return
	}
	if len(s.cfg.BioPriv) != ed25519.PrivateKeySize || s.cfg.BioKeyID == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "biometric signer not configured"})
		return
	}
	// Every field is validated BEFORE the phone is prompted: a malformed or over-limit request must never cost a prompt.
	ceiling := biometric.MaxBiometricTTL
	if gm := g.maxTTL(); gm < ceiling {
		ceiling = gm
	}
	if req.TTLSeconds < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ttl_seconds must not be negative"})
		return
	}
	ttl, ok := ttlFromSeconds(req.TTLSeconds, ceiling) // range-checked as an integer BEFORE the duration is built
	if !ok {
		deny(w, "ttl above the grant's ceiling")
		return
	}
	if ttl == 0 {
		ttl = ceiling // omitted: the shorter of the biometric maximum and this grant's cap
	}
	if !isStrictLowerHex64(req.TargetSHA256) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": biometric.ErrInvalidHash.Error()})
		return
	}
	if hasControlChar(req.Reason) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "biometric reason contains control character"})
		return
	}
	if s.cfg.Approver == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": ErrBiometricDenied.Error()})
		return
	}
	if !s.acquirePrompt(g) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": ErrApprovalBusy.Error()})
		return
	}
	approved, err := s.cfg.Approver(r.Context(), req)
	s.releasePrompt(g)
	if err != nil || !approved {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": ErrBiometricDenied.Error()})
		return
	}
	nowFn := s.cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	assertion, err := biometric.Sign(
		s.cfg.BioPriv,
		s.cfg.BioKeyID,
		req.Scope,
		req.CallerNodeID,
		req.TargetNodeID,
		req.TargetSHA256,
		nowFn(),
		ttl,
	)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, BiometricApproveResponse{Assertion: assertion})
}

// ttlFromSeconds converts a requested TTL in seconds to a Duration only after the integer is range-checked, so a huge
// value cannot overflow the multiplication into a small or negative duration that slips past a ceiling comparison.
func ttlFromSeconds(sec int, max time.Duration) (time.Duration, bool) {
	if sec < 0 || int64(sec) > int64(max/time.Second) {
		return 0, false
	}
	return time.Duration(sec) * time.Second, true
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func isStrictLowerHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

// acquirePrompt allows one in-flight biometric prompt per grant and at most ApproveMax prompts per ApproveWindow.
func (s *Server) acquirePrompt(g *Grant) bool {
	if s == nil || g == nil {
		return false
	}
	max, win := s.cfg.ApproveMax, s.cfg.ApproveWindow
	if max <= 0 {
		max = DefaultApproveMax
	}
	if win <= 0 {
		win = DefaultApproveWindow
	}
	nowFn := s.cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.prompts == nil {
		s.prompts = map[*Grant]*promptState{}
	}
	st := s.prompts[g]
	if st == nil {
		st = &promptState{}
		s.prompts[g] = st
	}
	if st.inflight {
		return false
	}
	keep := st.recent[:0]
	for _, t := range st.recent {
		if !now.Before(t) && now.Sub(t) < win {
			keep = append(keep, t)
		}
	}
	st.recent = keep
	if len(st.recent) >= max {
		return false
	}
	st.recent = append(st.recent, now)
	st.inflight = true
	return true
}

func (s *Server) releasePrompt(g *Grant) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if st := s.prompts[g]; st != nil {
		st.inflight = false
	}
	s.mu.Unlock()
}

func (s *Server) handleAuditReceipt(w http.ResponseWriter, r *http.Request) {
	if w == nil {
		return
	}
	if s == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vault not initialized"})
		return
	}
	var entry audit.Entry
	if err := decodeBounded(r, &entry); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if entry.Seq == 0 || !isStrictLowerHex64(entry.Hash) || strings.TrimSpace(entry.Decision) == "" || hasControlChar(entry.Decision) ||
		hasControlChar(entry.CallerNodeID) || hasControlChar(entry.TargetNodeID) || hasControlChar(entry.Principal) ||
		hasControlChar(entry.Scope) || hasControlChar(entry.Action) || hasControlChar(entry.BiometricID) ||
		hasControlChar(entry.Reason) || (entry.PrevHash != "" && !isStrictLowerHex64(entry.PrevHash)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid audit receipt"})
		return
	}
	s.mu.Lock()
	s.receipts = append(s.receipts, entry)
	maxR := s.cfg.MaxReceipts
	if maxR <= 0 {
		maxR = DefaultMaxReceipts
	}
	if over := len(s.receipts) - maxR; over > 0 {
		s.receipts = append([]audit.Entry(nil), s.receipts[over:]...)
	}
	count := len(s.receipts)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, AuditReceiptResponse{
		Accepted: true,
		Count:    count,
		Hash:     entry.Hash,
	})
}

// Client talks to a local augvaultd broker over AF_UNIX or strict loopback HTTP.
type Client struct {
	baseURL     string
	bearerToken string
	httpClient  *http.Client
}

// readBoundedHeader reads from r until the end of the response header block (CRLF CRLF) and never more than max
// bytes, so a hostile peer cannot make the client buffer an unbounded header before the proof is checked. Bytes read
// past the blank line (the start of the body) are returned with the header.
func readBoundedHeader(r io.Reader, max int) ([]byte, error) {
	if r == nil {
		return nil, errors.New("vault: nil reader")
	}
	buf := make([]byte, 0, 1024)
	chunk := make([]byte, 512)
	for {
		if bytes.Contains(buf, []byte("\r\n\r\n")) {
			return buf, nil
		}
		room := max - len(buf)
		if room <= 0 {
			return nil, errors.New("response headers exceed the limit")
		}
		if room < len(chunk) {
			chunk = chunk[:room]
		}
		n, err := r.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil {
			if bytes.Contains(buf, []byte("\r\n\r\n")) {
				return buf, nil
			}
			return nil, err
		}
	}
}

// helloOnConn proves the broker on THIS connection knows the bearer secret before any byte derived from the bearer is
// written. It runs inside the transport's dial, so it covers every new connection, including a reconnect after the
// broker restarted (a squatter that took the port or path gets nothing). Only a random nonce is sent.
func (c *Client) helloOnConn(ctx context.Context, conn net.Conn) error {
	if c == nil || conn == nil {
		return ErrServerAuth
	}
	if ctx == nil {
		ctx = context.Background()
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, "http://augshell-vault.local"+PathHello+"?n="+hex.EncodeToString(nonce), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Connection", "keep-alive")
	if err := req.Write(conn); err != nil {
		return fmt.Errorf("%w: %v", ErrServerAuth, err)
	}
	head, err := readBoundedHeader(conn, helloMaxHeaderBytes)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrServerAuth, err)
	}
	br := bufio.NewReader(io.MultiReader(bytes.NewReader(head), io.LimitReader(conn, helloMaxBodyBytes+1)))
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrServerAuth, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, helloMaxBodyBytes+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(body) > helloMaxBodyBytes || br.Buffered() != 0 {
		return ErrServerAuth
	}
	chk := json.NewDecoder(bytes.NewReader(body))
	tok, terr := chk.Token()
	if terr != nil || scanVaultJSONNoDup(chk, tok) != nil {
		return ErrServerAuth
	}
	if _, eerr := chk.Token(); eerr != io.EOF {
		return ErrServerAuth
	}
	var hr HelloResponse
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&hr) != nil || len(hr.Proofs) == 0 || len(hr.Proofs) > helloMaxProofs {
		return ErrServerAuth
	}
	la, ra := conn.LocalAddr(), conn.RemoteAddr()
	if la == nil || ra == nil {
		return ErrServerAuth
	}
	binding := helloBinding(ra.Network(), la.String(), ra.String())
	want := helloProof(c.bearerToken, nonce, binding)
	ok := false
	for _, p := range hr.Proofs {
		if got, err := hex.DecodeString(p); err == nil && hmac.Equal(got, want) {
			ok = true
		}
	}
	if !ok {
		return ErrServerAuth
	}
	return conn.SetDeadline(time.Time{})
}

// peerUIDFn is swapped by tests to prove the per-connection peer check; it is peerUID in production.
var peerUIDFn = peerUID

// checkSocketLocation requires the socket and its directory to belong to the caller or root and to be writable by
// nobody else, so another local user cannot replace the socket path.
func checkSocketLocation(sockPath string) error {
	if strings.TrimSpace(sockPath) == "" {
		return ErrSocketLocation
	}
	for i := 0; i < len(sockPath); i++ {
		if sockPath[i] < 0x20 || sockPath[i] == 0x7f {
			return ErrSocketLocation
		}
	}
	dir, err := os.Lstat(filepath.Dir(sockPath))
	if err != nil {
		return err
	}
	if !dir.IsDir() || !trustedEntry(dir) {
		return ErrSocketLocation
	}
	sock, err := os.Lstat(sockPath)
	if err != nil {
		return err
	}
	if !trustedEntry(sock) {
		return ErrSocketLocation
	}
	return nil
}

// trustedEntry: owned by the caller or root, and not writable by group or others.
func trustedEntry(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	u := int(st.Uid)
	return (u == euidFn() || u == 0) && fi.Mode().Perm()&0o022 == 0
}

func validateClientBearerToken(tok string) error {
	if strings.TrimSpace(tok) == "" {
		return errors.New("vault: bearer token is empty")
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] <= 0x20 || tok[i] >= 0x7f {
			return errors.New("vault: bearer token contains invalid whitespace, non-ASCII, or control character")
		}
	}
	return nil
}

// NewUnixClient creates a vault broker client bound to a verified AF_UNIX socket.
func NewUnixClient(sockPath, bearerToken string) (*Client, error) {
	if err := validateClientBearerToken(bearerToken); err != nil {
		return nil, err
	}
	if err := validateUnixPathNoSymlink(sockPath); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(sockPath)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return nil, errors.New("vault: path is not a unix domain socket")
	}
	if err := checkSocketLocation(sockPath); err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	c := &Client{baseURL: "http://augshell-vault.local", bearerToken: bearerToken}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// Every NEW connection is re-checked: location, then the kernel's view of who listens, then the proof.
			if err := checkSocketLocation(sockPath); err != nil {
				return nil, err
			}
			conn, err := dialer.DialContext(ctx, "unix", sockPath)
			if err != nil {
				return nil, err
			}
			uid, err := peerUIDFn(conn)
			if err != nil || (uid != euidFn() && uid != 0) {
				_ = conn.Close()
				return nil, ErrPeerUntrusted
			}
			if err := c.helloOnConn(ctx, conn); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		},
		Proxy: nil,
	}
	c.httpClient = &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c, nil
}

// NewLoopbackClient creates a vault broker client strictly targeting 127.0.0.1 / ::1.
func NewLoopbackClient(rawURL, bearerToken string) (*Client, error) {
	if err := validateClientBearerToken(bearerToken); err != nil {
		return nil, err
	}
	u, err := ValidateLoopbackURL(rawURL)
	if err != nil {
		return nil, err
	}
	c := &Client{baseURL: strings.TrimRight(u.String(), "/"), bearerToken: bearerToken}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if err := c.helloOnConn(ctx, conn); err != nil { // every new connection, bound to its own address pair
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		},
	}
	c.httpClient = &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c, nil
}

func unmarshalStrictVaultJSON(raw []byte, dst any) error {
	chk := json.NewDecoder(bytes.NewReader(raw))
	tok, err := chk.Token()
	if err != nil {
		return err
	}
	if err := scanVaultJSONNoDup(chk, tok); err != nil {
		return err
	}
	if extra, err := chk.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return json.Unmarshal(raw, dst)
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, respOut any) error {
	if c == nil || c.httpClient == nil {
		return errors.New("vault: client not initialized")
	}
	if strings.TrimSpace(method) == "" {
		return errors.New("vault: HTTP method is empty")
	}
	for _, s := range []string{method, path, c.bearerToken} {
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] == 0x7f {
				return errors.New("vault: control character in request parameter")
			}
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var bodyReader io.Reader
	if reqBody != nil {
		rawReq, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(rawReq)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.bearerToken)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return err
	}
	if resp == nil || resp.Body == nil {
		return errors.New("vault: empty HTTP response")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return err
	}
	if len(body) > MaxBodyBytes {
		return ErrResponseTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		var errPayload struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &errPayload)
		if resp.StatusCode == http.StatusUnauthorized {
			return ErrUnauthorized
		}
		if resp.StatusCode == http.StatusForbidden {
			return fmt.Errorf("%w: %s", ErrBiometricDenied, errPayload.Error)
		}
		return fmt.Errorf("vault: HTTP %d: %s", resp.StatusCode, errPayload.Error)
	}
	return unmarshalStrictVaultJSON(body, respOut)
}

func (c *Client) postJSON(ctx context.Context, path string, reqBody, respOut any) error {
	return c.doJSON(ctx, http.MethodPost, path, reqBody, respOut)
}

// MintTLSCert fetches a fresh 5-15m ephemeral X.509 certificate + key pair.
func (c *Client) MintTLSCert(ctx context.Context, nodeID string, ttl time.Duration, scopes []string) (tls.Certificate, *x509.Certificate, error) {
	if err := cert.ValidateNodeID(nodeID); err != nil {
		return tls.Certificate{}, nil, err
	}
	if c == nil || c.httpClient == nil {
		return tls.Certificate{}, nil, errors.New("vault: client not initialized")
	}
	if ttl < time.Second || ttl > cert.MaxTTL || ttl%time.Second != 0 {
		return tls.Certificate{}, nil, fmt.Errorf("vault: invalid certificate TTL %v (must be whole seconds within [1s, %v])", ttl, cert.MaxTTL)
	}
	var resp MintCertResponse
	err := c.postJSON(ctx, PathMintCert, MintCertRequest{
		NodeID:     nodeID,
		TTLSeconds: int(ttl.Seconds()),
		Scopes:     scopes,
	}, &resp)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pair, err := tls.X509KeyPair([]byte(resp.CertPEM), []byte(resp.KeyPEM))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	if err := validateMintedLeaf(leaf, nodeID); err != nil {
		return tls.Certificate{}, nil, err
	}
	pair.Leaf = leaf
	return pair, leaf, nil
}

func validateMintedLeaf(leaf *x509.Certificate, expectedNodeID string) error {
	if leaf == nil {
		return errors.New("vault: minted certificate leaf is nil")
	}
	if leaf.IsCA {
		return errors.New("vault: minted certificate must not be a CA")
	}
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	if life < time.Second || life > cert.MaxTTL {
		return fmt.Errorf("vault: minted certificate lifetime %v out of bounds [1s, %v]", life, cert.MaxTTL)
	}
	gotID, err := cert.ExtractNodeID(leaf)
	if err != nil {
		return err
	}
	if gotID != expectedNodeID {
		return fmt.Errorf("vault: minted certificate node mismatch: got %q want %q", gotID, expectedNodeID)
	}
	return nil
}

// RequestBiometricStepUp requests a 60-second single-use hardware assertion.
func (c *Client) RequestBiometricStepUp(ctx context.Context, req BiometricApproveRequest) (biometric.Assertion, error) {
	var resp BiometricApproveResponse
	if err := c.postJSON(ctx, PathBiometricApprove, req, &resp); err != nil {
		return biometric.Assertion{}, err
	}
	return resp.Assertion, nil
}

// PushAuditReceipt forwards an immutable chained SHA-256 audit entry to vault/memory storage.
func (c *Client) PushAuditReceipt(ctx context.Context, entry audit.Entry) (AuditReceiptResponse, error) {
	var resp AuditReceiptResponse
	if err := c.postJSON(ctx, PathAuditReceipt, entry, &resp); err != nil {
		return AuditReceiptResponse{}, err
	}
	return resp, nil
}

// FetchCAInfo retrieves the pinned CA PEM and verification public keys from augvaultd.
func (c *Client) FetchCAInfo(ctx context.Context) (CAInfoResponse, error) {
	var resp CAInfoResponse
	if err := c.doJSON(ctx, http.MethodGet, PathCAInfo, nil, &resp); err != nil {
		return CAInfoResponse{}, err
	}
	return resp, nil
}

// TrustPins are the operator-supplied trust anchors a client or daemon holds OUT OF BAND (files or flags it was
// started with). They are never taken from the vault endpoint that is being authenticated to, so a compromised or
// swapped vault cannot widen what the process trusts.
type TrustPins struct {
	CACertPEM []byte
	IssuerPub ed25519.PublicKey
	BioKeyID  string
	BioPub    ed25519.PublicKey
}

var ErrTrustMismatch = errors.New("vault: vault-advertised trust anchor differs from the pinned one")

func pemDER(b []byte) ([]byte, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("vault: not a CERTIFICATE PEM")
	}
	return blk.Bytes, nil
}

// FetchVerifiedCAInfo asks the vault for its trust-anchor view and refuses unless it equals the independent pins.
// The pins, not the vault, are what the caller then uses. A vault that advertises a different CA, issuer key or
// biometric key than the pinned one is refused fail-closed (rotation needs the operator to update the pins).
func (c *Client) FetchVerifiedCAInfo(ctx context.Context, pins TrustPins) (CAInfoResponse, error) {
	if c == nil || c.httpClient == nil {
		return CAInfoResponse{}, errors.New("vault: client not initialized")
	}
	if len(pins.CACertPEM) == 0 {
		return CAInfoResponse{}, errors.New("vault: a pinned CA certificate (--ca-cert) is required")
	}
	if len(pins.IssuerPub) != ed25519.PublicKeySize {
		return CAInfoResponse{}, errors.New("vault: a pinned capability issuer public key (--issuer-pub) is required")
	}
	info, err := c.FetchCAInfo(ctx)
	if err != nil {
		return CAInfoResponse{}, err
	}
	pinDER, err := pemDER(pins.CACertPEM)
	if err != nil {
		return CAInfoResponse{}, fmt.Errorf("pinned CA: %w", err)
	}
	vDER, err := pemDER([]byte(info.CACertPEM))
	if err != nil || subtle.ConstantTimeCompare(pinDER, vDER) != 1 {
		return CAInfoResponse{}, fmt.Errorf("%w: CA certificate", ErrTrustMismatch)
	}
	if info.IssuerPubHex != "" {
		if !isStrictLowerHex64(info.IssuerPubHex) {
			return CAInfoResponse{}, fmt.Errorf("%w: capability issuer key", ErrTrustMismatch)
		}
		b, err := hex.DecodeString(info.IssuerPubHex)
		if err != nil || subtle.ConstantTimeCompare(b, pins.IssuerPub) != 1 {
			return CAInfoResponse{}, fmt.Errorf("%w: capability issuer key", ErrTrustMismatch)
		}
	}
	if len(pins.BioPub) == ed25519.PublicKeySize && info.BioPubHex != "" {
		if !isStrictLowerHex64(info.BioPubHex) {
			return CAInfoResponse{}, fmt.Errorf("%w: biometric key", ErrTrustMismatch)
		}
		b, err := hex.DecodeString(info.BioPubHex)
		if err != nil || subtle.ConstantTimeCompare(b, pins.BioPub) != 1 {
			return CAInfoResponse{}, fmt.Errorf("%w: biometric key", ErrTrustMismatch)
		}
		if pins.BioKeyID != "" && info.BioKeyID != "" && info.BioKeyID != pins.BioKeyID {
			return CAInfoResponse{}, fmt.Errorf("%w: biometric key id", ErrTrustMismatch)
		}
	}
	return info, nil
}

// IssueToken requests a signed ephemeral capability token from augvaultd.
func (c *Client) IssueToken(ctx context.Context, req IssueTokenRequest) (capability.Token, error) {
	var resp IssueTokenResponse
	if err := c.postJSON(ctx, PathIssueToken, req, &resp); err != nil {
		return capability.Token{}, err
	}
	return resp.Token, nil
}

// ResolveClient connects over either AF_UNIX socket or strict loopback HTTP using a 0600/0400 token file.
func ResolveClient(unixSock, loopbackURL, tokenFile string) (*Client, error) {
	if unixSock == "" && loopbackURL == "" {
		return nil, errors.New("vault: --vault-unix or --vault-url required")
	}
	if unixSock != "" && loopbackURL != "" {
		return nil, errors.New("vault: specify only one of --vault-unix or --vault-url")
	}
	if tokenFile == "" {
		return nil, errors.New("vault: --vault-token-file required")
	}
	tok, err := ReadStrictSecretFile(tokenFile)
	if err != nil {
		return nil, err
	}
	if unixSock != "" {
		return NewUnixClient(unixSock, tok)
	}
	return NewLoopbackClient(loopbackURL, tok)
}

// AutoRotator implements cert.CertProvider backed by live augvaultd MintTLSCert calls.
type AutoRotator struct {
	mu        sync.RWMutex
	client    *Client
	ca        *cert.CA
	nodeID    string
	ttl       time.Duration
	renewLead time.Duration
	scopes    []string
	nowFn     func() time.Time
	current   tls.Certificate
	leaf      *x509.Certificate
	rotations int
}

// NewAutoRotator creates a vault-backed certificate rotator and mints the initial cert immediately.
func NewAutoRotator(ctx context.Context, client *Client, ca *cert.CA, nodeID string, ttl, renewLead time.Duration, scopes []string) (*AutoRotator, error) {
	if client == nil {
		return nil, errors.New("vault: client required")
	}
	if ca == nil {
		return nil, errors.New("vault: a pinned CA is required to verify minted certificates")
	}
	if err := cert.ValidateNodeID(nodeID); err != nil {
		return nil, err
	}
	if ttl < cert.MinTTL || ttl > cert.MaxTTL {
		return nil, cert.ErrTTLOutOfRange
	}
	if renewLead <= 0 || renewLead >= ttl {
		renewLead = cert.DefaultRenewBy
		if renewLead >= ttl {
			renewLead = ttl / 3
		}
	}
	r := &AutoRotator{
		client:    client,
		ca:        ca,
		nodeID:    nodeID,
		ttl:       ttl,
		renewLead: renewLead,
		scopes:    append([]string(nil), scopes...),
		nowFn:     time.Now,
	}
	if err := r.rotateLocked(ctx); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *AutoRotator) rotateLocked(ctx context.Context) error {
	if r == nil || r.client == nil || r.ca == nil {
		return errors.New("vault: rotator not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pair, leaf, err := r.client.MintTLSCert(ctx, r.nodeID, r.ttl, r.scopes)
	if err != nil {
		return err
	}
	// the vault is not trusted to pick the issuer: the minted leaf must chain to the pinned CA and carry our node ID.
	if _, err := r.ca.VerifyLeaf(leaf, r.nodeID); err != nil {
		return fmt.Errorf("vault: minted certificate rejected by the pinned CA: %w", err)
	}
	r.current = pair
	r.leaf = leaf
	r.rotations++
	return nil
}

// GetCertificate returns the cached ephemeral cert or renews it cleanly before expiry.
func (r *AutoRotator) GetCertificate() (*tls.Certificate, error) {
	if r == nil || r.client == nil || r.ca == nil {
		return nil, errors.New("vault: rotator not initialized")
	}
	nowFn := r.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	r.mu.RLock()
	need := r.leaf == nil || now.After(r.leaf.NotAfter.Add(-r.renewLead))
	if !need {
		c := r.current
		r.mu.RUnlock()
		return &c, nil
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	now = nowFn().UTC()
	if r.leaf == nil || now.After(r.leaf.NotAfter.Add(-r.renewLead)) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := r.rotateLocked(ctx); err != nil {
			// Tolerate transient vault restart/hiccup when the cached leaf is still valid and unrevoked.
			if r.leaf != nil && now.Before(r.leaf.NotAfter) && !r.ca.IsRevoked(r.leaf.SerialNumber) {
				c := r.current
				return &c, nil
			}
			return nil, err
		}
	}
	c := r.current
	return &c, nil
}

// Rotations returns how many certificates this vault rotator has minted.
func (r *AutoRotator) Rotations() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.rotations
}

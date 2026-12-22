// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package proto implements the AugShell Phase 1 PQ-mTLS wire protocol, server
// (augshelld), and client (augsh) unifying ephemeral certificates, X25519MLKEM768
// key exchange, scoped capability tokens, 60-second biometric step-up, chained
// SHA-256 audit receipts, resumable chunked transfers, and native Auto-ADB.
package proto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/augmentation-ai/augshell/pkg/adb"
	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/blake3"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/fleet"
	"github.com/augmentation-ai/augshell/pkg/pq"
	"github.com/augmentation-ai/augshell/pkg/sandbox"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

const (
	MaxFrameBytes = 8 * 1024 * 1024

	DefaultMaxConns            = 64
	DefaultHandshakeTimeout    = 3 * time.Second
	DefaultFrameReadTimeout    = 6 * time.Second
	DefaultMaxTransferBytes    = int64(64 * 1024 * 1024)
	DefaultMaxTransferSessions = 64
	// DefaultMaxSessionsPerToken bounds the open manifest sessions one capability token may hold (TransferPlan
	// needs only a token, no biometric), so a single token holder cannot fill the daemon-wide session table.
	DefaultMaxSessionsPerToken = 4
	// DefaultMaxPreAuthPerIP bounds the connections one source IP may hold before the mTLS handshake has verified
	// a certificate. Legit parallel uploads use at most 8 workers (TransferFileParallel), each dialing concurrently.
	DefaultMaxPreAuthPerIP = 8
	// DefaultFrameWriteTimeout bounds every response frame to an authenticated peer (a peer that stops reading).
	DefaultFrameWriteTimeout  = 30 * time.Second
	DefaultDialTimeout        = 10 * time.Second
	DefaultRPCMaxRetries      = 2
	DefaultRPCRetryDelay      = 50 * time.Millisecond
	DefaultTransferSessionTTL = 5 * time.Minute
	MaxManifestChunks         = 16384

	MethodWhoAmI         = "whoami"
	MethodExec           = "exec"
	MethodFSRead         = "fs_read"
	MethodTransferPlan   = "transfer_plan"
	MethodTransferPut    = "transfer_put"
	MethodTransferCommit = "transfer_commit"
	MethodTransferAbort  = "transfer_abort"
	MethodADBConnect     = "adb_connect"
)

var (
	ErrADBOpaque               = errors.New("proto: adb_connect refused: the daemon cannot bind the approved action, target and payload digest to the bytes of an adb stream (opaque stream not enabled)")
	ErrForbiddenPort           = errors.New("proto: port 22 (OpenSSH break-glass) and port 5555 (Wi-Fi ADB) are refused")
	ErrFrameTooLarge           = errors.New("proto: frame exceeds maximum allowed size")
	ErrUnsafeDestPath          = errors.New("proto: unsafe destination path refused")
	ErrBiometricMissing        = errors.New("proto: biometric step-up assertion required")
	ErrTransferSessionRequired = errors.New("proto: valid manifest transfer session required")
	ErrTransferChunkUnexpected = errors.New("proto: chunk digest not declared in manifest session")
	ErrTransferQuotaExceeded   = errors.New("proto: manifest transfer byte cap exceeded")
	ErrManifestInvalid         = errors.New("proto: invalid or oversized transfer manifest")
)

// FormatCurveID formats a negotiated TLS CurveID for telemetry and WhoAmI
// evidence without hardcoding the expected curve name.
func FormatCurveID(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	default:
		return fmt.Sprintf("CurveID(0x%04x)", uint16(id))
	}
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ValidateListenAddr enforces AugShell's zero-port-22 and zero-port-5555 invariants.
func ValidateListenAddr(addr string) error {
	if strings.TrimSpace(addr) != addr || addr == "" {
		return fmt.Errorf("proto: invalid listen address %q", addr)
	}
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] == 0x7f {
			return fmt.Errorf("proto: control character in listen address %q", addr)
		}
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("proto: invalid listen address %q: %w", addr, err)
	}
	if !isDigitsOnly(portStr) {
		return fmt.Errorf("proto: invalid listen port %q", portStr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("proto: invalid listen port %q", portStr)
	}
	if port == 22 || port == 5555 {
		return fmt.Errorf("%w: got port %d", ErrForbiddenPort, port)
	}
	return nil
}

// Request is one framed RPC envelope sent by augsh to augshelld.
type Request struct {
	Method            string               `json:"method"`
	Scope             string               `json:"scope,omitempty"`
	Token             capability.Token     `json:"token,omitempty"`
	Biometric         *biometric.Assertion `json:"biometric,omitempty"`
	Argv              []string             `json:"argv,omitempty"`
	TransferSessionID string               `json:"transfer_session_id,omitempty"`
	Manifest          *transfer.Manifest   `json:"manifest,omitempty"`
	ChunkSHA256       string               `json:"chunk_sha256,omitempty"`
	ChunkBLAKE3       string               `json:"chunk_blake3,omitempty"`
	ChunkCompressed   []byte               `json:"chunk_compressed,omitempty"`
	DestRelPath       string               `json:"dest_rel_path,omitempty"`
	ReadRelPath       string               `json:"read_rel_path,omitempty"`
	ReadMaxBytes      int64                `json:"read_max_bytes,omitempty"`
	ADBAction         string               `json:"adb_action,omitempty"`
	ADBTargetSHA256   string               `json:"adb_target_sha256,omitempty"`
}

// Response is one framed RPC reply returned by augshelld.
type Response struct {
	OK                bool                 `json:"ok"`
	Error             string               `json:"error,omitempty"`
	PeerNodeID        string               `json:"peer_node_id,omitempty"`
	ServerNodeID      string               `json:"server_node_id,omitempty"`
	PQCurve           string               `json:"pq_curve,omitempty"`
	Stdout            string               `json:"stdout,omitempty"`
	ExitCode          int                  `json:"exit_code,omitempty"`
	TransferSessionID string               `json:"transfer_session_id,omitempty"`
	SessionMaxBytes   int64                `json:"session_max_bytes,omitempty"`
	Missing           []transfer.ChunkSpec `json:"missing,omitempty"`
	FileSHA256        string               `json:"file_sha256,omitempty"`
	FileBLAKE3        string               `json:"file_blake3,omitempty"`
	FileData          []byte               `json:"file_data,omitempty"`
	AuditSeq          uint64               `json:"audit_seq,omitempty"`
	AuditHash         string               `json:"audit_hash,omitempty"`
}

func writeFrame(w io.Writer, v any) error {
	if w == nil {
		return errors.New("proto: nil writer")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(raw) > MaxFrameBytes {
		return ErrFrameTooLarge
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readFrame(r io.Reader, v any) error {
	return readFrameDeadline(r, v, DefaultFrameReadTimeout)
}

func readFrameDeadline(r io.Reader, v any, timeout time.Duration) error {
	if r == nil {
		return errors.New("proto: nil reader")
	}
	if v == nil {
		return errors.New("proto: nil destination")
	}
	if timeout <= 0 {
		timeout = DefaultFrameReadTimeout
	}
	if rd, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = rd.SetReadDeadline(time.Now().Add(timeout))
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrameBytes {
		return ErrFrameTooLarge
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	if err := rejectDuplicateJSONKeys(buf); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := scanJSONValueNoDupKeysDepth(dec, tok, 0); err != nil {
		return err
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return nil
}

const maxJSONDepth = 64

func scanJSONValueNoDupKeys(dec *json.Decoder, tok json.Token) error {
	return scanJSONValueNoDupKeysDepth(dec, tok, 0)
}

func scanJSONValueNoDupKeysDepth(dec *json.Decoder, tok json.Token, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds maximum %d", maxJSONDepth)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		seenFold := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("expected string JSON object key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			lk := strings.ToLower(key)
			if _, dup := seenFold[lk]; dup {
				return fmt.Errorf("duplicate JSON key (case-folded) %q", key)
			}
			seen[key] = struct{}{}
			seenFold[lk] = struct{}{}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanJSONValueNoDupKeysDepth(dec, vt, depth+1); err != nil {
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
			if err := scanJSONValueNoDupKeysDepth(dec, vt, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

func cleanSafeDest(root, rel string) (string, error) {
	if root == "" || strings.TrimSpace(root) != root || len(root) > 4096 || rel == "" {
		return "", ErrUnsafeDestPath
	}
	for i := 0; i < len(root); i++ {
		if root[i] < 0x20 || root[i] == 0x7f {
			return "", ErrUnsafeDestPath
		}
	}
	cleaned, err := transfer.ValidateRelativeDestPath(rel)
	if err != nil {
		return "", ErrUnsafeDestPath
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if fi, err := os.Lstat(absRoot); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return "", ErrUnsafeDestPath
		}
		r, rerr := os.OpenRoot(absRoot)
		if rerr != nil {
			return "", ErrUnsafeDestPath
		}
		defer r.Close()
		parts := strings.Split(filepath.ToSlash(cleaned), "/")
		cur := ""
		for _, p := range parts {
			if p == "" || p == "." {
				continue
			}
			if cur == "" {
				cur = p
			} else {
				cur = cur + "/" + p
			}
			lfi, lerr := r.Lstat(cur)
			if lerr != nil {
				if errors.Is(lerr, os.ErrNotExist) {
					break
				}
				return "", ErrUnsafeDestPath
			}
			if lfi.Mode()&os.ModeSymlink != 0 {
				return "", ErrUnsafeDestPath
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", ErrUnsafeDestPath
	}
	dst := filepath.Join(absRoot, cleaned)
	relCheck, err := filepath.Rel(absRoot, dst)
	if err != nil || strings.HasPrefix(relCheck, "..") {
		return "", ErrUnsafeDestPath
	}
	return dst, nil
}

// ServerConfig configures an augshelld PQ-mTLS daemon instance.
type ServerConfig struct {
	NodeID            string
	CA                *cert.CA
	Rotator           *cert.AutoRotator
	CertProvider      cert.CertProvider
	IssuerPub         ed25519.PublicKey
	BioVerifier       *biometric.Verifier
	Audit             *audit.Logger
	ChunkStore        *transfer.ChunkStore
	TransferRoot      string
	RequireDualBLAKE3 bool
	FleetPolicy       *fleet.Registry
	SandboxFS         *sandbox.ConfinedFS
	ExecSandbox       *sandbox.ExecSandbox
	ExecHandler       func(ctx context.Context, argv []string) (string, int, error)
	ADBDialLocal      func(ctx context.Context) (net.Conn, error)
	// ADBOpaqueStream must be true for the daemon to bridge an adb_connect at all. The capability, target and
	// biometric checks bind the operation the CALLER DECLARES, but the bridge then copies the bytes of the adb
	// protocol to the local adb server without looking at them, so the approved action, target and payload digest
	// are not bound to what is delivered. Until the daemon can enforce that, the default is to refuse (ErrADBOpaque).
	ADBOpaqueStream     bool
	MaxConns            int
	HandshakeTimeout    time.Duration
	FrameReadTimeout    time.Duration
	MaxTransferBytes    int64
	MaxTransferSessions int
	MaxSessionsPerToken int
	MaxPreAuthPerIP     int
	FrameWriteTimeout   time.Duration
	TransferSessionTTL  time.Duration
	NowFn               func() time.Time
}

type transferSession struct {
	mu             sync.Mutex
	id             string
	caller         string
	tokenKey       string
	scope          string
	fileSHA256     string
	fileBLAKE3     string
	fileSize       int64
	maxBytes       int64
	remainingBytes int64
	expectedChunks map[string]int
	expectedBLAKE3 map[string]string
	receivedChunks map[string]bool
	authorized     bool
	bioNonce       string
	bioKeyID       string
	bioExpiresAt   int64
	createdAt      time.Time
	expiresAt      time.Time
}

// Server is the AugShell Phase 1 PQ-mTLS daemon.
type Server struct {
	cfg      ServerConfig
	ln       net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	connSem  chan struct{}
	sessMu   sync.Mutex
	sessions map[string]*transferSession
	preMu    sync.Mutex
	preAuth  map[string]int
}

func (s *Server) maxConns() int {
	if s != nil && s.cfg.MaxConns > 0 {
		return s.cfg.MaxConns
	}
	return DefaultMaxConns
}

func (s *Server) handshakeTimeout() time.Duration {
	if s != nil && s.cfg.HandshakeTimeout > 0 {
		return s.cfg.HandshakeTimeout
	}
	return DefaultHandshakeTimeout
}

func (s *Server) frameReadTimeout() time.Duration {
	if s != nil && s.cfg.FrameReadTimeout > 0 {
		return s.cfg.FrameReadTimeout
	}
	return DefaultFrameReadTimeout
}

func (s *Server) maxTransferBytes() int64 {
	if s != nil && s.cfg.MaxTransferBytes > 0 {
		return s.cfg.MaxTransferBytes
	}
	return DefaultMaxTransferBytes
}

func (s *Server) maxTransferSessions() int {
	if s != nil && s.cfg.MaxTransferSessions > 0 {
		return s.cfg.MaxTransferSessions
	}
	return DefaultMaxTransferSessions
}

func (s *Server) maxSessionsPerToken() int {
	if s != nil && s.cfg.MaxSessionsPerToken > 0 {
		return s.cfg.MaxSessionsPerToken
	}
	return DefaultMaxSessionsPerToken
}

func (s *Server) maxPreAuthPerIP() int {
	if s != nil && s.cfg.MaxPreAuthPerIP > 0 {
		return s.cfg.MaxPreAuthPerIP
	}
	return DefaultMaxPreAuthPerIP
}

func (s *Server) frameWriteTimeout() time.Duration {
	if s != nil && s.cfg.FrameWriteTimeout > 0 {
		return s.cfg.FrameWriteTimeout
	}
	return DefaultFrameWriteTimeout
}

// peerIPKey is the per-source key of the pre-auth cap: the remote IP without port or zone, IPv4-mapped IPv6
// folded to IPv4. An address that cannot be parsed keys on its full text, so it still counts against one bucket.
func peerIPKey(c net.Conn) string {
	if c == nil {
		return ""
	}
	ra := c.RemoteAddr()
	if ra == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(ra.String())
	if err != nil {
		host = ra.String()
	}
	if ap, perr := netip.ParseAddr(host); perr == nil {
		return ap.WithZone("").Unmap().String()
	}
	return host
}

func (s *Server) acquirePreAuth(key string) bool {
	if s == nil {
		return false
	}
	s.preMu.Lock()
	defer s.preMu.Unlock()
	if s.preAuth == nil {
		s.preAuth = make(map[string]int)
	}
	if s.preAuth[key] >= s.maxPreAuthPerIP() {
		return false
	}
	s.preAuth[key]++
	return true
}

func (s *Server) releasePreAuth(key string) {
	if s == nil {
		return
	}
	s.preMu.Lock()
	defer s.preMu.Unlock()
	if s.preAuth == nil {
		return
	}
	if s.preAuth[key] <= 1 {
		delete(s.preAuth, key)
		return
	}
	s.preAuth[key]--
}

func (s *Server) transferSessionTTL() time.Duration {
	if s != nil && s.cfg.TransferSessionTTL > 0 {
		return s.cfg.TransferSessionTTL
	}
	return DefaultTransferSessionTTL
}

// StartServer validates listenAddr, starts the PQ-mTLS listener, and serves connections.
func StartServer(listenAddr string, cfg ServerConfig) (*Server, error) {
	if err := ValidateListenAddr(listenAddr); err != nil {
		return nil, err
	}
	if err := cert.ValidateNodeID(cfg.NodeID); err != nil {
		return nil, err
	}
	if cfg.CertProvider == nil && cfg.Rotator != nil {
		cfg.CertProvider = cfg.Rotator
	}
	if cfg.CA == nil || cfg.CertProvider == nil {
		return nil, errors.New("proto: CA and CertProvider/AutoRotator are required")
	}
	if cfg.NowFn == nil {
		cfg.NowFn = cfg.CA.Now
	}
	ln, err := tls.Listen("tcp", listenAddr, pq.ServerTLSConfig(cfg.CA, cfg.CertProvider))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:      cfg,
		ln:       ln,
		ctx:      ctx,
		cancel:   cancel,
		sessions: make(map[string]*transferSession),
		preAuth:  make(map[string]int),
	}
	s.connSem = make(chan struct{}, s.maxConns())
	s.wg.Add(2)
	go s.acceptLoop()
	go s.reapSessionsLoop()
	return s, nil
}

// Addr returns the bound listen address.
func (s *Server) Addr() string {
	if s == nil || s.ln == nil {
		return ""
	}
	addr := s.ln.Addr()
	if addr == nil {
		return ""
	}
	return addr.String()
}

// Close stops accepting new connections and waits for active handlers to finish.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	if s.cancel != nil {
		s.cancel()
	}
	var err error
	if s.ln != nil {
		err = s.ln.Close()
	}
	s.wg.Wait()
	s.sessMu.Lock()
	clear(s.sessions)
	s.sessMu.Unlock()
	s.preMu.Lock()
	clear(s.preAuth)
	s.preMu.Unlock()
	return err
}

func (s *Server) reapSessionsLoop() {
	if s == nil {
		return
	}
	defer s.wg.Done()
	if s.ctx == nil {
		return
	}
	interval := s.transferSessionTTL() / 2
	if interval < 25*time.Millisecond {
		interval = 25 * time.Millisecond
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.pruneExpiredSessions(s.now())
		}
	}
}

func (s *Server) now() time.Time {
	if s == nil || s.cfg.NowFn == nil {
		return time.Now().UTC()
	}
	return s.cfg.NowFn()
}

func (s *Server) pruneExpiredSessions(now time.Time) {
	if s == nil {
		return
	}
	s.sessMu.Lock()
	for k, existing := range s.sessions {
		if existing == nil || now.After(existing.expiresAt) {
			delete(s.sessions, k)
		}
	}
	s.sessMu.Unlock()
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		select {
		case s.connSem <- struct{}{}:
		case <-s.ctx.Done():
			return
		}
		c, err := s.ln.Accept()
		if err != nil {
			<-s.connSem
			return
		}
		// Per-source pre-auth cap, checked BEFORE the handshake stall: one host cannot hold every slot with silent
		// connections. The slot is returned once the peer's certificate is verified (or when the handler ends).
		key := peerIPKey(c)
		if !s.acquirePreAuth(key) {
			_ = c.Close()
			<-s.connSem
			continue
		}
		s.wg.Add(1)
		go func(conn net.Conn) {
			var once sync.Once
			releasePre := func() { once.Do(func() { s.releasePreAuth(key) }) }
			defer func() {
				if releasePre != nil {
		releasePre()
	}
				<-s.connSem
				s.wg.Done()
			}()
			s.handleConn(conn, releasePre)
		}(c)
	}
}

func (s *Server) appendAudit(caller, principal, scope, action, targetSHA, bioID, decision, reason string) (uint64, string) {
	if s == nil || s.cfg.Audit == nil {
		return 0, ""
	}
	e, err := s.cfg.Audit.Append(audit.Entry{
		CallerNodeID: caller,
		TargetNodeID: s.cfg.NodeID,
		Principal:    principal,
		Scope:        scope,
		Action:       action,
		TargetSHA256: targetSHA,
		BiometricID:  bioID,
		Decision:     decision,
		Reason:       reason,
	})
	if err != nil {
		return 0, ""
	}
	return e.Seq, e.Hash
}

func (s *Server) checkFleetPolicy(caller, scope string) error {
	if s == nil {
		return errors.New("proto: server is nil")
	}
	if s.cfg.FleetPolicy == nil {
		return nil
	}
	return s.cfg.FleetPolicy.CheckPeerScope(caller, scope)
}

func (s *Server) authorize(caller string, req Request, allowedScopes []string, action, targetSHA string) (uint64, string, error) {
	if s == nil {
		return 0, "", errors.New("proto: server is nil")
	}
	allowed := false
	for _, sc := range allowedScopes {
		if req.Scope == sc {
			allowed = true
			break
		}
	}
	bioID := ""
	if req.Biometric != nil {
		bioID = req.Biometric.KeyID
	}
	if !allowed || !capability.IsValidScope(req.Scope) {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, action, targetSHA, bioID, "DENY", "scope not allowed for method")
		return seq, h, fmt.Errorf("%w: %q", capability.ErrScopeDenied, req.Scope)
	}
	if err := s.checkFleetPolicy(caller, req.Scope); err != nil {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, action, targetSHA, bioID, "DENY", err.Error())
		return seq, h, err
	}
	if err := req.Token.Verify(s.cfg.IssuerPub, s.now(), caller, s.cfg.NodeID, req.Scope); err != nil {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, action, targetSHA, bioID, "DENY", err.Error())
		return seq, h, err
	}
	if capability.RequiresBiometric(req.Scope) {
		if req.Biometric == nil || s.cfg.BioVerifier == nil {
			seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, action, targetSHA, bioID, "DENY", ErrBiometricMissing.Error())
			return seq, h, ErrBiometricMissing
		}
		if err := s.cfg.BioVerifier.Verify(*req.Biometric, req.Scope, caller, s.cfg.NodeID, targetSHA); err != nil {
			seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, action, targetSHA, bioID, "DENY", err.Error())
			return seq, h, err
		}
	}
	seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, action, targetSHA, bioID, "ALLOW", "ok")
	return seq, h, nil
}

func setConnDeadline(ctx context.Context, c net.Conn, d time.Duration) bool {
	if ctx == nil || c == nil || ctx.Err() != nil {
		return false
	}
	_ = c.SetDeadline(time.Now().Add(d))
	if ctx.Err() != nil {
		_ = c.SetDeadline(time.Now())
		return false
	}
	return true
}

func clearConnDeadline(ctx context.Context, c net.Conn) bool {
	if ctx == nil || c == nil || ctx.Err() != nil {
		return false
	}
	_ = c.SetDeadline(time.Time{})
	if ctx.Err() != nil {
		_ = c.SetDeadline(time.Now())
		return false
	}
	return true
}

func setConnReadDeadline(ctx context.Context, c net.Conn, d time.Duration) bool {
	if ctx == nil || c == nil || ctx.Err() != nil {
		return false
	}
	_ = c.SetReadDeadline(time.Now().Add(d))
	if ctx.Err() != nil {
		_ = c.SetDeadline(time.Now())
		return false
	}
	return true
}

func setConnWriteDeadline(ctx context.Context, c net.Conn, d time.Duration) bool {
	if ctx == nil || c == nil || ctx.Err() != nil {
		return false
	}
	_ = c.SetWriteDeadline(time.Now().Add(d))
	if ctx.Err() != nil {
		_ = c.SetDeadline(time.Now())
		return false
	}
	return true
}

// reply writes one response frame to an authenticated peer under a per-frame write deadline, so a peer that
// stops reading cannot hold a handler (and its connection slot) until Server.Close.
func (s *Server) reply(c net.Conn, v any) error {
	if s == nil || !setConnWriteDeadline(s.ctx, c, s.frameWriteTimeout()) {
		return context.Canceled
	}
	return writeFrame(c, v)
}

func (s *Server) handleConn(rawConn net.Conn, releasePre func()) {
	if rawConn == nil {
		if releasePre != nil {
			releasePre()
		}
		return
	}
	defer rawConn.Close()
	if s == nil {
		if releasePre != nil {
			releasePre()
		}
		return
	}
	tc, ok := rawConn.(*tls.Conn)
	if !ok {
		return
	}
	// Server.Close cancels s.ctx and then waits for every handler. Expiry on cancellation guarantees blocked
	// handshakes, reads, writes, and idle handlers exit immediately without waiting for timeout deadlines.
	stop := context.AfterFunc(s.ctx, func() { _ = tc.SetDeadline(time.Now()) })
	defer stop()

	hsTimeout := s.handshakeTimeout()
	if !setConnDeadline(s.ctx, tc, hsTimeout) {
		return
	}
	hsCtx, hsCancel := context.WithTimeout(s.ctx, hsTimeout)
	err := tc.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		return
	}
	cs := tc.ConnectionState()
	caller, err := pq.VerifyConnectionPQ(cs, s.cfg.CA, "")
	if err != nil {
		return
	}
	if releasePre != nil {
		releasePre()
	}

	if !clearConnDeadline(s.ctx, tc) {
		return
	}
	frameTimeout := s.frameReadTimeout()
	if !setConnReadDeadline(s.ctx, tc, frameTimeout) {
		return
	}
	var req Request
	if err := readFrameDeadline(tc, &req, frameTimeout); err != nil {
		return
	}

	switch req.Method {
	case MethodWhoAmI:
		_ = s.reply(tc, Response{
			OK:           true,
			PeerNodeID:   caller,
			ServerNodeID: s.cfg.NodeID,
			PQCurve:      FormatCurveID(cs.CurveID),
		})
	case MethodExec:
		s.handleExec(tc, caller, req)
	case MethodFSRead:
		s.handleFSRead(tc, caller, req)
	case MethodTransferPlan:
		s.handleTransferPlan(tc, caller, req)
	case MethodTransferPut:
		s.handleTransferPut(tc, caller, req)
	case MethodTransferCommit:
		s.handleTransferCommit(tc, caller, req)
	case MethodTransferAbort:
		s.handleTransferAbort(tc, caller, req)
	case MethodADBConnect:
		// The read deadline stays armed through the policy checks; handleADBConnect clears it just before BridgeContext.
		s.handleADBConnect(tc, caller, req)
	default:
		_ = s.reply(tc, Response{OK: false, Error: "unknown method"})
	}
}

func (s *Server) handleExec(tc *tls.Conn, caller string, req Request) {
	if s == nil || tc == nil {
		return
	}
	norm, err := biometric.NormalizeCommand(req.Argv)
	if err != nil {
		_ = s.reply(tc, Response{OK: false, Error: err.Error()})
		return
	}
	cmdHash := biometric.HashPayload([]byte(norm))
	seq, h, err := s.authorize(caller, req, []string{
		capability.ScopeExecReadonly,
		capability.ScopeSvcStatus,
		capability.ScopeExecPrivileged,
	}, strings.Join(req.Argv, " "), cmdHash)
	if err != nil {
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	if s.cfg.ExecHandler != nil {
		stdout, code, err := s.cfg.ExecHandler(s.ctx, req.Argv)
		if err != nil {
			_ = s.reply(tc, Response{OK: false, Error: err.Error(), Stdout: stdout, ExitCode: code, AuditSeq: seq, AuditHash: h})
			return
		}
		_ = s.reply(tc, Response{OK: true, Stdout: stdout, ExitCode: code, AuditSeq: seq, AuditHash: h})
		return
	}
	if s.cfg.ExecSandbox == nil {
		_ = s.reply(tc, Response{OK: false, Error: "exec handler not configured", AuditSeq: seq, AuditHash: h})
		return
	}
	var (
		res    sandbox.ExecResult
		runErr error
	)
	if req.Scope == capability.ScopeExecPrivileged {
		res, runErr = s.cfg.ExecSandbox.RunPrivileged(s.ctx, req.Argv)
	} else {
		res, runErr = s.cfg.ExecSandbox.RunReadonly(s.ctx, req.Argv)
	}
	if runErr != nil {
		_ = s.reply(tc, Response{OK: false, Error: runErr.Error(), Stdout: res.Stdout, ExitCode: res.ExitCode, AuditSeq: seq, AuditHash: h})
		return
	}
	_ = s.reply(tc, Response{OK: true, Stdout: res.Stdout, ExitCode: res.ExitCode, AuditSeq: seq, AuditHash: h})
}

func (s *Server) handleFSRead(tc *tls.Conn, caller string, req Request) {
	if s == nil || tc == nil {
		return
	}
	if s.cfg.SandboxFS == nil {
		_ = s.reply(tc, Response{OK: false, Error: "sandbox filesystem not configured"})
		return
	}
	targetHash := biometric.HashPayload([]byte("fs_read:" + req.ReadRelPath))
	seq, h, err := s.authorize(caller, req, []string{capability.ScopeFSRead}, "fs_read:"+req.ReadRelPath, targetHash)
	if err != nil {
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	maxBytes := req.ReadMaxBytes
	if maxBytes <= 0 || maxBytes > int64(MaxFrameBytes/2) {
		maxBytes = int64(MaxFrameBytes / 2)
	}
	data, err := s.cfg.SandboxFS.ReadFile(req.ReadRelPath, maxBytes)
	if err != nil {
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	_ = s.reply(tc, Response{
		OK:         true,
		FileData:   data,
		FileSHA256: biometric.HashPayload(data),
		FileBLAKE3: blake3.Sum256Hex(data),
		AuditSeq:   seq,
		AuditHash:  h,
	})
}

func isHex64(s string) bool {
	if len(s) != 64 {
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

func bioKeyID(b *biometric.Assertion) string {
	if b == nil {
		return ""
	}
	return b.KeyID
}

func validateTransferManifest(m *transfer.Manifest, maxBytes int64) (map[string]int, error) {
	if m == nil || !isHex64(m.FileSHA256) {
		return nil, ErrManifestInvalid
	}
	if m.FileBLAKE3 != "" && !isHex64(m.FileBLAKE3) {
		return nil, ErrManifestInvalid
	}
	if m.FileSize < 0 || m.FileSize > maxBytes {
		return nil, fmt.Errorf("%w: file_size=%d exceeds cap=%d", ErrManifestInvalid, m.FileSize, maxBytes)
	}
	if m.ChunkSize <= 0 || m.ChunkSize > transfer.MaxChunkSize {
		return nil, fmt.Errorf("%w: invalid chunk_size=%d", ErrManifestInvalid, m.ChunkSize)
	}
	if len(m.Chunks) > MaxManifestChunks || (m.FileSize > 0 && len(m.Chunks) == 0) {
		return nil, fmt.Errorf("%w: invalid chunk count=%d", ErrManifestInvalid, len(m.Chunks))
	}
	expected := make(map[string]int, len(m.Chunks))
	var cursor int64
	for i, ch := range m.Chunks {
		if ch.Index != i || ch.Offset != cursor || ch.Size <= 0 || ch.Size > transfer.MaxChunkSize {
			return nil, fmt.Errorf("%w: chunk %d offset/size mismatch", ErrManifestInvalid, i)
		}
		if !isHex64(ch.SHA256) || (ch.BLAKE3 != "" && !isHex64(ch.BLAKE3)) {
			return nil, fmt.Errorf("%w: chunk %d invalid hash", ErrManifestInvalid, i)
		}
		if prev, seen := expected[ch.SHA256]; seen && prev != ch.Size {
			return nil, fmt.Errorf("%w: chunk %s conflicting sizes", ErrManifestInvalid, ch.SHA256)
		}
		expected[ch.SHA256] = ch.Size
		cursor += int64(ch.Size)
	}
	if cursor != m.FileSize {
		return nil, fmt.Errorf("%w: chunk sum %d != file_size %d", ErrManifestInvalid, cursor, m.FileSize)
	}
	return expected, nil
}

func newTransferSessionID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func (s *Server) createTransferSession(caller, tokenID, scope string, m *transfer.Manifest, expected map[string]int, missing []transfer.ChunkSpec) (*transferSession, error) {
	if s == nil || m == nil {
		return nil, ErrTransferSessionRequired
	}
	if strings.TrimSpace(caller) == "" || !capability.IsValidScope(scope) {
		return nil, ErrTransferSessionRequired
	}
	var missingBytes int64
	for _, ch := range missing {
		if ch.Size <= 0 || missingBytes > math.MaxInt64-int64(ch.Size) {
			return nil, fmt.Errorf("%w: invalid missing chunk size", ErrTransferQuotaExceeded)
		}
		missingBytes += int64(ch.Size)
	}
	maxCap := s.maxTransferBytes()
	if missingBytes > maxCap {
		return nil, fmt.Errorf("%w: missing bytes %d exceeds cap %d", ErrTransferQuotaExceeded, missingBytes, maxCap)
	}
	id, err := newTransferSessionID()
	if err != nil {
		return nil, err
	}
	expB3 := make(map[string]string, len(m.Chunks))
	for _, ch := range m.Chunks {
		if ch.BLAKE3 != "" {
			expB3[ch.SHA256] = ch.BLAKE3
		}
	}
	now := s.now()
	sess := &transferSession{
		id:             id,
		caller:         caller,
		tokenKey:       caller + "/" + tokenID,
		scope:          scope,
		fileSHA256:     m.FileSHA256,
		fileBLAKE3:     m.FileBLAKE3,
		fileSize:       m.FileSize,
		maxBytes:       missingBytes,
		remainingBytes: missingBytes,
		expectedChunks: expected,
		expectedBLAKE3: expB3,
		receivedChunks: make(map[string]bool, len(missing)),
		createdAt:      now,
		expiresAt:      now.Add(s.transferSessionTTL()),
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if s.sessions == nil {
		s.sessions = make(map[string]*transferSession)
	}
	for k, existing := range s.sessions {
		if existing == nil || now.After(existing.expiresAt) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= s.maxTransferSessions() {
		return nil, fmt.Errorf("%w: too many active transfer sessions", ErrTransferQuotaExceeded)
	}
	perToken := 0
	for _, existing := range s.sessions {
		if existing != nil && existing.tokenKey == sess.tokenKey {
			perToken++
		}
	}
	if perToken >= s.maxSessionsPerToken() {
		return nil, fmt.Errorf("%w: too many active transfer sessions for this token", ErrTransferQuotaExceeded)
	}
	s.sessions[id] = sess
	return sess, nil
}

func (s *Server) lookupTransferSession(sessionID, caller, scope string) (*transferSession, error) {
	if s == nil || sessionID == "" {
		return nil, ErrTransferSessionRequired
	}
	now := s.now()
	s.sessMu.Lock()
	sess, ok := s.sessions[sessionID]
	if ok && (sess == nil || now.After(sess.expiresAt)) {
		delete(s.sessions, sessionID)
		ok = false
		sess = nil
	}
	s.sessMu.Unlock()
	if !ok || sess == nil || sess.caller != caller || sess.scope != scope {
		return nil, ErrTransferSessionRequired
	}
	return sess, nil
}

func (s *Server) deleteTransferSession(sessionID string) {
	if s == nil || sessionID == "" {
		return
	}
	s.sessMu.Lock()
	delete(s.sessions, sessionID)
	s.sessMu.Unlock()
}

func (s *Server) authorizeAndReserveChunk(sess *transferSession, caller string, req Request) (uint64, string, int, error) {
	if s == nil || sess == nil {
		return 0, "", 0, ErrTransferSessionRequired
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()

	now := s.now()
	if now.After(sess.expiresAt) {
		s.deleteTransferSession(sess.id)
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_put:"+req.ChunkSHA256, req.ChunkSHA256, bioKeyID(req.Biometric), "DENY", ErrTransferSessionRequired.Error())
		return seq, h, 0, ErrTransferSessionRequired
	}

	var seq uint64
	var h string
	if !sess.authorized {
		var err error
		seq, h, err = s.authorize(caller, req, []string{
			capability.ScopeFSPut,
			capability.ScopeDeployBundle,
		}, "transfer_put:"+req.ChunkSHA256, sess.fileSHA256)
		if err != nil {
			return seq, h, 0, err
		}
		sess.authorized = true
		if req.Biometric != nil {
			sess.bioNonce = req.Biometric.NonceHex
			sess.bioKeyID = req.Biometric.KeyID
			sess.bioExpiresAt = req.Biometric.ExpiresAtUnix
		}
	} else {
		if req.Biometric == nil ||
			req.Biometric.NonceHex != sess.bioNonce ||
			(sess.bioKeyID != "" && req.Biometric.KeyID != sess.bioKeyID) ||
			req.Biometric.ExpiresAtUnix != sess.bioExpiresAt ||
			req.Biometric.Scope != req.Scope ||
			req.Biometric.TargetSHA256 != sess.fileSHA256 ||
			req.Biometric.CallerNodeID != caller ||
			req.Biometric.TargetNodeID != s.cfg.NodeID ||
			now.UTC().Unix() > sess.bioExpiresAt {
			seq, h, err := s.authorize(caller, req, []string{
				capability.ScopeFSPut,
				capability.ScopeDeployBundle,
			}, "transfer_put:"+req.ChunkSHA256, sess.fileSHA256)
			if err != nil {
				return seq, h, 0, err
			}
			return seq, h, 0, biometric.ErrReplayDetected
		}
		if err := s.checkFleetPolicy(caller, req.Scope); err != nil {
			seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_put:"+req.ChunkSHA256, req.ChunkSHA256, bioKeyID(req.Biometric), "DENY", err.Error())
			return seq, h, 0, err
		}
		if err := req.Token.Verify(s.cfg.IssuerPub, now, caller, s.cfg.NodeID, req.Scope); err != nil {
			seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_put:"+req.ChunkSHA256, req.ChunkSHA256, bioKeyID(req.Biometric), "DENY", err.Error())
			return seq, h, 0, err
		}
		seq, h = s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_put:"+req.ChunkSHA256, req.ChunkSHA256, bioKeyID(req.Biometric), "ALLOW", "ok")
	}

	expSize, ok := sess.expectedChunks[req.ChunkSHA256]
	if !ok {
		s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_put:"+req.ChunkSHA256, req.ChunkSHA256, bioKeyID(req.Biometric), "DENY", ErrTransferChunkUnexpected.Error())
		return seq, h, 0, ErrTransferChunkUnexpected
	}
	if s.cfg.RequireDualBLAKE3 {
		if req.ChunkBLAKE3 == "" {
			s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_put:"+req.ChunkSHA256, req.ChunkSHA256, bioKeyID(req.Biometric), "DENY", transfer.ErrMissingBLAKE3.Error())
			return seq, h, 0, transfer.ErrMissingBLAKE3
		}
		if !isHex64(req.ChunkBLAKE3) {
			s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_put:"+req.ChunkSHA256, req.ChunkSHA256, bioKeyID(req.Biometric), "DENY", transfer.ErrBadBlake3Hash.Error())
			return seq, h, 0, transfer.ErrBadBlake3Hash
		}
	}
	if expB3 := sess.expectedBLAKE3[req.ChunkSHA256]; expB3 != "" && req.ChunkBLAKE3 != expB3 {
		s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_put:"+req.ChunkSHA256, req.ChunkSHA256, bioKeyID(req.Biometric), "DENY", transfer.ErrBadBlake3Hash.Error())
		return seq, h, 0, transfer.ErrBadBlake3Hash
	}
	if sess.receivedChunks[req.ChunkSHA256] || sess.remainingBytes < int64(expSize) {
		s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_put:"+req.ChunkSHA256, req.ChunkSHA256, bioKeyID(req.Biometric), "DENY", ErrTransferQuotaExceeded.Error())
		return seq, h, 0, ErrTransferQuotaExceeded
	}
	if sess.receivedChunks == nil {
		sess.receivedChunks = make(map[string]bool)
	}
	sess.receivedChunks[req.ChunkSHA256] = true
	sess.remainingBytes -= int64(expSize)
	return seq, h, expSize, nil
}

func releaseChunkReservation(sess *transferSession, chunkSHA256 string, expSize int) {
	if sess == nil {
		return
	}
	sess.mu.Lock()
	if sess.receivedChunks[chunkSHA256] {
		delete(sess.receivedChunks, chunkSHA256)
		sess.remainingBytes += int64(expSize)
	}
	sess.mu.Unlock()
}

func (s *Server) handleTransferPlan(tc *tls.Conn, caller string, req Request) {
	if s == nil || tc == nil {
		return
	}
	if s.cfg.ChunkStore == nil || req.Manifest == nil {
		_ = s.reply(tc, Response{OK: false, Error: "chunk store and manifest required"})
		return
	}
	// Plan checks capability token without consuming the single-use commit biometric nonce.
	if req.Scope != capability.ScopeFSPut && req.Scope != capability.ScopeDeployBundle {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_plan", req.Manifest.FileSHA256, "", "DENY", capability.ErrScopeDenied.Error())
		_ = s.reply(tc, Response{OK: false, Error: capability.ErrScopeDenied.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	if err := s.checkFleetPolicy(caller, req.Scope); err != nil {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_plan", req.Manifest.FileSHA256, "", "DENY", err.Error())
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	if err := req.Token.Verify(s.cfg.IssuerPub, s.now(), caller, s.cfg.NodeID, req.Scope); err != nil {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_plan", req.Manifest.FileSHA256, "", "DENY", err.Error())
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	expectedChunks, err := validateTransferManifest(req.Manifest, s.maxTransferBytes())
	if err != nil {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_plan", req.Manifest.FileSHA256, "", "DENY", err.Error())
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	missing := s.cfg.ChunkStore.Missing(*req.Manifest)
	sess, err := s.createTransferSession(caller, req.Token.TokenID, req.Scope, req.Manifest, expectedChunks, missing)
	if err != nil {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_plan", req.Manifest.FileSHA256, "", "DENY", err.Error())
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_plan", req.Manifest.FileSHA256, "", "ALLOW", "ok")
	_ = s.reply(tc, Response{
		OK:                true,
		Missing:           missing,
		FileSHA256:        req.Manifest.FileSHA256,
		TransferSessionID: sess.id,
		SessionMaxBytes:   sess.maxBytes,
		AuditSeq:          seq,
		AuditHash:         h,
	})
}

func (s *Server) handleTransferPut(tc *tls.Conn, caller string, req Request) {
	if s == nil || tc == nil {
		return
	}
	if s.cfg.ChunkStore == nil {
		_ = s.reply(tc, Response{OK: false, Error: "chunk store not configured"})
		return
	}
	sess, sessErr := s.lookupTransferSession(req.TransferSessionID, caller, req.Scope)
	if sessErr != nil {
		// Still invoke s.authorize so unauthenticated / un-stepped-up TransferPut attempts are denied and audited consistently.
		seq, h, authErr := s.authorize(caller, req, []string{
			capability.ScopeFSPut,
			capability.ScopeDeployBundle,
		}, "transfer_put:"+req.ChunkSHA256, req.ChunkSHA256)
		if authErr != nil {
			_ = s.reply(tc, Response{OK: false, Error: authErr.Error(), AuditSeq: seq, AuditHash: h})
			return
		}
		seqDeny, hDeny := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_put:"+req.ChunkSHA256, req.ChunkSHA256, bioKeyID(req.Biometric), "DENY", sessErr.Error())
		_ = s.reply(tc, Response{OK: false, Error: sessErr.Error(), AuditSeq: seqDeny, AuditHash: hDeny})
		return
	}
	seq, h, expSize, err := s.authorizeAndReserveChunk(sess, caller, req)
	if err != nil {
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	raw, err := transfer.DecompressChunk(req.ChunkCompressed, expSize)
	if err != nil {
		releaseChunkReservation(sess, req.ChunkSHA256, expSize)
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	if len(raw) != expSize {
		releaseChunkReservation(sess, req.ChunkSHA256, expSize)
		_ = s.reply(tc, Response{OK: false, Error: fmt.Sprintf("%s: got %d bytes want %d", ErrManifestInvalid, len(raw), expSize), AuditSeq: seq, AuditHash: h})
		return
	}
	if err := s.cfg.ChunkStore.PutDual(req.ChunkSHA256, req.ChunkBLAKE3, raw); err != nil {
		releaseChunkReservation(sess, req.ChunkSHA256, expSize)
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	_ = s.reply(tc, Response{OK: true, AuditSeq: seq, AuditHash: h})
}

func sessionBioMatchesCommit(sess *transferSession, caller, nodeID string, req Request, now time.Time) bool {
	if sess == nil || req.Manifest == nil || req.Biometric == nil {
		return false
	}
	return sess.authorized &&
		sess.fileSHA256 == req.Manifest.FileSHA256 &&
		sess.fileSize == req.Manifest.FileSize &&
		(sess.fileBLAKE3 == "" || req.Manifest.FileBLAKE3 == sess.fileBLAKE3) &&
		req.Biometric.NonceHex == sess.bioNonce &&
		(sess.bioKeyID == "" || req.Biometric.KeyID == sess.bioKeyID) &&
		req.Biometric.ExpiresAtUnix == sess.bioExpiresAt &&
		req.Biometric.Scope == req.Scope &&
		req.Biometric.TargetSHA256 == sess.fileSHA256 &&
		req.Biometric.CallerNodeID == caller &&
		req.Biometric.TargetNodeID == nodeID &&
		now.UTC().Unix() <= sess.bioExpiresAt &&
		!now.After(sess.expiresAt)
}

func (s *Server) handleTransferCommit(tc *tls.Conn, caller string, req Request) {
	if s == nil || tc == nil {
		return
	}
	if s.cfg.ChunkStore == nil || req.Manifest == nil {
		_ = s.reply(tc, Response{OK: false, Error: "chunk store and manifest required"})
		return
	}
	if _, err := validateTransferManifest(req.Manifest, s.maxTransferBytes()); err != nil {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_commit:"+req.DestRelPath, req.Manifest.FileSHA256, bioKeyID(req.Biometric), "DENY", err.Error())
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	if _, err := cleanSafeDest(s.cfg.TransferRoot, req.DestRelPath); err != nil {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_commit:"+req.DestRelPath, req.Manifest.FileSHA256, bioKeyID(req.Biometric), "DENY", err.Error())
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	var seq uint64
	var h string
	sessionVerified := false
	if req.TransferSessionID != "" {
		if sess, serr := s.lookupTransferSession(req.TransferSessionID, caller, req.Scope); serr == nil {
			sess.mu.Lock()
			now := s.now()
			if sessionBioMatchesCommit(sess, caller, s.cfg.NodeID, req, now) {
				if fErr := s.checkFleetPolicy(caller, req.Scope); fErr != nil {
					seq, h = s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_commit:"+req.DestRelPath, req.Manifest.FileSHA256, bioKeyID(req.Biometric), "DENY", fErr.Error())
					sess.mu.Unlock()
					_ = s.reply(tc, Response{OK: false, Error: fErr.Error(), AuditSeq: seq, AuditHash: h})
					return
				}
				if tErr := req.Token.Verify(s.cfg.IssuerPub, now, caller, s.cfg.NodeID, req.Scope); tErr != nil {
					seq, h = s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_commit:"+req.DestRelPath, req.Manifest.FileSHA256, bioKeyID(req.Biometric), "DENY", tErr.Error())
					sess.mu.Unlock()
					_ = s.reply(tc, Response{OK: false, Error: tErr.Error(), AuditSeq: seq, AuditHash: h})
					return
				}
				seq, h = s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_commit:"+req.DestRelPath, req.Manifest.FileSHA256, bioKeyID(req.Biometric), "ALLOW", "ok")
				sessionVerified = true
			}
			sess.mu.Unlock()
		}
	}
	if !sessionVerified {
		var err error
		seq, h, err = s.authorize(caller, req, []string{
			capability.ScopeFSPut,
			capability.ScopeDeployBundle,
		}, "transfer_commit:"+req.DestRelPath, req.Manifest.FileSHA256)
		if err != nil {
			_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
			return
		}
	}
	var asmErr error
	if s.cfg.RequireDualBLAKE3 {
		asmErr = s.cfg.ChunkStore.AssembleStrictInRoot(*req.Manifest, s.cfg.TransferRoot, req.DestRelPath)
	} else {
		asmErr = s.cfg.ChunkStore.AssembleInRoot(*req.Manifest, s.cfg.TransferRoot, req.DestRelPath)
	}
	if asmErr != nil {
		_ = s.reply(tc, Response{OK: false, Error: asmErr.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	s.deleteTransferSession(req.TransferSessionID)
	_ = s.reply(tc, Response{OK: true, FileSHA256: req.Manifest.FileSHA256, FileBLAKE3: req.Manifest.FileBLAKE3, AuditSeq: seq, AuditHash: h})
}

func (s *Server) handleTransferAbort(tc *tls.Conn, caller string, req Request) {
	if s == nil || tc == nil {
		return
	}
	if req.Scope != capability.ScopeFSPut && req.Scope != capability.ScopeDeployBundle {
		_ = s.reply(tc, Response{OK: false, Error: capability.ErrScopeDenied.Error()})
		return
	}
	if err := s.checkFleetPolicy(caller, req.Scope); err != nil {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_abort", req.TransferSessionID, "", "DENY", err.Error())
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	if err := req.Token.Verify(s.cfg.IssuerPub, s.now(), caller, s.cfg.NodeID, req.Scope); err != nil {
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_abort", req.TransferSessionID, "", "DENY", err.Error())
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	sess, err := s.lookupTransferSession(req.TransferSessionID, caller, req.Scope)
	if err != nil {
		_ = s.reply(tc, Response{OK: false, Error: err.Error()})
		return
	}
	if sess.tokenKey != caller+"/"+req.Token.TokenID {
		_ = s.reply(tc, Response{OK: false, Error: ErrTransferSessionRequired.Error()})
		return
	}
	s.deleteTransferSession(sess.id)
	seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "transfer_abort", sess.fileSHA256, "", "ALLOW", "ok")
	_ = s.reply(tc, Response{OK: true, AuditSeq: seq, AuditHash: h})
}

func (s *Server) handleADBConnect(tc *tls.Conn, caller string, req Request) {
	if s == nil || tc == nil {
		return
	}
	if err := s.checkFleetPolicy(caller, req.Scope); err != nil {
		bioID := ""
		if req.Biometric != nil {
			bioID = req.Biometric.KeyID
		}
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "adb:"+req.ADBAction, req.ADBTargetSHA256, bioID, "DENY", err.Error())
		_ = s.reply(tc, Response{OK: false, Error: err.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	if !s.cfg.ADBOpaqueStream {
		bioID := ""
		if req.Biometric != nil {
			bioID = req.Biometric.KeyID
		}
		seq, h := s.appendAudit(caller, req.Token.Principal, req.Scope, "adb:"+req.ADBAction, req.ADBTargetSHA256, bioID, "DENY", ErrADBOpaque.Error())
		_ = s.reply(tc, Response{OK: false, Error: ErrADBOpaque.Error(), AuditSeq: seq, AuditHash: h})
		return
	}
	gate := &adb.PolicyGate{
		IssuerPub:   s.cfg.IssuerPub,
		BioVerifier: s.cfg.BioVerifier,
		Audit:       s.cfg.Audit,
		NowFn:       s.cfg.NowFn,
	}
	if err := gate.Authorize(adb.PolicyRequest{
		Token:        req.Token,
		CallerNodeID: caller,
		TargetNodeID: s.cfg.NodeID,
		Scope:        req.Scope,
		Action:       req.ADBAction,
		TargetSHA256: req.ADBTargetSHA256,
		Biometric:    req.Biometric,
	}); err != nil {
		_ = s.reply(tc, Response{OK: false, Error: err.Error()})
		return
	}
	if s.cfg.ADBDialLocal == nil {
		_ = s.reply(tc, Response{OK: false, Error: "adb local bridge not configured"})
		return
	}
	localADB, err := s.cfg.ADBDialLocal(s.ctx)
	if err != nil {
		_ = s.reply(tc, Response{OK: false, Error: err.Error()})
		return
	}
	defer localADB.Close()

	if err := s.reply(tc, Response{OK: true, ServerNodeID: s.cfg.NodeID, PQCurve: "X25519MLKEM768"}); err != nil {
		return
	}

	if adbBeforeBridgeHook != nil {
		adbBeforeBridgeHook(tc)
	}
	// Only now does the connection become an opaque, idle-cancellable stream: until here every read and write
	// stayed under a deadline (the policy and fleet checks above run with the frame deadline still armed).
	if !clearConnDeadline(s.ctx, tc) {
		return
	}
	adb.BridgeContext(s.ctx, tc, localADB, adb.DrainGrace)
}

// adbBeforeBridgeHook is a test seam: it runs on the server connection right before the adb_connect deadline clear.
var adbBeforeBridgeHook func(c net.Conn)

// Client connects to an augshelld peer over mandatory PQ-mTLS (X25519MLKEM768).
type Client struct {
	CA                *cert.CA
	Rotator           *cert.AutoRotator
	CertProvider      cert.CertProvider
	ExpectedServerID  string
	DialTimeout       time.Duration
	FrameReadTimeout  time.Duration
	FrameWriteTimeout time.Duration
	MaxRetries        int
	RetryDelay        time.Duration
}

func (c *Client) dialTimeout() time.Duration {
	if c != nil && c.DialTimeout > 0 {
		return c.DialTimeout
	}
	return DefaultDialTimeout
}

func (c *Client) frameReadTimeout() time.Duration {
	if c != nil && c.FrameReadTimeout > 0 {
		return c.FrameReadTimeout
	}
	return DefaultFrameReadTimeout
}

func (c *Client) frameWriteTimeout() time.Duration {
	if c != nil && c.FrameWriteTimeout > 0 {
		return c.FrameWriteTimeout
	}
	return DefaultFrameWriteTimeout
}

const (
	maxClientRetries   = 10
	maxClientRetryWait = 30 * time.Second
)

func (c *Client) maxRetries() int {
	if c == nil {
		return DefaultRPCMaxRetries
	}
	if c.MaxRetries < 0 {
		return 0
	}
	if c.MaxRetries > maxClientRetries {
		return maxClientRetries
	}
	if c.MaxRetries > 0 {
		return c.MaxRetries
	}
	return DefaultRPCMaxRetries
}

func (c *Client) retryWait(attempt int) time.Duration {
	if attempt <= 0 {
		return 0
	}
	base := c.retryDelay()
	if base > maxClientRetryWait/time.Duration(attempt) {
		return maxClientRetryWait
	}
	return base * time.Duration(attempt)
}

func (c *Client) retryDelay() time.Duration {
	if c != nil && c.RetryDelay > 0 {
		return c.RetryDelay
	}
	return DefaultRPCRetryDelay
}

func (c *Client) effectiveTimeout(ctx context.Context, maxDur time.Duration) time.Duration {
	if maxDur <= 0 {
		maxDur = DefaultFrameReadTimeout
	}
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem <= 0 {
				return time.Millisecond
			}
			if rem < maxDur {
				return rem
			}
		}
	}
	return maxDur
}

func isTransientNetErr(ctx context.Context, err error) bool {
	if err == nil || (ctx != nil && ctx.Err() != nil) || ctx == nil {
		return false
	}
	if errors.Is(err, ErrFrameTooLarge) ||
		errors.Is(err, pq.ErrNonPQHandshake) ||
		errors.Is(err, pq.ErrPeerCertMissing) ||
		errors.Is(err, cert.ErrCertExpired) ||
		errors.Is(err, cert.ErrCertNotYet) ||
		errors.Is(err, cert.ErrCertRevoked) ||
		errors.Is(err, cert.ErrCertUntrusted) ||
		errors.Is(err, cert.ErrMissingNodeID) {
		return false
	}
	var xErr x509.CertificateInvalidError
	var xAuth x509.UnknownAuthorityError
	if errors.As(err, &xErr) || errors.As(err, &xAuth) {
		return false
	}
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *Client) dial(ctx context.Context, addr string) (*tls.Conn, error) {
	if c == nil {
		return nil, errors.New("proto: client is nil")
	}
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("proto: invalid dial address")
	}
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] == 0x7f {
			return nil, errors.New("proto: dial address contains control character")
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	prov := c.CertProvider
	if prov == nil && c.Rotator != nil {
		prov = c.Rotator
	}
	if c.CA == nil || prov == nil {
		return nil, errors.New("proto: CA and CertProvider/AutoRotator are required")
	}
	dialCtx := ctx
	var cancel context.CancelFunc
	if _, hasDL := ctx.Deadline(); !hasDL {
		dialCtx, cancel = context.WithTimeout(ctx, c.dialTimeout())
	} else {
		dl, _ := ctx.Deadline()
		if time.Until(dl) > c.dialTimeout() {
			dialCtx, cancel = context.WithTimeout(ctx, c.dialTimeout())
		}
	}
	if cancel != nil {
		defer cancel()
	}
	d := &tls.Dialer{Config: pq.ClientTLSConfig(c.CA, prov, c.ExpectedServerID)}
	conn, err := d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return conn.(*tls.Conn), nil
}

func (c *Client) dialWithRetry(ctx context.Context, addr string) (*tls.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	retries := c.maxRetries()
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			wait := c.retryWait(attempt)
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil, ctx.Err()
			case <-t.C:
			}
		}
		conn, err := c.dial(ctx, addr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if !isTransientNetErr(ctx, err) {
			return nil, err
		}
	}
	return nil, lastErr
}

func isIdempotentMethod(method string) bool {
	switch method {
	case MethodWhoAmI, MethodFSRead, MethodTransferPlan, MethodTransferAbort:
		return true
	default:
		return false
	}
}

func closeTLSFast(tc *tls.Conn, fast bool) {
	if tc == nil {
		return
	}
	if fast {
		if nc := tc.NetConn(); nc != nil {
			_ = nc.Close()
		}
	}
	_ = tc.Close()
}

func (c *Client) rpcOnce(ctx context.Context, addr string, req Request, retryDial bool) (resp Response, err error) {
	if c == nil {
		return Response{}, errors.New("proto: client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var conn *tls.Conn
	if retryDial {
		conn, err = c.dialWithRetry(ctx, addr)
	} else {
		conn, err = c.dial(ctx, addr)
	}
	if err != nil {
		return Response{}, err
	}
	defer func() {
		closeTLSFast(conn, err != nil || ctx.Err() != nil)
	}()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	_ = conn.SetWriteDeadline(time.Now().Add(c.effectiveTimeout(ctx, c.frameWriteTimeout())))
	if err = writeFrame(conn, req); err != nil {
		return Response{}, err
	}
	if err = readFrameDeadline(conn, &resp, c.effectiveTimeout(ctx, c.frameReadTimeout())); err != nil {
		return Response{}, err
	}
	return resp, nil
}

func (c *Client) rpc(ctx context.Context, addr string, req Request) (Response, error) {
	if c == nil {
		return Response{}, errors.New("proto: client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !isIdempotentMethod(req.Method) {
		return c.rpcOnce(ctx, addr, req, true)
	}
	retries := c.maxRetries()
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			wait := c.retryWait(attempt)
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return Response{}, ctx.Err()
			case <-t.C:
			}
		}
		resp, err := c.rpcOnce(ctx, addr, req, false)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if !isTransientNetErr(ctx, err) {
			return Response{}, err
		}
	}
	return Response{}, lastErr
}

func (c *Client) abortTransferSession(ctx context.Context, addr string, tok capability.Token, scope, sessionID string) {
	if c == nil || sessionID == "" {
		return
	}
	abortCtx := ctx
	if abortCtx == nil || abortCtx.Err() != nil {
		abortCtx = context.Background()
	}
	aCtx, cancel := context.WithTimeout(abortCtx, 2*time.Second)
	defer cancel()
	_, _ = c.rpc(aCtx, addr, Request{
		Method:            MethodTransferAbort,
		Scope:             scope,
		Token:             tok,
		TransferSessionID: sessionID,
	})
}

// WhoAmI proves PQ-mTLS identity and returns authenticated peer info.
func (c *Client) WhoAmI(ctx context.Context, addr string) (Response, error) {
	return c.rpc(ctx, addr, Request{Method: MethodWhoAmI})
}

// Exec runs an allowlisted command under a scoped capability token and optional biometric assertion.
func (c *Client) Exec(ctx context.Context, addr string, tok capability.Token, bio *biometric.Assertion, scope string, argv []string) (Response, error) {
	return c.rpc(ctx, addr, Request{
		Method:    MethodExec,
		Scope:     scope,
		Token:     tok,
		Biometric: bio,
		Argv:      argv,
	})
}

// FSRead reads a regular file strictly inside augshelld's confined sandbox root.
func (c *Client) FSRead(ctx context.Context, addr string, tok capability.Token, relPath string, maxBytes int64) (Response, error) {
	return c.rpc(ctx, addr, Request{
		Method:       MethodFSRead,
		Scope:        capability.ScopeFSRead,
		Token:        tok,
		ReadRelPath:  relPath,
		ReadMaxBytes: maxBytes,
	})
}

// TransferFile performs a resumable, delta-deduplicated, flate-compressed upload over PQ-mTLS.
func (c *Client) TransferFile(ctx context.Context, addr string, tok capability.Token, bio *biometric.Assertion, scope, srcPath, destRelPath string, chunkSize int) (Response, int, error) {
	return c.TransferFileParallel(ctx, addr, tok, bio, scope, srcPath, destRelPath, chunkSize, 1, 0)
}

// TransferFileParallel performs a parallel multiplexed, dual SHA-256 + BLAKE3-256
// verified, resumable upload over PQ-mTLS. If abortAfterChunks > 0, the client
// stops after uploading that many chunks (simulating a Wi-Fi/5G drop) and returns
// transfer.ErrTransferInterrupted so a subsequent call resumes from remaining chunks.
func (c *Client) TransferFileParallel(ctx context.Context, addr string, tok capability.Token, bio *biometric.Assertion, scope, srcPath, destRelPath string, chunkSize, workers, abortAfterChunks int) (Response, int, error) {
	if c == nil {
		return Response{}, 0, errors.New("proto: client is nil")
	}
	if strings.TrimSpace(addr) == "" {
		return Response{}, 0, errors.New("proto: invalid dial address")
	}
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] == 0x7f {
			return Response{}, 0, errors.New("proto: dial address contains control character")
		}
	}
	if _, err := transfer.ValidateRelativeDestPath(destRelPath); err != nil {
		return Response{}, 0, ErrUnsafeDestPath
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if workers <= 0 {
		workers = 4
	}
	if workers > 8 {
		workers = 8
	}
	if abortAfterChunks > 0 {
		workers = 1
	}
	m, err := transfer.BuildManifest(srcPath, chunkSize)
	if err != nil {
		return Response{}, 0, err
	}
	planResp, err := c.rpc(ctx, addr, Request{
		Method:   MethodTransferPlan,
		Scope:    scope,
		Token:    tok,
		Manifest: &m,
	})
	if err != nil || !planResp.OK {
		return planResp, 0, err
	}
	commitOK := false
	defer func() {
		if !commitOK && planResp.TransferSessionID != "" {
			c.abortTransferSession(ctx, addr, tok, scope, planResp.TransferSessionID)
		}
	}()

	var uploaded atomic.Int64
	if len(planResp.Missing) > 0 {
		f, err := openReadOnly(srcPath)
		if err != nil {
			return Response{}, 0, err
		}
		defer f.Close()

		jobs := make(chan transfer.ChunkSpec, len(planResp.Missing))
		for _, ch := range planResp.Missing {
			jobs <- ch
		}
		close(jobs)

		var (
			wg          sync.WaitGroup
			interrupted atomic.Bool
			errMu       sync.Mutex
			firstErr    error
			failResp    Response
		)
		setErr := func(r Response, e error) {
			errMu.Lock()
			if firstErr == nil && (e != nil || !r.OK) {
				failResp = r
				firstErr = e
			}
			errMu.Unlock()
		}

		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for ch := range jobs {
					if abortAfterChunks > 0 && int(uploaded.Load()) >= abortAfterChunks {
						interrupted.Store(true)
						return
					}
					raw := make([]byte, ch.Size)
					if _, err := f.ReadAt(raw, ch.Offset); err != nil {
						setErr(Response{}, err)
						return
					}
					comp, err := transfer.CompressChunk(raw)
					if err != nil {
						setErr(Response{}, err)
						return
					}
					putResp, err := c.rpc(ctx, addr, Request{
						Method:            MethodTransferPut,
						Scope:             scope,
						Token:             tok,
						Biometric:         bio,
						TransferSessionID: planResp.TransferSessionID,
						ChunkSHA256:       ch.SHA256,
						ChunkBLAKE3:       ch.BLAKE3,
						ChunkCompressed:   comp,
					})
					if err != nil || !putResp.OK {
						setErr(putResp, err)
						return
					}
					uploaded.Add(1)
				}
			}()
		}
		wg.Wait()

		if firstErr != nil || (!failResp.OK && failResp.Error != "") {
			return failResp, int(uploaded.Load()), firstErr
		}
		if interrupted.Load() {
			return Response{}, int(uploaded.Load()), transfer.ErrTransferInterrupted
		}
	}

	commitResp, err := c.rpc(ctx, addr, Request{
		Method:            MethodTransferCommit,
		Scope:             scope,
		Token:             tok,
		Biometric:         bio,
		TransferSessionID: planResp.TransferSessionID,
		Manifest:          &m,
		DestRelPath:       destRelPath,
	})
	if err == nil && commitResp.OK {
		commitOK = true
	}
	return commitResp, int(uploaded.Load()), err
}

// DialADB opens a policy-checked, PQ-mTLS-encrypted ADB stream to the remote device.
func (c *Client) DialADB(ctx context.Context, addr string, tok capability.Token, bio *biometric.Assertion, scope, action, targetSHA256 string) (net.Conn, error) {
	if c == nil {
		return nil, errors.New("proto: client is nil")
	}
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("proto: invalid dial address")
	}
	for _, s := range []string{addr, action, targetSHA256} {
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] == 0x7f {
				return nil, errors.New("proto: control character in ADB dial parameter")
			}
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := c.dialWithRetry(ctx, addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	req := Request{
		Method:          MethodADBConnect,
		Scope:           scope,
		Token:           tok,
		Biometric:       bio,
		ADBAction:       action,
		ADBTargetSHA256: targetSHA256,
	}
	_ = conn.SetWriteDeadline(time.Now().Add(c.effectiveTimeout(ctx, c.frameWriteTimeout())))
	if err := writeFrame(conn, req); err != nil {
		stop()
		closeTLSFast(conn, true)
		return nil, err
	}
	var resp Response
	if err := readFrameDeadline(conn, &resp, c.effectiveTimeout(ctx, c.frameReadTimeout())); err != nil {
		stop()
		closeTLSFast(conn, true)
		return nil, err
	}
	stop()
	if err := ctx.Err(); err != nil {
		closeTLSFast(conn, true)
		return nil, err
	}
	if !resp.OK {
		_ = conn.Close()
		return nil, errors.New(resp.Error)
	}
	_ = conn.SetDeadline(time.Time{})
	if err := ctx.Err(); err != nil {
		closeTLSFast(conn, true)
		return nil, err
	}
	return conn, nil
}

package vpqn

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// The post-quantum layer. WireGuard (and so every stock Tailscale client) uses
// classical X25519. App-to-app traffic inside the network is additionally
// wrapped in TLS 1.3 with the hybrid X25519MLKEM768 key exchange (ML-KEM,
// FIPS 203), so recorded traffic stays secret even if X25519 is broken later.
// Classical fallback (plain X25519 inside the tunnel) is allowed only in
// PQPrefer mode and is always reported.

type PQMode int

const (
	PQRequire PQMode = iota // refuse a handshake that is not hybrid PQ
	PQPrefer                // offer PQ first, accept classical, report it
)

var pqCurves = []tls.CurveID{tls.X25519MLKEM768}
var preferCurves = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}

// NewNodeCert makes a fresh Ed25519 certificate for this node's PQ listener.
func NewNodeCert(name string) (tls.Certificate, error) {
	if name == "" || strings.TrimSpace(name) != name || len(name) > 253 || strings.ContainsAny(name, "\x00\r\n") {
		return tls.Certificate{}, errors.New("vpqn: invalid certificate node name")
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return tls.Certificate{}, errors.New("vpqn: control character in certificate node name")
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	var serialBytes [16]byte
	if _, err := rand.Read(serialBytes[:]); err != nil {
		return tls.Certificate{}, fmt.Errorf("vpqn: generate serial: %w", err)
	}
	serialBytes[0] &= 0x7f
	serial := new(big.Int).SetBytes(serialBytes[:])
	if serial.Sign() <= 0 {
		serial.SetInt64(1)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		DNSNames:     []string{name},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// Fingerprint is the SHA-256 of a certificate, used for pinning.
func Fingerprint(der []byte) string { s := sha256.Sum256(der); return hex.EncodeToString(s[:]) }

func curves(m PQMode) []tls.CurveID {
	if m == PQPrefer {
		return preferCurves
	}
	return pqCurves
}

// ServerConfig is the PQ listener's TLS config.
func ServerConfig(cert tls.Certificate, m PQMode) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, CurvePreferences: curves(m)}
}

// ClientConfig dials a PQ listener. Peer identity comes from WireGuard (the
// tunnel only delivers packets from the key the control server bound to that
// address); pin, when non-empty, also pins the server certificate.
func ClientConfig(m PQMode, pin string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   curves(m),
		InsecureSkipVerify: true, // identity checked below and by WireGuard
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 {
				return errors.New("vpqn: TLS 1.3 required")
			}
			if m != PQPrefer && !IsPQ(cs) {
				return errors.New("vpqn: peer did not negotiate hybrid post-quantum key exchange")
			}
			if len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0] == nil {
				return errors.New("vpqn: no server certificate")
			}
			if pin != "" {
				if len(pin) != 64 {
					return errors.New("vpqn: invalid certificate pin format")
				}
				for i := 0; i < 64; i++ {
					c := pin[i]
					if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
						return errors.New("vpqn: invalid certificate pin format")
					}
				}
				if subtle.ConstantTimeCompare([]byte(Fingerprint(cs.PeerCertificates[0].Raw)), []byte(pin)) != 1 {
					return errors.New("vpqn: server certificate does not match the pin")
				}
			}
			return nil
		},
	}
}

// IsPQ reports whether a finished handshake used a hybrid PQ key exchange.
func IsPQ(cs tls.ConnectionState) bool {
	return cs.CurveID == tls.X25519MLKEM768 || cs.CurveID == tls.SecP256r1MLKEM768 || cs.CurveID == tls.SecP384r1MLKEM1024
}

// Describe is a one-line, human-readable result of a handshake.
func Describe(cs tls.ConnectionState) string {
	kind := "CLASSICAL FALLBACK"
	if IsPQ(cs) {
		kind = "post-quantum hybrid"
	}
	return fmt.Sprintf("TLS %s, key exchange %s (%s), cipher %s", tlsVersion(cs.Version), cs.CurveID, kind, tls.CipherSuiteName(cs.CipherSuite))
}

func tlsVersion(v uint16) string {
	if v == tls.VersionTLS13 {
		return "1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

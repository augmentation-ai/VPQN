// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package pq provides post-quantum hybrid X25519MLKEM768 mutual TLS configs
// and direct FIPS 203 ML-KEM-768 + X25519 hybrid key agreement bound to
// VPQN/AugNet node identities using pure Go 1.27.5 stdlib cryptography.
package pq

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/augmentation-ai/augshell/pkg/cert"
)

const hybridKDFDomain = "augshell-v1-hybrid-x25519-mlkem768"

var (
	ErrNonPQHandshake  = errors.New("pq: peer did not negotiate X25519MLKEM768")
	ErrPeerCertMissing = errors.New("pq: peer presented no certificate")
)

// HybridKeyPair holds an ephemeral ML-KEM-768 decapsulation key + X25519 private key.
type HybridKeyPair struct {
	MLKEM  *mlkem.DecapsulationKey768
	X25519 *ecdh.PrivateKey
}

// HybridPublicBundle is the responder's public hybrid PQ key material.
type HybridPublicBundle struct {
	NodeID     string
	MLKEMEncap []byte
	X25519Pub  []byte
}

// HybridCiphertext is the initiator's encapsulated hybrid response.
type HybridCiphertext struct {
	InitiatorNodeID string
	MLKEMCiphertext []byte
	X25519Pub       []byte
}

// GenerateHybridKeyPair generates fresh ML-KEM-768 + X25519 keys.
func GenerateHybridKeyPair() (*HybridKeyPair, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &HybridKeyPair{MLKEM: dk, X25519: xk}, nil
}

// PublicBundle exports the public encapsulation key and X25519 public bytes.
func (k *HybridKeyPair) PublicBundle(nodeID string) (HybridPublicBundle, error) {
	if k == nil || k.MLKEM == nil || k.X25519 == nil {
		return HybridPublicBundle{}, errors.New("pq: hybrid key pair is nil or incomplete")
	}
	if err := cert.ValidateNodeID(nodeID); err != nil {
		return HybridPublicBundle{}, err
	}
	return HybridPublicBundle{
		NodeID:     nodeID,
		MLKEMEncap: k.MLKEM.EncapsulationKey().Bytes(),
		X25519Pub:  k.X25519.PublicKey().Bytes(),
	}, nil
}

// Encapsulate performs hybrid ML-KEM-768 + X25519 key agreement with responder's public bundle.
func Encapsulate(initiatorNodeID string, responder HybridPublicBundle) (sharedKey [32]byte, ct HybridCiphertext, err error) {
	if err = cert.ValidateNodeID(initiatorNodeID); err != nil {
		return sharedKey, ct, err
	}
	if err = cert.ValidateNodeID(responder.NodeID); err != nil {
		return sharedKey, ct, err
	}
	ek, err := mlkem.NewEncapsulationKey768(responder.MLKEMEncap)
	if err != nil {
		return sharedKey, ct, fmt.Errorf("pq: bad ML-KEM-768 encap key: %w", err)
	}
	respXPub, err := ecdh.X25519().NewPublicKey(responder.X25519Pub)
	if err != nil {
		return sharedKey, ct, fmt.Errorf("pq: bad X25519 pub key: %w", err)
	}
	initXPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return sharedKey, ct, err
	}
	xShared, err := initXPriv.ECDH(respXPub)
	if err != nil {
		return sharedKey, ct, err
	}
	pqShared, pqCT := ek.Encapsulate()
	ct = HybridCiphertext{
		InitiatorNodeID: initiatorNodeID,
		MLKEMCiphertext: pqCT,
		X25519Pub:       initXPriv.PublicKey().Bytes(),
	}
	sharedKey = deriveHybridKey(initiatorNodeID, responder.NodeID, pqShared, xShared, pqCT, ct.X25519Pub, responder.X25519Pub)
	return sharedKey, ct, nil
}

// Decapsulate completes hybrid ML-KEM-768 + X25519 key agreement on the responder side.
func (k *HybridKeyPair) Decapsulate(responderNodeID string, ct HybridCiphertext) ([32]byte, error) {
	var zero [32]byte
	if k == nil || k.MLKEM == nil || k.X25519 == nil {
		return zero, errors.New("pq: hybrid key pair is nil or incomplete")
	}
	if err := cert.ValidateNodeID(responderNodeID); err != nil {
		return zero, err
	}
	if err := cert.ValidateNodeID(ct.InitiatorNodeID); err != nil {
		return zero, err
	}
	pqShared, err := k.MLKEM.Decapsulate(ct.MLKEMCiphertext)
	if err != nil {
		return zero, fmt.Errorf("pq: ML-KEM-768 decapsulate failed: %w", err)
	}
	initXPub, err := ecdh.X25519().NewPublicKey(ct.X25519Pub)
	if err != nil {
		return zero, fmt.Errorf("pq: bad initiator X25519 pub: %w", err)
	}
	xShared, err := k.X25519.ECDH(initXPub)
	if err != nil {
		return zero, err
	}
	return deriveHybridKey(ct.InitiatorNodeID, responderNodeID, pqShared, xShared, ct.MLKEMCiphertext, ct.X25519Pub, k.X25519.PublicKey().Bytes()), nil
}

func deriveHybridKey(initID, respID string, pqShared, xShared, pqCT, initXPub, respXPub []byte) [32]byte {
	h := sha256.New()
	writeLP := func(b []byte) {
		var hdr [4]byte
		n := len(b)
		hdr[0] = byte(n >> 24)
		hdr[1] = byte(n >> 16)
		hdr[2] = byte(n >> 8)
		hdr[3] = byte(n)
		h.Write(hdr[:])
		h.Write(b)
	}
	writeLP([]byte(hybridKDFDomain))
	writeLP([]byte(initID))
	writeLP([]byte(respID))
	writeLP(pqShared)
	writeLP(xShared)
	writeLP(pqCT)
	writeLP(initXPub)
	writeLP(respXPub)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ServerTLSConfig returns a fail-closed TLS 1.3 X25519MLKEM768 mutual TLS server configuration.
func ServerTLSConfig(ca *cert.CA, rot cert.CertProvider) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		ClientAuth:       tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if rot == nil {
				return nil, ErrPeerCertMissing
			}
			return rot.GetCertificate()
		},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if ca == nil {
				return errors.New("pq: CA is required")
			}
			if len(rawCerts) == 0 {
				return ErrPeerCertMissing
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			_, err = ca.VerifyLeaf(leaf, "")
			return err
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if ca == nil {
				return errors.New("pq: CA is required")
			}
			if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
				return fmt.Errorf("%w: version=0x%x curve=%v", ErrNonPQHandshake, cs.Version, cs.CurveID)
			}
			if len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0] == nil {
				return ErrPeerCertMissing
			}
			_, err := ca.VerifyLeaf(cs.PeerCertificates[0], "")
			return err
		},
	}
}

// ClientTLSConfig returns a fail-closed TLS 1.3 X25519MLKEM768 mutual TLS client configuration
// bound to expectedServerNodeID (zero known_hosts / zero TOFU).
func ClientTLSConfig(ca *cert.CA, rot cert.CertProvider, expectedServerNodeID string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		InsecureSkipVerify: true, // Custom VerifyPeerCertificate enforces CA + SAN + expiry + revocation.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if rot == nil {
				return nil, ErrPeerCertMissing
			}
			return rot.GetCertificate()
		},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if ca == nil {
				return errors.New("pq: CA is required")
			}
			if len(rawCerts) == 0 {
				return ErrPeerCertMissing
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			_, err = ca.VerifyLeaf(leaf, expectedServerNodeID)
			return err
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if ca == nil {
				return errors.New("pq: CA is required")
			}
			if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
				return fmt.Errorf("%w: version=0x%x curve=%v", ErrNonPQHandshake, cs.Version, cs.CurveID)
			}
			if len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0] == nil {
				return ErrPeerCertMissing
			}
			_, err := ca.VerifyLeaf(cs.PeerCertificates[0], expectedServerNodeID)
			return err
		},
	}
}

// VerifyConnectionPQ verifies that a completed TLS connection negotiated X25519MLKEM768
// and returns the authenticated peer node ID.
func VerifyConnectionPQ(cs tls.ConnectionState, ca *cert.CA, expectedPeerNodeID string) (string, error) {
	if ca == nil {
		return "", errors.New("pq: CA is required")
	}
	if expectedPeerNodeID != "" {
		if err := cert.ValidateNodeID(expectedPeerNodeID); err != nil {
			return "", err
		}
	}
	if !cs.HandshakeComplete || cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
		return "", fmt.Errorf("%w: complete=%v version=0x%x curve=%v", ErrNonPQHandshake, cs.HandshakeComplete, cs.Version, cs.CurveID)
	}
	if len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0] == nil {
		return "", ErrPeerCertMissing
	}
	return ca.VerifyLeaf(cs.PeerCertificates[0], expectedPeerNodeID)
}

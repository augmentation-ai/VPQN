// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	mrand "math/rand"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/blake3"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

func TestW7_VPQN_W7_04_UnknownJSONFieldAndBLAKE3StrippingAndBioBinding(t *testing.T) {
	// 1. readFrameDeadline must reject unknown JSON fields.
	bad := []byte(`{"method":"whoami","evil_unknown":true}`)
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(bad)))
	buf.Write(hdr[:])
	buf.Write(bad)
	var req Request
	if err := readFrameDeadline(&buf, &req, time.Second); err == nil {
		t.Fatalf("readFrameDeadline accepted unknown JSON field")
	}

	// 2. When manifest pins chunk BLAKE3 (even if RequireDualBLAKE3=false), TransferPut cannot strip ChunkBLAKE3.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_765_000_000, 0).UTC()
	tok, err := capability.Mint(priv, "op", "node-a", "node-b", []string{capability.ScopeFSPut}, now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	chunk := []byte("hello-w7")
	chSHA := biometric.HashPayload(chunk)
	chB3 := blake3.Sum256Hex(chunk)
	bio, err := biometric.Sign(priv, "bio-k", capability.ScopeFSPut, "node-a", "node-b", chSHA, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		cfg: ServerConfig{
			NodeID:            "node-b",
			IssuerPub:         pub,
			BioVerifier:       biometric.NewVerifier(map[string]ed25519.PublicKey{"bio-k": pub}, func() time.Time { return now }),
			RequireDualBLAKE3: false,
			NowFn:             func() time.Time { return now },
		},
		sessions: map[string]*transferSession{},
	}
	sess := &transferSession{
		id:             "s1",
		caller:         "node-a",
		scope:          capability.ScopeFSPut,
		fileSHA256:     chSHA,
		fileSize:       int64(len(chunk)),
		maxBytes:       int64(len(chunk)),
		remainingBytes: int64(len(chunk)),
		expectedChunks: map[string]int{chSHA: len(chunk)},
		expectedBLAKE3: map[string]string{chSHA: chB3},
		receivedChunks: map[string]bool{},
		expiresAt:      now.Add(time.Minute),
	}
	reqPut := Request{
		Method:      MethodTransferPut,
		Scope:       capability.ScopeFSPut,
		Token:       tok,
		Biometric:   &bio,
		ChunkSHA256: chSHA,
		ChunkBLAKE3: "", // attempted strip!
	}
	if _, _, _, err := s.authorizeAndReserveChunk(sess, "node-a", reqPut); err == nil {
		t.Fatalf("authorizeAndReserveChunk allowed stripping pinned manifest BLAKE3 digest")
	}

	// 3. Subsequent chunk must bind ExpiresAtUnix & KeyID identically to chunk 1.
	bioTampered := bio
	bioTampered.ExpiresAtUnix = bio.ExpiresAtUnix + 3600
	reqTampered := Request{
		Method:      MethodTransferPut,
		Scope:       capability.ScopeFSPut,
		Token:       tok,
		Biometric:   &bioTampered,
		ChunkSHA256: chSHA,
		ChunkBLAKE3: chB3,
	}
	sess.authorized = true
	sess.bioNonce = bio.NonceHex
	sess.bioExpiresAt = bio.ExpiresAtUnix
	if _, _, _, err := s.authorizeAndReserveChunk(sess, "node-a", reqTampered); err == nil {
		t.Fatalf("authorizeAndReserveChunk accepted mutated ExpiresAtUnix on subsequent chunk")
	}
	_ = transfer.DefaultChunkSize
}

func TestW7_FuzzProtoFrameStrictJSON(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122274))
	checks := 0
	for i := 0; i < 2000; i++ {
		payload := []byte(`{"method":"whoami","unknown_w7":` + string(rune('0'+rng.Intn(10))) + `}`)
		var buf bytes.Buffer
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
		buf.Write(hdr[:])
		buf.Write(payload)
		var req Request
		if err := readFrameDeadline(&buf, &req, time.Second); err == nil {
			t.Fatalf("readFrameDeadline accepted unknown field on iter %d", i)
		}
		checks++
	}
	t.Logf("PROTO_W7_CHECKS=%d", checks)
}

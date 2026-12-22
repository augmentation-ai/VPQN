// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

func w27MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW27CommitSessionBioBinding(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	b3 := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	sess := &transferSession{
		authorized:   true,
		fileSHA256:   sha,
		fileBLAKE3:   b3,
		fileSize:     128,
		bioNonce:     "00112233445566778899aabbccddeeff",
		bioKeyID:     "hw-key-1",
		bioExpiresAt: now.Unix() + 60,
		expiresAt:    now.Add(5 * time.Minute),
	}
	goodReq := Request{
		Scope: capability.ScopeFSPut,
		Manifest: &transfer.Manifest{
			FileSHA256: sha,
			FileBLAKE3: b3,
			FileSize:   128,
		},
		Biometric: &biometric.Assertion{
			KeyID:         "hw-key-1",
			NonceHex:      sess.bioNonce,
			Scope:         capability.ScopeFSPut,
			TargetSHA256:  sha,
			CallerNodeID:  "node-a",
			TargetNodeID:  "node-b",
			ExpiresAtUnix: sess.bioExpiresAt,
		},
	}

	checks := 0
	const iters = 2500
	for i := 0; i < iters; i++ {
		if !sessionBioMatchesCommit(sess, "node-a", "node-b", goodReq, now) {
			t.Fatalf("iter %d: legitimate matching session bio rejected", i)
		}
		checks++

		tamperedKey := goodReq
		bk := *goodReq.Biometric
		bk.KeyID = "attacker-key-2"
		tamperedKey.Biometric = &bk
		if sessionBioMatchesCommit(sess, "node-a", "node-b", tamperedKey, now) {
			t.Fatalf("iter %d: tampered biometric KeyID accepted for commit session reuse", i)
		}
		checks++

		tamperedExp := goodReq
		be := *goodReq.Biometric
		be.ExpiresAtUnix = sess.bioExpiresAt + 3600
		tamperedExp.Biometric = &be
		if sessionBioMatchesCommit(sess, "node-a", "node-b", tamperedExp, now) {
			t.Fatalf("iter %d: tampered biometric ExpiresAtUnix accepted for commit session reuse", i)
		}
		checks++

		if sessionBioMatchesCommit(nil, "node-a", "node-b", goodReq, now) {
			t.Fatalf("iter %d: nil session matched commit", i)
		}
		checks++
	}
	t.Logf("PROTO_BIO_W27_CHECKS=%d", checks)
}

func TestW27ServerSessionNilAndMapSafety(t *testing.T) {
	var nilSrv *Server
	uninitSrv := &Server{cfg: ServerConfig{NodeID: "node-b"}}
	uninitSess := &transferSession{
		id:             "sess-1",
		expectedChunks: map[string]int{},
		expiresAt:      time.Now().Add(time.Minute),
	}
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	m := &transfer.Manifest{FileSHA256: sha, FileSize: 0}

	checks := 0
	const iters = 2000
	for i := 0; i < iters; i++ {
		var err error
		if w27MustPanic(t, func() { _, err = nilSrv.createTransferSession("node-a", "tok-1", capability.ScopeFSPut, m, map[string]int{}, nil) }) {
			t.Fatalf("iter %d: nil Server.createTransferSession panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: nil Server.createTransferSession returned nil err", i)
		}
		checks++

		if w27MustPanic(t, func() { _, err = uninitSrv.createTransferSession("node-a", "tok-1", capability.ScopeFSPut, m, map[string]int{}, nil) }) {
			t.Fatalf("iter %d: uninit Server.createTransferSession panicked on nil sessions map", i)
		}
		if err != nil {
			t.Fatalf("iter %d: uninit Server.createTransferSession err=%v", i, err)
		}
		clear(uninitSrv.sessions)
		checks++

		if w27MustPanic(t, func() { nilSrv.deleteTransferSession("sess-1") }) {
			t.Fatalf("iter %d: nil Server.deleteTransferSession panicked", i)
		}
		if w27MustPanic(t, func() { releaseChunkReservation(nil, sha, 10) }) {
			t.Fatalf("iter %d: releaseChunkReservation(nil, ...) panicked", i)
		}
		checks++

		if w27MustPanic(t, func() { _, _, _, err = nilSrv.authorizeAndReserveChunk(uninitSess, "node-a", Request{}) }) {
			t.Fatalf("iter %d: nil Server.authorizeAndReserveChunk panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: nil Server.authorizeAndReserveChunk returned nil err", i)
		}
		checks++

		if w27MustPanic(t, func() { err = nilSrv.checkFleetPolicy("node-a", capability.ScopeFSPut) }) {
			t.Fatalf("iter %d: nil Server.checkFleetPolicy panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: nil Server.checkFleetPolicy returned nil err", i)
		}
		if w27MustPanic(t, func() { _, _, err = nilSrv.authorize("node-a", Request{}, []string{capability.ScopeFSPut}, "act", sha) }) {
			t.Fatalf("iter %d: nil Server.authorize panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: nil Server.authorize returned nil err", i)
		}
		checks++
	}
	t.Logf("PROTO_SESS_W27_CHECKS=%d", checks)
}

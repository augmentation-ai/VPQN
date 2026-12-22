// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"encoding/binary"
	mrand "math/rand"
	"testing"
	"time"
)

func TestW1_FuzzProtoFramesAndSandboxProperty(t *testing.T) {
	rng := mrand.New(mrand.NewSource(0x5650514e0a))
	checks := 0
	for i := 0; i < 500; i++ {
		var frame []byte
		switch i % 4 {
		case 0:
			// Zero-length frame.
			frame = make([]byte, 4)
		case 1:
			// Oversized frame header (> MaxFrameBytes).
			frame = make([]byte, 4)
			binary.BigEndian.PutUint32(frame, uint32(MaxFrameBytes+1+rng.Intn(1024)))
		case 2:
			// Truncated payload.
			frame = make([]byte, 4+rng.Intn(16))
			binary.BigEndian.PutUint32(frame[:4], 64)
		default:
			// Random JSON payload within valid header length.
			n := 1 + rng.Intn(64)
			frame = make([]byte, 4+n)
			binary.BigEndian.PutUint32(frame[:4], uint32(n))
			for j := 4; j < len(frame); j++ {
				frame[j] = byte(rng.Intn(256))
			}
		}
		var req Request
		if err := readFrameDeadline(bytes.NewReader(frame), &req, 100*time.Millisecond); err == nil {
			// Rare valid JSON must still not panic on anything downstream.
			_ = req.Method
		}
		// Fuzz ValidateListenAddr never panics and refuses 22 / 5555.
		for _, bad := range []string{"127.0.0.1:22", "127.0.0.1:5555", "[::1]:22", "[::1]:5555"} {
			if err := ValidateListenAddr(bad); err == nil {
				t.Fatalf("ValidateListenAddr accepted forbidden %q", bad)
			}
		}
		checks++
	}
	t.Logf("PROTO_W1_CHECKS=%d", checks)
}

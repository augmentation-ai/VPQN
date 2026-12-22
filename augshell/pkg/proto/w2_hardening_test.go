// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math/rand"
	"net"
	"sync"
	"testing"
	"time"
)

func TestW2_VPQN_W2_09_ReadFrameRejectsDuplicateJSONKeys(t *testing.T) {
	frameBytes := func(payload string) *bytes.Reader {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
		buf := append(hdr[:], []byte(payload)...)
		return bytes.NewReader(buf)
	}

	// 1. Top-level duplicate key must be rejected.
	var msg map[string]any
	if err := readFrameDeadline(frameBytes(`{"method":"whoami","method":"exec"}`), &msg, time.Second); err == nil {
		t.Fatalf("readFrameDeadline accepted duplicate top-level JSON key")
	}

	// 2. Nested duplicate key must be rejected.
	if err := readFrameDeadline(frameBytes(`{"outer":{"k":1,"k":2}}`), &msg, time.Second); err == nil {
		t.Fatalf("readFrameDeadline accepted duplicate nested JSON key")
	}

	// 3. Duplicate key inside array object must be rejected.
	if err := readFrameDeadline(frameBytes(`{"arr":[{"x":1,"x":2}]}`), &msg, time.Second); err == nil {
		t.Fatalf("readFrameDeadline accepted duplicate JSON key in array element")
	}

	// 4. Same key name in distinct sibling objects must be allowed.
	if err := readFrameDeadline(frameBytes(`{"a":{"id":1},"b":{"id":2}}`), &msg, time.Second); err != nil {
		t.Fatalf("readFrameDeadline rejected valid sibling keys: %v", err)
	}

	// 5. Trailing garbage after JSON object must be rejected.
	if err := readFrameDeadline(frameBytes(`{"method":"whoami"}{"extra":1}`), &msg, time.Second); err == nil {
		t.Fatalf("readFrameDeadline accepted trailing JSON tokens")
	}
}

func TestW2_FuzzProtoFramesAndRaceProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122205))
	checks := 0
	const total = 500
	candidates := []string{
		`{"op":"ping","req_id":"1"}`,
		`{"op":"ping","op":"exec"}`,
		`{"nested":{"a":1,"a":2}}`,
		`{"arr":[1,2,3]}`,
		`{"a":`,
		`null`,
		`123`,
		`[]`,
		`{"a":1} trailing`,
		`{"a":"ok","b":{"c":true}}`,
	}
	for i := 0; i < total; i++ {
		raw := candidates[rng.Intn(len(candidates))]
		if rng.Intn(4) == 0 {
			b, _ := json.Marshal(map[string]any{"n": i, "ok": i%2 == 0, "s": "val"})
			raw = string(b)
		}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
		buf := append(hdr[:], []byte(raw)...)
		var dst map[string]any
		_ = readFrameDeadline(bytes.NewReader(buf), &dst, time.Second)
		checks++
	}

	// Exercise concurrent peerIPKey and ValidateListenAddr under -race.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()
			_ = peerIPKey(c1)
			if id%2 == 0 {
				_ = ValidateListenAddr("127.0.0.1:22")
			} else {
				_ = ValidateListenAddr("127.0.0.1:0")
			}
		}(g)
	}
	wg.Wait()

	t.Logf("PROTO_W2_CHECKS=%d", checks)
}

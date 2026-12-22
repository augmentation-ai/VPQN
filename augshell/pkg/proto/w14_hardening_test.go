// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"fmt"
	"math/rand"
	"testing"
)

func TestProtoW14Hardening(t *testing.T) {
	checks := 0

	// Case-fold duplicate JSON keys MUST be rejected in wire RPC framing.
	cases := []string{
		`{"method":"whoami","METHOD":"exec","argv":["id"]}`,
		`{"scope":"exec.readonly","Scope":"exec.privileged"}`,
		`{"dest_rel_path":"safe.txt","DEST_REL_PATH":"../evil"}`,
		`{"read_rel_path":"a.txt","Read_Rel_Path":"/etc/passwd"}`,
		`{"manifest":{"file_sha256":"aa","FILE_SHA256":"bb"}}`,
	}
	for _, raw := range cases {
		if err := rejectDuplicateJSONKeys([]byte(raw)); err == nil {
			t.Fatalf("RED: proto rejectDuplicateJSONKeys accepted case-fold dup: %s", raw)
		}
		checks++
	}

	// Valid distinct keys MUST still pass.
	if err := rejectDuplicateJSONKeys([]byte(`{"method":"whoami","scope":"exec.readonly"}`)); err != nil {
		t.Fatalf("rejected valid RPC JSON: %v", err)
	}
	checks++

	rng := rand.New(rand.NewSource(14012026))
	pairs := [][2]string{
		{"method", "METHOD"},
		{"scope", "Scope"},
		{"argv", "ARGV"},
		{"dest_rel_path", "Dest_Rel_Path"},
		{"chunk_sha256", "CHUNK_SHA256"},
		{"chunk_blake3", "Chunk_Blake3"},
	}
	for checks < 6000 {
		p := pairs[rng.Intn(len(pairs))]
		raw := fmt.Sprintf(`{"%s":"a","%s":"b"}`, p[0], p[1])
		if err := rejectDuplicateJSONKeys([]byte(raw)); err == nil {
			t.Fatalf("RED: accepted case-fold dup at check %d: %s", checks, raw)
		}
		checks++
	}
	t.Logf("PROTO_W14_CHECKS=%d", checks)
}

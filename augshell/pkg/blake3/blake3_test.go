// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package blake3

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func officialPattern(n int) []byte {
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = byte(i % 251)
	}
	return out
}

// TestOfficialVectors verifies our pure-Go stdlib BLAKE3-256 implementation
// against the official BLAKE3 test vectors (test_vectors.json from BLAKE3-team/BLAKE3).
func TestOfficialVectors(t *testing.T) {
	cases := []struct {
		inputLen int
		wantHex  string
	}{
		{0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"},
		{1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"},
		{2, "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63"},
		{3, "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f"},
		{63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"},
		{64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"},
		{65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"},
		{1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"},
		{1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"},
		{2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"},
		{2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"},
		{102400, "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085"},
	}

	for _, tc := range cases {
		in := officialPattern(tc.inputLen)
		got := Sum256Hex(in)
		if got != tc.wantHex {
			t.Errorf("len=%d: got %s want %s", tc.inputLen, got, tc.wantHex)
		}

		// Verify streaming chunked writes produce the exact same digest.
		h := New()
		step := 17
		for off := 0; off < len(in); off += step {
			end := off + step
			if end > len(in) {
				end = len(in)
			}
			if _, err := h.Write(in[off:end]); err != nil {
				t.Fatalf("Write len=%d: %v", tc.inputLen, err)
			}
		}
		gotStream := hex.EncodeToString(h.Sum(nil))
		if gotStream != tc.wantHex {
			t.Errorf("streaming len=%d: got %s want %s", tc.inputLen, gotStream, tc.wantHex)
		}
		// Calling Sum twice must be non-mutating and idempotent.
		gotSecond := hex.EncodeToString(h.Sum(nil))
		if gotSecond != gotStream {
			t.Errorf("Sum mutated state len=%d: %s != %s", tc.inputLen, gotSecond, gotStream)
		}
	}
}

func TestResetAndKnownString(t *testing.T) {
	h := New()
	_, _ = h.Write([]byte("augshell-phase2-blake3"))
	d1 := h.Sum(nil)
	h.Reset()
	_, _ = h.Write([]byte("augshell-phase2-blake3"))
	d2 := h.Sum(nil)
	if !bytes.Equal(d1, d2) {
		t.Fatalf("Reset mismatch: %x != %x", d1, d2)
	}
	if h.Size() != 32 || h.BlockSize() != 64 {
		t.Fatalf("unexpected hash.Hash dimensions: size=%d block=%d", h.Size(), h.BlockSize())
	}
}

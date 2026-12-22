// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"strings"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

func TestW37ProtoListenPortDigitsAndSessionIdentity(t *testing.T) {
	s := &Server{}
	m := &transfer.Manifest{
		FileSHA256: strings.Repeat("a", 64),
		ChunkSize:  1024,
		FileSize:   0,
	}
	badAddrs := []string{"127.0.0.1:+8443", "127.0.0.1:-0", "0.0.0.0:+22"}
	checks := 0
	for i := 0; i < 19000; i++ {
		switch i % 3 {
		case 0:
			addr := badAddrs[(i/3)%len(badAddrs)]
			if err := ValidateListenAddr(addr); err == nil {
				t.Fatalf("iter %d ValidateListenAddr accepted %q", i, addr)
			}
		case 1:
			if _, err := s.createTransferSession("", "tok-1", capability.ScopeFSPut, m, map[string]int{}, nil); err == nil {
				t.Fatalf("iter %d createTransferSession accepted empty caller", i)
			}
		case 2:
			if _, err := s.createTransferSession("cli", "tok-1", "invalid.scope", m, map[string]int{}, nil); err == nil {
				t.Fatalf("iter %d createTransferSession accepted invalid scope", i)
			}
		}
		checks++
	}
	if err := ValidateListenAddr("127.0.0.1:8443"); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("PROTO_W37_CHECKS=%d", checks)
}

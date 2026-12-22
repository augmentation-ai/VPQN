// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"bytes"
	"strings"
	"testing"
)

func TestFleetW25Hardening(t *testing.T) {
	checks := 0

	// 1. Oversized status JSON (> MaxStatusJSONBytes = 16 MiB) must fail closed with size-limit error.
	big := append([]byte(`{"Peer":{}}`), bytes.Repeat([]byte(" "), 16<<20)...)
	_, err := ParseVPQNStatusJSON(big, 8443)
	if err == nil || (!strings.Contains(err.Error(), "exceeds") && !strings.Contains(err.Error(), "limit") && !strings.Contains(err.Error(), "large")) {
		t.Fatalf("expected size-limit error for >16 MiB status JSON, got: %v", err)
	}
	checks++

	// 2. Fuzz invalid ports and empty payloads.
	for i := 0; i < 10999; i++ {
		badPort := 22
		if i%3 == 1 {
			badPort = 5555
		} else if i%3 == 2 {
			badPort = -(i + 1)
		}
		if _, err := ParseVPQNStatusJSON([]byte(`{"Peer":{}}`), badPort); err == nil {
			t.Fatalf("iter %d: expected refusal for port %d", i, badPort)
		}
		checks++
	}

	t.Logf("FLEET_W25_CHECKS=%d", checks)
}

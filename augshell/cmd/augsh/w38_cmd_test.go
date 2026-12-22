// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestW38AugshTimeoutAndChunkSizeBounds(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "f.bin")
	if err := os.WriteFile(src, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	checks := 0
	for i := 0; i < 20000; i++ {
		if i%2 == 0 {
			_, err := resolveRemoteSession(context.Background(), peerFlagValues{
				nodeID:  "cli",
				addr:    "127.0.0.1:8443",
				timeout: -time.Second,
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "timeout") {
				t.Fatalf("iter %d resolveRemoteSession negative timeout err=%v want timeout error", i, err)
			}
		} else {
			out.Reset()
			errBuf.Reset()
			rc := runTransferCMD([]string{"--src", src, "--dest", "f.bin", "--chunk-size", "0"}, &out, &errBuf)
			if rc != 2 || !strings.Contains(errBuf.String(), "chunk-size") {
				t.Fatalf("iter %d runTransferCMD chunk-size=0 rc=%d stderr=%q want 2/chunk-size", i, rc, errBuf.String())
			}
		}
		checks++
	}
	t.Logf("AUGSH_CMD_W38_CHECKS=%d", checks)
}

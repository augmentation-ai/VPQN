// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestW8_VPQN_W8_05_TransferWorkersAndADBMaxConnsAndBioKeyID(t *testing.T) {
	src := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(src, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"0", "-1", "9", "1000"} {
		var out, errBuf bytes.Buffer
		rc := runTransferCMD([]string{"--src", src, "--dest", "f.bin", "--workers", w}, &out, &errBuf)
		if rc != 2 {
			t.Fatalf("runTransferCMD accepted out-of-range --workers %s (rc=%d err=%s)", w, rc, errBuf.String())
		}
	}
	var out, errBuf bytes.Buffer
	rc := runADBCMD([]string{"--addr", "127.0.0.1:8443", "--server-id", "srv", "--max-conns", "-3"}, &out, &errBuf)
	if rc != 2 {
		t.Fatalf("runADBCMD accepted negative --max-conns (rc=%d err=%s)", rc, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	rc = runWhoAmICMD([]string{"--addr", "127.0.0.1:8443", "--server-id", "srv", "--bio-key-id", "bad\nkey"}, &out, &errBuf)
	if rc == 0 || !bytes.Contains(errBuf.Bytes(), []byte("bio-key-id")) {
		t.Fatalf("resolveRemoteSession did not reject control char --bio-key-id (rc=%d err=%s)", rc, errBuf.String())
	}
}

func TestW8_FuzzAugshLoopbackListen(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122284))
	bad := []string{"0.0.0.0:8080", "127.0.0.1:22", "127.0.0.1:5555", "[::1]:22", "[::1]:5555", "127.0.0.2:8080", "localhost:8080", "127.0.0.1:65536", "127.0.0.1:-1"}
	checks := 0
	for i := 0; i < 2500; i++ {
		if err := validateLoopbackListen(bad[rng.Intn(len(bad))]); err == nil {
			t.Fatalf("validateLoopbackListen accepted unsafe addr")
		}
		checks++
	}
	t.Logf("AUGSH_W8_CHECKS=%d", checks)
}

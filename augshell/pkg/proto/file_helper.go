// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"errors"
	"os"
	"strings"
	"syscall"
)

func openReadOnly(path string) (*os.File, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("proto: source path is empty")
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return nil, errors.New("proto: source path contains control character")
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("proto: source path is not a regular file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		_ = f.Close()
		return nil, errors.New("proto: source path must not be hardlinked")
	}
	return f, nil
}

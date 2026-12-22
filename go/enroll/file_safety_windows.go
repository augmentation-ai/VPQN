//go:build windows

package enroll

import (
	"errors"
	"os"
)

func openFileNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	pre, err := os.Lstat(path)
	if err == nil {
		if pre.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("symlink refused")
		}
		if !pre.Mode().IsRegular() {
			return nil, os.ErrInvalid
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	f, err := os.OpenFile(path, flag, perm)
	if err != nil {
		return nil, err
	}
	post, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !post.Mode().IsRegular() {
		_ = f.Close()
		return nil, os.ErrInvalid
	}
	if pre != nil && !os.SameFile(pre, post) {
		_ = f.Close()
		return nil, errors.New("file identity changed during open")
	}
	return f, nil
}

func fileNlink(os.FileInfo) (uint64, bool) {
	return 0, false
}

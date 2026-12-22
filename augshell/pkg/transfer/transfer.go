// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package transfer implements resumable, chunked dual SHA-256 + BLAKE3-256
// delta-deduplicated, parallel flate-compressed file transfer with atomic
// finalize using only the Go standard library.
package transfer

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/augmentation-ai/augshell/pkg/blake3"
)

const (
	DefaultChunkSize   = 64 * 1024
	MaxChunkSize       = 4 * 1024 * 1024
	MaxTransferWorkers = 64
)

var (
	ErrSymlinkRefused      = errors.New("transfer: symlink path refused")
	ErrHardlinkRefused     = errors.New("transfer: hardlinked file (nlink != 1) refused")
	ErrPathEscape          = errors.New("transfer: unsafe destination path refused")
	ErrNotRegularFile      = errors.New("transfer: non-regular file refused")
	ErrBadChunkHash        = errors.New("transfer: chunk SHA-256 mismatch")
	ErrBadBlake3Hash       = errors.New("transfer: BLAKE3-256 digest mismatch")
	ErrMissingBLAKE3       = errors.New("transfer: strict dual mode requires non-empty BLAKE3-256 digests")
	ErrBadFileHash         = errors.New("transfer: assembled file SHA-256 mismatch")
	ErrChunkMissing        = errors.New("transfer: required chunk missing from store")
	ErrInvalidHash         = errors.New("transfer: invalid SHA-256 hex digest")
	ErrDecompressOverflow  = errors.New("transfer: decompressed chunk exceeds max size")
	ErrTransferInterrupted = errors.New("transfer: transfer interrupted before completion")
)

// ChunkSpec describes one deterministic content-addressed chunk of a file
// addressed by both SHA-256 and BLAKE3-256 digests.
type ChunkSpec struct {
	Index  int    `json:"index"`
	Offset int64  `json:"offset"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
	BLAKE3 string `json:"blake3,omitempty"`
}

// Manifest is the dual-verified (SHA-256 + BLAKE3-256) cryptographic recipe
// for a chunked file transfer.
type Manifest struct {
	FileName   string      `json:"file_name"`
	FileSize   int64       `json:"file_size"`
	ChunkSize  int         `json:"chunk_size"`
	FileSHA256 string      `json:"file_sha256"`
	FileBLAKE3 string      `json:"file_blake3,omitempty"`
	Chunks     []ChunkSpec `json:"chunks"`
}

// TransferStats reports compression, deduplication, and resume accounting.
type TransferStats struct {
	TotalChunks        int   `json:"total_chunks"`
	UniqueChunks       int   `json:"unique_chunks"`
	ChunksTransferred  int64 `json:"chunks_transferred"`
	ChunksDeduplicated int64 `json:"chunks_deduplicated"`
	BytesRaw           int64 `json:"bytes_raw"`
	BytesCompressed    int64 `json:"bytes_compressed"`
	Resumed            bool  `json:"resumed"`
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func openRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	if path == "" || strings.TrimSpace(path) != path || hasPathControlChar(path) {
		return nil, nil, ErrPathEscape
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, ErrSymlinkRefused
		}
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, ErrNotRegularFile
	}
	return f, fi, nil
}

func checkSingleLink(fi os.FileInfo) error {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return ErrHardlinkRefused
	}
	return nil
}

// ValidateRelativeDestPath checks that rel is a safe relative destination path
// with no control bytes, traversal, absolute/UNC prefixes, or .chunks collision.
func ValidateRelativeDestPath(rel string) (string, error) {
	if rel == "" || len(rel) > 4096 || strings.TrimSpace(rel) != rel {
		return "", ErrPathEscape
	}
	for i := 0; i < len(rel); i++ {
		c := rel[i]
		if c < 0x20 || c == 0x7f {
			return "", ErrPathEscape
		}
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") || strings.ContainsRune(rel, '\\') {
		return "", ErrPathEscape
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." {
			return "", ErrPathEscape
		}
	}
	cleaned := filepath.Clean(rel)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", ErrPathEscape
	}
	if cleaned == ".chunks" || strings.HasPrefix(cleaned, ".chunks"+string(filepath.Separator)) {
		return "", ErrPathEscape
	}
	return cleaned, nil
}

// BuildManifest scans srcPath in one pass and builds a deterministic chunk manifest.
func BuildManifest(srcPath string, chunkSize int) (Manifest, error) {
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	if chunkSize > MaxChunkSize {
		return Manifest{}, fmt.Errorf("transfer: chunk size %d exceeds max %d", chunkSize, MaxChunkSize)
	}
	f, fi, err := openRegularNoFollow(srcPath)
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()
	if err := checkSingleLink(fi); err != nil {
		return Manifest{}, err
	}

	wholeHash := sha256.New()
	wholeBlake3 := blake3.New()
	buf := make([]byte, chunkSize)
	var chunks []ChunkSpec
	var offset int64
	idx := 0
	for {
		n, rerr := io.ReadFull(f, buf)
		if n > 0 {
			slice := buf[:n]
			wholeHash.Write(slice)
			_, _ = wholeBlake3.Write(slice)
			chunks = append(chunks, ChunkSpec{
				Index:  idx,
				Offset: offset,
				Size:   n,
				SHA256: sha256Hex(slice),
				BLAKE3: blake3.Sum256Hex(slice),
			})
			offset += int64(n)
			idx++
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			return Manifest{}, rerr
		}
	}

	return Manifest{
		FileName:   filepath.Base(srcPath),
		FileSize:   offset,
		ChunkSize:  chunkSize,
		FileSHA256: hex.EncodeToString(wholeHash.Sum(nil)),
		FileBLAKE3: hex.EncodeToString(wholeBlake3.Sum(nil)),
		Chunks:     chunks,
	}, nil
}

// CompressChunk compresses raw bytes with standard flate.
func CompressChunk(raw []byte) ([]byte, error) {
	var out bytes.Buffer
	w, err := flate.NewWriter(&out, flate.DefaultCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(raw); err != nil {
		_ = w.Close()
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// DecompressChunk inflates a flate stream while enforcing maxSize to prevent expansion DoS.
func DecompressChunk(compressed []byte, maxSize int) ([]byte, error) {
	if maxSize <= 0 || maxSize > MaxChunkSize {
		maxSize = MaxChunkSize
	}
	r := flate.NewReader(bytes.NewReader(compressed))
	defer r.Close()
	limited := io.LimitReader(r, int64(maxSize)+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSize {
		return nil, ErrDecompressOverflow
	}
	return raw, nil
}

// ChunkStore stores verified content-addressed chunks on disk under a 0700 directory.
type ChunkStore struct {
	mu  sync.RWMutex
	dir string
}

func hasPathControlChar(p string) bool {
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return true
		}
	}
	return false
}

// OpenChunkStore creates or opens a chunk store at dir.
func OpenChunkStore(dir string) (*ChunkStore, error) {
	if dir == "" || strings.TrimSpace(dir) != dir || hasPathControlChar(dir) {
		return nil, ErrPathEscape
	}
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, ErrSymlinkRefused
		}
		if !fi.IsDir() {
			return nil, errors.New("transfer: chunk store path is not a directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &ChunkStore{dir: dir}, nil
}

func (s *ChunkStore) chunkPath(hash string) (string, error) {
	if s == nil || strings.TrimSpace(s.dir) == "" {
		return "", errors.New("transfer: chunk store not initialized")
	}
	if !isHex64(hash) {
		return "", ErrInvalidHash
	}
	return filepath.Join(s.dir, hash+".chunk"), nil
}

// Has reports whether a verified chunk with the given SHA-256 exists in the store.
func (s *ChunkStore) Has(hash string) bool {
	p, err := s.chunkPath(hash)
	if err != nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular() && checkSingleLink(fi) == nil
}

// Put verifies raw matches expectedHash and persists it atomically.
func (s *ChunkStore) Put(expectedHash string, raw []byte) error {
	p, err := s.chunkPath(expectedHash)
	if err != nil {
		return err
	}
	if got := sha256Hex(raw); got != expectedHash {
		return fmt.Errorf("%w: got %s want %s", ErrBadChunkHash, got, expectedHash)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if fi, err := os.Lstat(p); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return ErrNotRegularFile
		}
		if err := checkSingleLink(fi); err != nil {
			return err
		}
		return nil
	}
	tmp, err := os.CreateTemp(s.dir, ".chunk-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// PutDual verifies raw matches both expectedSHA256 and expectedBLAKE3 (when
// provided) before persisting atomically.
func (s *ChunkStore) PutDual(expectedSHA256, expectedBLAKE3 string, raw []byte) error {
	if expectedBLAKE3 != "" {
		if !isHex64(expectedBLAKE3) {
			return ErrInvalidHash
		}
		if gotB3 := blake3.Sum256Hex(raw); gotB3 != expectedBLAKE3 {
			return fmt.Errorf("%w: got %s want %s", ErrBadBlake3Hash, gotB3, expectedBLAKE3)
		}
	}
	return s.Put(expectedSHA256, raw)
}

// Get reads a chunk and verifies its SHA-256 digest before returning it.
func (s *ChunkStore) Get(hash string) ([]byte, error) {
	p, err := s.chunkPath(hash)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, fi, err := openRegularNoFollow(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrChunkMissing
		}
		return nil, err
	}
	defer f.Close()
	if err := checkSingleLink(fi); err != nil {
		return nil, err
	}
	if fi.Size() > MaxChunkSize {
		return nil, ErrDecompressOverflow
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxChunkSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxChunkSize {
		return nil, ErrDecompressOverflow
	}
	if got := sha256Hex(raw); got != hash {
		return nil, fmt.Errorf("%w: stored chunk corrupt", ErrBadChunkHash)
	}
	return raw, nil
}

// Missing returns unique chunks from m not yet stored in s.
func (s *ChunkStore) Missing(m Manifest) []ChunkSpec {
	seen := make(map[string]struct{}, len(m.Chunks))
	var out []ChunkSpec
	for _, c := range m.Chunks {
		if !isHex64(c.SHA256) {
			continue
		}
		if _, dup := seen[c.SHA256]; dup {
			continue
		}
		seen[c.SHA256] = struct{}{}
		if !s.Has(c.SHA256) {
			out = append(out, c)
		}
	}
	return out
}

// AssembleStrict enforces mandatory dual SHA-256 + BLAKE3-256 verification
// (failing closed with ErrMissingBLAKE3 if FileBLAKE3 or any chunk BLAKE3 is omitted).
func (s *ChunkStore) AssembleStrict(m Manifest, dstPath string) error {
	if err := requireDualBLAKE3(m); err != nil {
		return err
	}
	return s.Assemble(m, dstPath)
}

func requireDualBLAKE3(m Manifest) error {
	if m.FileBLAKE3 == "" {
		return ErrMissingBLAKE3
	}
	for _, c := range m.Chunks {
		if c.BLAKE3 == "" {
			return ErrMissingBLAKE3
		}
	}
	return nil
}

// AssembleStrictInRoot enforces mandatory dual BLAKE3-256 + SHA-256 verification
// and writes strictly inside rootDir via os.Root confinement.
func (s *ChunkStore) AssembleStrictInRoot(m Manifest, rootDir, relPath string) error {
	if err := requireDualBLAKE3(m); err != nil {
		return err
	}
	return s.AssembleInRoot(m, rootDir, relPath)
}

func shortDigest(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func (s *ChunkStore) writeVerifiedManifest(m Manifest, dst *os.File) error {
	if m.FileSize < 0 {
		return ErrBadFileHash
	}
	if m.FileBLAKE3 != "" && !isHex64(m.FileBLAKE3) {
		return ErrInvalidHash
	}
	wholeHash := sha256.New()
	wholeBlake3 := blake3.New()
	var total int64
	for i, c := range m.Chunks {
		if !isHex64(c.SHA256) {
			return ErrInvalidHash
		}
		if c.Index != i || c.Offset != total || c.Size <= 0 || c.Size > MaxChunkSize {
			return fmt.Errorf("%w: chunk %d invalid index/offset/size", ErrBadChunkHash, c.Index)
		}
		raw, err := s.Get(c.SHA256)
		if err != nil {
			return fmt.Errorf("transfer: chunk %d (%s): %w", c.Index, shortDigest(c.SHA256), err)
		}
		if len(raw) != c.Size {
			return fmt.Errorf("%w: chunk %d size %d != %d", ErrBadChunkHash, c.Index, len(raw), c.Size)
		}
		if int64(len(raw)) > m.FileSize-total {
			return fmt.Errorf("%w: assembled size exceeds %d", ErrBadFileHash, m.FileSize)
		}
		if c.BLAKE3 != "" {
			if !isHex64(c.BLAKE3) {
				return ErrInvalidHash
			}
			if gotB3 := blake3.Sum256Hex(raw); gotB3 != c.BLAKE3 {
				return fmt.Errorf("%w: chunk %d got %s want %s", ErrBadBlake3Hash, c.Index, gotB3, c.BLAKE3)
			}
		}
		if _, err := dst.Write(raw); err != nil {
			return err
		}
		wholeHash.Write(raw)
		_, _ = wholeBlake3.Write(raw)
		total += int64(len(raw))
	}
	if total != m.FileSize {
		return fmt.Errorf("%w: assembled size %d != %d", ErrBadFileHash, total, m.FileSize)
	}
	if got := hex.EncodeToString(wholeHash.Sum(nil)); got != m.FileSHA256 {
		return fmt.Errorf("%w: got %s want %s", ErrBadFileHash, got, m.FileSHA256)
	}
	if m.FileBLAKE3 != "" {
		if gotB3 := hex.EncodeToString(wholeBlake3.Sum(nil)); gotB3 != m.FileBLAKE3 {
			return fmt.Errorf("%w: whole file got %s want %s", ErrBadBlake3Hash, gotB3, m.FileBLAKE3)
		}
	}
	return dst.Sync()
}

// AssembleInRoot reconstructs m into relPath strictly confined under rootDir
// using os.OpenRoot, rejecting symlinks in rootDir, every parent component, and
// the target, and refusing hardlinked or non-regular existing targets.
func (s *ChunkStore) AssembleInRoot(m Manifest, rootDir, relPath string) error {
	if s == nil || strings.TrimSpace(s.dir) == "" {
		return errors.New("transfer: chunk store not initialized")
	}
	if !isHex64(m.FileSHA256) {
		return ErrInvalidHash
	}
	if rootDir == "" || strings.TrimSpace(rootDir) != rootDir || len(rootDir) > 4096 || hasPathControlChar(rootDir) {
		return ErrPathEscape
	}
	cleaned, err := ValidateRelativeDestPath(relPath)
	if err != nil {
		return err
	}
	if fi, err := os.Lstat(rootDir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return ErrSymlinkRefused
		}
		if !fi.IsDir() {
			return errors.New("transfer: transfer root is not a directory")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(rootDir, 0o700); mkErr != nil {
			return mkErr
		}
	} else {
		return err
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return err
	}
	defer root.Close()

	parent := filepath.Dir(cleaned)
	if parent != "." {
		parts := strings.Split(filepath.ToSlash(parent), "/")
		cur := ""
		for _, p := range parts {
			if p == "" || p == "." {
				continue
			}
			if cur == "" {
				cur = p
			} else {
				cur = cur + "/" + p
			}
			if fi, err := root.Lstat(cur); err == nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					return ErrSymlinkRefused
				}
				if !fi.IsDir() {
					return errors.New("transfer: parent component is not a directory")
				}
			} else if errors.Is(err, os.ErrNotExist) {
				if mkErr := root.Mkdir(cur, 0o700); mkErr != nil {
					return mkErr
				}
			} else {
				return err
			}
		}
	}
	if fi, err := root.Lstat(cleaned); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return ErrNotRegularFile
		}
		if err := checkSingleLink(fi); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpRel := filepath.Clean(filepath.Join(parent, fmt.Sprintf(".assemble-%d-%x.tmp", os.Getpid(), rnd)))
	tmp, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpRel)
		}
	}()
	if err := s.writeVerifiedManifest(m, tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpRel, cleaned); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// Assemble reconstructs m into dstPath with per-chunk and whole-file SHA-256
// verification (plus BLAKE3-256 whenever present; use AssembleStrict to forbid
// SHA-256-only degradation) and atomic rename.
func (s *ChunkStore) Assemble(m Manifest, dstPath string) error {
	if s == nil || strings.TrimSpace(s.dir) == "" {
		return errors.New("transfer: chunk store not initialized")
	}
	if !isHex64(m.FileSHA256) {
		return ErrInvalidHash
	}
	if dstPath == "" || strings.TrimSpace(dstPath) != dstPath || len(dstPath) > 4096 || hasPathControlChar(dstPath) {
		return ErrPathEscape
	}
	if fi, err := os.Lstat(dstPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return ErrNotRegularFile
		}
		if err := checkSingleLink(fi); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dstDir := filepath.Dir(dstPath)
	if dfi, err := os.Lstat(dstDir); err == nil {
		if dfi.Mode()&os.ModeSymlink != 0 {
			return ErrSymlinkRefused
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dstDir, ".assemble-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := s.writeVerifiedManifest(m, tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// TransferParallel transfers all missing unique chunks from srcPath into store
// across workers parallel goroutines using flate compression. If abortAfterChunks > 0,
// the transfer cleanly stops after persisting that many chunks to simulate a
// mid-transfer connection drop for deterministic resume testing.
func clampTransferWorkers(workers, todoLen, abortAfterChunks int) int {
	if abortAfterChunks > 0 {
		return 1 // Deterministic fault-injection cutoff.
	}
	if workers <= 0 {
		workers = 4
	}
	if workers > MaxTransferWorkers {
		workers = MaxTransferWorkers
	}
	if todoLen > 0 && workers > todoLen {
		workers = todoLen
	}
	return workers
}

func TransferParallel(srcPath string, store *ChunkStore, workers int, chunkSize int, abortAfterChunks int) (Manifest, TransferStats, error) {
	if store == nil || strings.TrimSpace(store.dir) == "" {
		return Manifest{}, TransferStats{}, errors.New("transfer: chunk store not initialized")
	}
	if strings.TrimSpace(srcPath) == "" || hasPathControlChar(srcPath) {
		return Manifest{}, TransferStats{}, ErrPathEscape
	}
	workers = clampTransferWorkers(workers, 0, abortAfterChunks)
	m, err := BuildManifest(srcPath, chunkSize)
	if err != nil {
		return Manifest{}, TransferStats{}, err
	}
	stats := TransferStats{
		TotalChunks: len(m.Chunks),
	}

	seen := make(map[string]struct{}, len(m.Chunks))
	var todo []ChunkSpec
	var alreadyPresent int64
	for _, c := range m.Chunks {
		if !isHex64(c.SHA256) {
			continue
		}
		if _, dup := seen[c.SHA256]; dup {
			stats.ChunksDeduplicated++
			continue
		}
		seen[c.SHA256] = struct{}{}
		stats.UniqueChunks++
		if store.Has(c.SHA256) {
			alreadyPresent++
			stats.ChunksDeduplicated++
			continue
		}
		todo = append(todo, c)
	}
	if alreadyPresent > 0 {
		stats.Resumed = true
	}
	if len(todo) == 0 {
		return m, stats, nil
	}
	workers = clampTransferWorkers(workers, len(todo), abortAfterChunks)

	srcFile, _, err := openRegularNoFollow(srcPath)
	if err != nil {
		return m, stats, err
	}
	defer srcFile.Close()

	jobs := make(chan ChunkSpec, len(todo))
	for _, c := range todo {
		jobs <- c
	}
	close(jobs)

	var (
		wg          sync.WaitGroup
		transferred atomic.Int64
		bytesRaw    atomic.Int64
		bytesComp   atomic.Int64
		interrupted atomic.Bool
		errMu       sync.Mutex
		firstErr    error
	)
	setErr := func(e error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
		}
		errMu.Unlock()
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				if abortAfterChunks > 0 && int(transferred.Load()) >= abortAfterChunks {
					interrupted.Store(true)
					return
				}
				raw := make([]byte, c.Size)
				if _, err := srcFile.ReadAt(raw, c.Offset); err != nil {
					setErr(err)
					return
				}
				comp, err := CompressChunk(raw)
				if err != nil {
					setErr(err)
					return
				}
				decoded, err := DecompressChunk(comp, m.ChunkSize)
				if err != nil {
					setErr(err)
					return
				}
				if err := store.Put(c.SHA256, decoded); err != nil {
					setErr(err)
					return
				}
				transferred.Add(1)
				bytesRaw.Add(int64(len(raw)))
				bytesComp.Add(int64(len(comp)))
			}
		}()
	}
	wg.Wait()

	stats.ChunksTransferred = transferred.Load()
	stats.BytesRaw = bytesRaw.Load()
	stats.BytesCompressed = bytesComp.Load()

	if firstErr != nil {
		return m, stats, firstErr
	}
	if interrupted.Load() {
		return m, stats, ErrTransferInterrupted
	}
	return m, stats, nil
}

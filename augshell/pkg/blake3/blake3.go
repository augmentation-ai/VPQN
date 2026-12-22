// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package blake3 implements the official BLAKE3-256 cryptographic hash function
// using strictly the Go standard library (zero external dependencies).
// Specification: https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf
package blake3

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"math/bits"
)

const (
	// Size is the size of a BLAKE3-256 digest in bytes.
	Size = 32
	// BlockSize is the internal compression block size in bytes.
	BlockSize = 64
	// ChunkSize is the BLAKE3 leaf chunk size in bytes.
	ChunkSize = 1024

	flagChunkStart uint32 = 1 << 0
	flagChunkEnd   uint32 = 1 << 1
	flagParent     uint32 = 1 << 2
	flagRoot       uint32 = 1 << 3
)

var iv = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var msgPermutation = [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

func g(state *[16]uint32, a, b, c, d int, mx, my uint32) {
	state[a] = state[a] + state[b] + mx
	state[d] = bits.RotateLeft32(state[d]^state[a], -16)
	state[c] = state[c] + state[d]
	state[b] = bits.RotateLeft32(state[b]^state[c], -12)
	state[a] = state[a] + state[b] + my
	state[d] = bits.RotateLeft32(state[d]^state[a], -8)
	state[c] = state[c] + state[d]
	state[b] = bits.RotateLeft32(state[b]^state[c], -7)
}

func round(state *[16]uint32, m *[16]uint32) {
	// Columns.
	g(state, 0, 4, 8, 12, m[0], m[1])
	g(state, 1, 5, 9, 13, m[2], m[3])
	g(state, 2, 6, 10, 14, m[4], m[5])
	g(state, 3, 7, 11, 15, m[6], m[7])
	// Diagonals.
	g(state, 0, 5, 10, 15, m[8], m[9])
	g(state, 1, 6, 11, 12, m[10], m[11])
	g(state, 2, 7, 8, 13, m[12], m[13])
	g(state, 3, 4, 9, 14, m[14], m[15])
}

func permute(m *[16]uint32) {
	var p [16]uint32
	for i := 0; i < 16; i++ {
		p[i] = m[msgPermutation[i]]
	}
	*m = p
}

func compress(cv [8]uint32, blockWords [16]uint32, counter uint64, blockLen uint32, flags uint32) [16]uint32 {
	state := [16]uint32{
		cv[0], cv[1], cv[2], cv[3],
		cv[4], cv[5], cv[6], cv[7],
		iv[0], iv[1], iv[2], iv[3],
		uint32(counter), uint32(counter >> 32), blockLen, flags,
	}
	m := blockWords
	round(&state, &m)
	permute(&m)
	round(&state, &m)
	permute(&m)
	round(&state, &m)
	permute(&m)
	round(&state, &m)
	permute(&m)
	round(&state, &m)
	permute(&m)
	round(&state, &m)
	permute(&m)
	round(&state, &m)

	for i := 0; i < 8; i++ {
		state[i] ^= state[i+8]
		state[i+8] ^= cv[i]
	}
	return state
}

func first8Words(state [16]uint32) [8]uint32 {
	return [8]uint32{
		state[0], state[1], state[2], state[3],
		state[4], state[5], state[6], state[7],
	}
}

func wordsFromLittleEndianBytes(b []byte) [16]uint32 {
	var padded [BlockSize]byte
	copy(padded[:], b)
	var out [16]uint32
	for i := 0; i < 16; i++ {
		out[i] = binary.LittleEndian.Uint32(padded[i*4 : i*4+4])
	}
	return out
}

type output struct {
	inputCV    [8]uint32
	blockWords [16]uint32
	counter    uint64
	blockLen   uint32
	flags      uint32
}

func (o output) chainingValue() [8]uint32 {
	return first8Words(compress(o.inputCV, o.blockWords, o.counter, o.blockLen, o.flags))
}

func (o output) rootHashBytes() [Size]byte {
	words := compress(o.inputCV, o.blockWords, 0, o.blockLen, o.flags|flagRoot)
	var out [Size]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], words[i])
	}
	return out
}

type chunkState struct {
	cv               [8]uint32
	chunkCounter     uint64
	block            [BlockSize]byte
	blockLen         uint8
	blocksCompressed uint8
	flags            uint32
}

func newChunkState(key [8]uint32, chunkCounter uint64, flags uint32) chunkState {
	return chunkState{
		cv:           key,
		chunkCounter: chunkCounter,
		flags:        flags,
	}
}

func (c *chunkState) len() int {
	return BlockSize*int(c.blocksCompressed) + int(c.blockLen)
}

func (c *chunkState) startFlag() uint32 {
	if c.blocksCompressed == 0 {
		return flagChunkStart
	}
	return 0
}

func (c *chunkState) update(input []byte) {
	for len(input) > 0 {
		if int(c.blockLen) == BlockSize {
			blockWords := wordsFromLittleEndianBytes(c.block[:])
			c.cv = first8Words(compress(c.cv, blockWords, c.chunkCounter, BlockSize, c.flags|c.startFlag()))
			c.blocksCompressed++
			c.block = [BlockSize]byte{}
			c.blockLen = 0
		}
		want := BlockSize - int(c.blockLen)
		if want > len(input) {
			want = len(input)
		}
		copy(c.block[c.blockLen:], input[:want])
		c.blockLen += uint8(want)
		input = input[want:]
	}
}

func (c *chunkState) output() output {
	return output{
		inputCV:    c.cv,
		blockWords: wordsFromLittleEndianBytes(c.block[:c.blockLen]),
		counter:    c.chunkCounter,
		blockLen:   uint32(c.blockLen),
		flags:      c.flags | c.startFlag() | flagChunkEnd,
	}
}

func parentOutput(leftCV, rightCV [8]uint32, key [8]uint32, flags uint32) output {
	var blockWords [16]uint32
	copy(blockWords[:8], leftCV[:])
	copy(blockWords[8:], rightCV[:])
	return output{
		inputCV:    key,
		blockWords: blockWords,
		counter:    0,
		blockLen:   BlockSize,
		flags:      flagParent | flags,
	}
}

func parentCV(leftCV, rightCV [8]uint32, key [8]uint32, flags uint32) [8]uint32 {
	return parentOutput(leftCV, rightCV, key, flags).chainingValue()
}

// Hasher computes streaming BLAKE3-256 digests and implements hash.Hash.
type Hasher struct {
	chunk      chunkState
	key        [8]uint32
	cvStack    [54][8]uint32
	cvStackLen uint8
	flags      uint32
}

var _ hash.Hash = (*Hasher)(nil)

// New returns a new BLAKE3-256 Hasher.
func New() *Hasher {
	h := &Hasher{key: iv}
	h.Reset()
	return h
}

func (h *Hasher) ensureInit() {
	if h == nil {
		return
	}
	var zeroKey [8]uint32
	if h.key == zeroKey {
		h.key = iv
		h.chunk = newChunkState(h.key, 0, h.flags)
		h.cvStackLen = 0
	}
}

// Reset restores h to its initial empty state.
func (h *Hasher) Reset() {
	if h == nil {
		return
	}
	var zeroKey [8]uint32
	if h.key == zeroKey {
		h.key = iv
	}
	h.chunk = newChunkState(h.key, 0, h.flags)
	h.cvStackLen = 0
}

// Size returns 32 (BLAKE3-256 digest length in bytes).
func (h *Hasher) Size() int { return Size }

// BlockSize returns 64 (BLAKE3 compression block size in bytes).
func (h *Hasher) BlockSize() int { return BlockSize }

func (h *Hasher) pushStack(cv [8]uint32) {
	if h == nil || int(h.cvStackLen) >= len(h.cvStack) {
		return
	}
	h.cvStack[h.cvStackLen] = cv
	h.cvStackLen++
}

func (h *Hasher) popStack() [8]uint32 {
	if h == nil || h.cvStackLen == 0 {
		return [8]uint32{}
	}
	h.cvStackLen--
	return h.cvStack[h.cvStackLen]
}

func (h *Hasher) addChunkChainingValue(newCV [8]uint32, totalChunks uint64) {
	if h == nil {
		return
	}
	for totalChunks&1 == 0 && h.cvStackLen > 0 {
		newCV = parentCV(h.popStack(), newCV, h.key, h.flags)
		totalChunks >>= 1
	}
	h.pushStack(newCV)
}

// Write absorbs p into the running BLAKE3-256 hash.
func (h *Hasher) Write(p []byte) (int, error) {
	if h == nil {
		return 0, errors.New("blake3: nil hasher")
	}
	h.ensureInit()
	origLen := len(p)
	for len(p) > 0 {
		if h.chunk.len() == ChunkSize {
			cv := h.chunk.output().chainingValue()
			totalChunks := h.chunk.chunkCounter + 1
			h.addChunkChainingValue(cv, totalChunks)
			h.chunk = newChunkState(h.key, totalChunks, h.flags)
		}
		want := ChunkSize - h.chunk.len()
		if want > len(p) {
			want = len(p)
		}
		h.chunk.update(p[:want])
		p = p[want:]
	}
	return origLen, nil
}

// Sum appends the current 32-byte BLAKE3-256 digest to b without mutating h.
func (h *Hasher) Sum(b []byte) []byte {
	if h == nil {
		return b
	}
	h.ensureInit()
	out := h.chunk.output()
	parentNodesRemaining := int(h.cvStackLen)
	for parentNodesRemaining > 0 {
		parentNodesRemaining--
		out = parentOutput(h.cvStack[parentNodesRemaining], out.chainingValue(), h.key, h.flags)
	}
	digest := out.rootHashBytes()
	return append(b, digest[:]...)
}

// Sum256 returns the BLAKE3-256 digest of data.
func Sum256(data []byte) [Size]byte {
	h := New()
	_, _ = h.Write(data)
	var out [Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Sum256Hex returns the lowercase 64-character hex BLAKE3-256 digest of data.
func Sum256Hex(data []byte) string {
	sum := Sum256(data)
	return hex.EncodeToString(sum[:])
}

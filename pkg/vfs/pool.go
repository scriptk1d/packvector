// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import "sync"

const (
	// SmallBufSize is the pooled buffer size for small archive entries (< 256 KiB).
	SmallBufSize = 32 << 10

	// LargeBufSize is the pooled buffer size for streaming large entries (>= 256 KiB).
	LargeBufSize = 1 << 20
)

var (
	smallBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, SmallBufSize)
			return &b
		},
	}
	largeBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, LargeBufSize)
			return &b
		},
	}
)

// GetSmallBuf borrows a 32 KiB byte slice from the global pool.
func GetSmallBuf() []byte {
	bp := smallBufPool.Get().(*[]byte)
	return (*bp)[:SmallBufSize]
}

// PutSmallBuf returns a 32 KiB byte slice back to the global pool.
func PutSmallBuf(b []byte) {
	if cap(b) < SmallBufSize {
		return
	}
	full := b[:SmallBufSize]
	smallBufPool.Put(&full)
}

// GetLargeBuf borrows a 1 MiB byte slice from the global pool.
func GetLargeBuf() []byte {
	bp := largeBufPool.Get().(*[]byte)
	return (*bp)[:LargeBufSize]
}

// PutLargeBuf returns a 1 MiB byte slice back to the global pool.
func PutLargeBuf(b []byte) {
	if cap(b) < LargeBufSize {
		return
	}
	full := b[:LargeBufSize]
	largeBufPool.Put(&full)
}

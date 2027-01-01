// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux

package vfs

import "errors"

// BatchWriteOp describes a single positioned write submitted in a batch.
type BatchWriteOp struct {
	Fd     int
	Data   []byte
	Offset int64
}

// BatchReadOp describes a single positioned read submitted in a batch.
type BatchReadOp struct {
	Fd     int
	Buf    []byte
	Offset int64
	N      int
}

// BatchFileIO is a portable stub on non-Linux platforms where io_uring is unavailable.
type BatchFileIO struct{}

func NewBatchFileIO(_ uint32) (*BatchFileIO, error) { return &BatchFileIO{}, nil }
func (b *BatchFileIO) UsingIOUring() bool           { return false }
func (b *BatchFileIO) Close() error                 { return nil }
func (b *BatchFileIO) WriteFilesBatch(_ []BatchWriteOp) error {
	return errors.New("vfs: BatchFileIO requires Linux")
}
func (b *BatchFileIO) ReadRangesBatch(_ []BatchReadOp) error {
	return errors.New("vfs: BatchFileIO requires Linux")
}

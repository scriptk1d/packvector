// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"context"
	"io"
)

// EncryptionMode specifies the encryption scheme applied when creating new archives.
type EncryptionMode uint8

const (
	EncryptNone EncryptionMode = iota
	EncryptAES256
)

// WriterCaps advertises capabilities of a writable FormatDriver to the UI and CLI.
type WriterCaps struct {
	FormatID           string
	MinLevel           int
	MaxLevel           int
	DefaultLevel       int
	SupportsEncryption bool
	SupportsSplitVol   bool
	PreservesPOSIX     bool
}

// ArchiveWriter is the sequential entry creation contract supported by writable archive containers.
type ArchiveWriter interface {
	io.Closer

	// CreateEntry appends an entry header and returns a stream for writing uncompressed payload bytes.
	CreateEntry(ctx context.Context, hdr EntryHeader) (io.WriteCloser, error)

	// SetComment records an archive-level comment when supported by the format.
	SetComment(comment string) error
}

// BatchItem describes one input source scheduled for archive packing.
type BatchItem struct {
	Header EntryHeader
	Open   func(ctx context.Context) (io.ReadCloser, error)
}

// BatchArchiveWriter is an optional high-throughput extension implemented by random-access writers
// (such as ZIP) to compress and encrypt entries concurrently across worker goroutines.
type BatchArchiveWriter interface {
	ArchiveWriter
	WriteBatch(ctx context.Context, items <-chan BatchItem, onBytes func(rawDelta, compDelta int64)) error
}

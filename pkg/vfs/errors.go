// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vfs

import (
	"errors"
	"fmt"
)

var (
	// ErrUnsupportedFormat indicates no registered FormatDriver matched the input archive.
	ErrUnsupportedFormat = errors.New("vfs: unsupported archive format")

	// ErrReadOnlyFormat indicates the target format does not support archive creation.
	ErrReadOnlyFormat = errors.New("vfs: archive format is read-only")

	// ErrPasswordRequired indicates an encrypted header or entry requires a password.
	ErrPasswordRequired = errors.New("vfs: password required")

	// ErrInvalidPassword indicates the supplied password failed verification or MAC authentication.
	ErrInvalidPassword = errors.New("vfs: invalid password or corrupted ciphertext")

	// ErrMissingVolume indicates a multi-volume archive is missing a required part.
	ErrMissingVolume = errors.New("vfs: missing multi-volume part")

	// ErrEntryNotFound indicates the requested path or EntryID does not exist in the archive.
	ErrEntryNotFound = errors.New("vfs: entry not found")

	// ErrCorruptArchive indicates structural or checksum corruption in the archive stream.
	ErrCorruptArchive = errors.New("vfs: corrupt archive data")
)

// VolumeError reports a missing or unreadable part in a split archive sequence.
type VolumeError struct {
	VolumeName string
	Index      int
	Err        error
}

func (e *VolumeError) Error() string {
	return fmt.Sprintf("vfs: volume #%d (%s): %v", e.Index, e.VolumeName, e.Err)
}

func (e *VolumeError) Unwrap() error {
	if e.Err != nil {
		return e.Err
	}
	return ErrMissingVolume
}

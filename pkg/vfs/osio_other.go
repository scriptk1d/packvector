// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux && !darwin

package vfs

import "os"

func AdviseSequential(_ *os.File, _, _ int64)                      {}
func AdviseRandom(_ *os.File)                                      {}
func AdviseDontNeed(_ *os.File, _, _ int64)                        {}
func PreallocateFile(_ *os.File, _ int64) error                    { return nil }
func CopyFileRange(_, _ *os.File, _ int64) (int64, bool)           { return 0, false }
func CopyFileRangeAt(_, _ *os.File, _, _ int64) (int64, bool)      { return 0, false }
func CloneFile(_, _ *os.File) bool                                 { return false }
func CloneFileRange(_, _ *os.File, _, _, _ int64) bool             { return false }
func ScanSparseExtents(_ *os.File, _ int64) ([]SparseExtent, bool) { return nil, false }

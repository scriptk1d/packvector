// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux && !darwin

package security

func ReadSafeUserXattrs(string) map[string][]byte     { return nil }
func RestoreSafeUserXattrs(string, map[string][]byte) {}

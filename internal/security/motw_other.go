// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !windows && !darwin && !linux

package security

func CaptureOriginStamp(string) OriginStamp { return OriginStamp{} }
func ApplyOriginStamp(string, OriginStamp)  {}

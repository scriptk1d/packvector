// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package security

// OriginStamp holds OS-specific Mark-of-the-Web (MotW) / provenance metadata
// read from a source archive so extracted files inherit the same trust boundary.
type OriginStamp struct {
	ZoneIdentifier []byte // Windows NTFS :Zone.Identifier Alternate Data Stream
	Quarantine     []byte // macOS com.apple.quarantine extended attribute
	OriginURL      []byte // Linux user.xdg.origin.url extended attribute
	ReferrerURL    []byte // Linux user.xdg.referrer.url extended attribute
}

// Empty reports whether the stamp carries no provenance metadata.
func (s OriginStamp) Empty() bool {
	return len(s.ZoneIdentifier) == 0 && len(s.Quarantine) == 0 &&
		len(s.OriginURL) == 0 && len(s.ReferrerURL) == 0
}

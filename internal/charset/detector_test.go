// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package charset

import (
	"slices"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func TestSupportedEncodingsCatalog(t *testing.T) {
	got := SupportedEncodings()
	required := []string{
		EncodingAuto,
		EncodingUTF8,
		EncodingGB18030,
		EncodingShiftJIS,
		EncodingEUCJP,
		EncodingISO2022JP,
		EncodingBig5,
		EncodingEUCKR,
		EncodingCP437,
		EncodingCP850,
		EncodingWin1252,
		EncodingWin1250,
		EncodingWin1251,
		EncodingCP866,
		EncodingKOI8R,
		EncodingMacintosh,
	}
	for _, want := range required {
		if !slices.Contains(got, want) {
			t.Fatalf("SupportedEncodings() missing %q: %v", want, got)
		}
	}
}

func TestDetectBestAndDecodeMultiEncodingMatrix(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		flags    vfs.EntryFlags
		wantEnc  string
		wantPath string
	}{
		{
			name:     "utf8_cjk_unflagged",
			raw:      "\u4e2d\u6587\u6d4b\u8bd5.txt",
			wantEnc:  EncodingUTF8,
			wantPath: "\u4e2d\u6587\u6d4b\u8bd5.txt",
		},
		{
			name:     "utf8_german_unflagged",
			raw:      "Pr\u00fcfung_B\u00fcro.txt",
			wantEnc:  EncodingUTF8,
			wantPath: "Pr\u00fcfung_B\u00fcro.txt",
		},
		{
			name:     "utf8_russian_unflagged",
			raw:      "\u0414\u043e\u043a\u0443\u043c\u0435\u043d\u0442.txt",
			wantEnc:  EncodingUTF8,
			wantPath: "\u0414\u043e\u043a\u0443\u043c\u0435\u043d\u0442.txt",
		},
		{
			name:     "gb18030_standard",
			raw:      "\xd6\xd0\xce\xc4\xb2\xe2\xca\xd4_\xcb\xb5\xc3\xf7\xce\xc4\xb5\xb5.txt",
			wantEnc:  EncodingGB18030,
			wantPath: "\u4e2d\u6587\u6d4b\u8bd5_\u8bf4\u660e\u6587\u6863.txt",
		},
		{
			name:     "gb18030_2byte_valid_utf8_collision",
			raw:      "\xc4\xb3\xc8\xab\xca\xb5\xce\xaa.txt",
			wantEnc:  EncodingGB18030,
			wantPath: "\u67d0\u5168\u5b9e\u4e3a.txt",
		},
		{
			name:     "shift_jis_0x5c_trail_backslash",
			raw:      "\x95\x5c.txt",
			wantEnc:  EncodingShiftJIS,
			wantPath: "\u8868.txt",
		},
		{
			name:     "shift_jis_dir_and_0x5c_trail",
			raw:      "docs\\\x93\xfa\x96{\x8c\xea\x82\xcc\x95\x5c\x8e\xa6.txt",
			wantEnc:  EncodingShiftJIS,
			wantPath: "docs/\u65e5\u672c\u8a9e\u306e\u8868\u793a.txt",
		},
		{
			name:     "euc_jp_kanji_and_kana",
			raw:      "\xc6\xfc\xcb\xdc\xb8\xec\xa4\xce\xa5\xc6\xa5\xb9\xa5\xc8.txt",
			wantEnc:  EncodingEUCJP,
			wantPath: "\u65e5\u672c\u8a9e\u306e\u30c6\u30b9\u30c8.txt",
		},
		{
			name:     "iso2022_jp_7bit_escape",
			raw:      "\x1b$BF|K\x5c8l%U%!%$%k\x1b(B.txt",
			wantEnc:  EncodingISO2022JP,
			wantPath: "\u65e5\u672c\u8a9e\u30d5\u30a1\u30a4\u30eb.txt",
		},
		{
			name:     "iso2022_jp_jis78_and_roman_escape",
			raw:      "\x1b$@F|K\x5c8l\x1b(J.txt",
			wantEnc:  EncodingISO2022JP,
			wantPath: "\u65e5\u672c\u8a9e.txt",
		},
		{
			name:     "big5_traditional_chinese",
			raw:      "\xc1c\xc5\xe9\xa4\xa4\xa4\xe5_\xb4\xfa\xb8\xd5\xc0\xc9\xae\xd7.txt",
			wantEnc:  EncodingBig5,
			wantPath: "\u7e41\u9ad4\u4e2d\u6587_\u6e2c\u8a66\u6a94\u6848.txt",
		},
		{
			name:     "euc_kr_hangul",
			raw:      "\xc7\xd1\xb1\xb9\xbe\xee_\xba\xb8\xb0\xed\xbc\xad.txt",
			wantEnc:  EncodingEUCKR,
			wantPath: "\ud55c\uad6d\uc5b4_\ubcf4\uace0\uc11c.txt",
		},
		{
			name:     "windows_1252_western",
			raw:      "Pr\xfcfung_B\xfcro.txt",
			wantEnc:  EncodingWin1252,
			wantPath: "Pr\u00fcfung_B\u00fcro.txt",
		},
		{
			name:     "windows_1251_cyrillic_phrase",
			raw:      "\xc4\xee\xea\xf3\xec\xe5\xed\xf2_\xee\xf2\xf7\xb8\xf2.txt",
			wantEnc:  EncodingWin1251,
			wantPath: "\u0414\u043e\u043a\u0443\u043c\u0435\u043d\u0442_\u043e\u0442\u0447\u0451\u0442.txt",
		},
		{
			name:     "windows_1251_even_word",
			raw:      "\xc4\xee\xea\xf3\xec\xe5\xed\xf2.txt",
			wantEnc:  EncodingWin1251,
			wantPath: "\u0414\u043e\u043a\u0443\u043c\u0435\u043d\u0442.txt",
		},
		{
			name:     "cp866_dos_cyrillic",
			raw:      "\x84\xae\xaa\xe3\xac\xa5\xad\xe2_\xae\xe2\xe7\xf1\xe2.txt",
			wantEnc:  EncodingCP866,
			wantPath: "\u0414\u043e\u043a\u0443\u043c\u0435\u043d\u0442_\u043e\u0442\u0447\u0451\u0442.txt",
		},
		{
			name:     "cp437_dos_western",
			raw:      "Pr\x81fung_Caf\x82.txt",
			wantEnc:  EncodingCP437,
			wantPath: "Pr\u00fcfung_Caf\u00e9.txt",
		},
		{
			name:     "cp850_western_oem",
			raw:      "\xb5ngstr\x94m_Caf\x82.txt",
			wantEnc:  EncodingCP850,
			wantPath: "\u00c1ngstr\u00f6m_Caf\u00e9.txt",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries := []vfs.Entry{
				{ID: 0, RawName: []byte("README.md"), Path: "README.md"},
				{ID: 1, RawName: []byte(tc.raw), Path: tc.raw, Flags: tc.flags},
			}
			gotEnc := DetectBest(entries)
			if gotEnc != tc.wantEnc {
				t.Fatalf("DetectBest(%q) = %q, want %q", tc.raw, gotEnc, tc.wantEnc)
			}
			resolved, _ := ApplyEntries(entries, EncodingAuto)
			if resolved != tc.wantEnc {
				t.Fatalf("ApplyEntries AUTO resolved %q, want %q", resolved, tc.wantEnc)
			}
			if entries[1].Path != tc.wantPath {
				t.Fatalf("decoded path = %q, want %q", entries[1].Path, tc.wantPath)
			}
		})
	}
}

func TestExplicitDecodersKOI8RWin1250AndMacintosh(t *testing.T) {
	cases := []struct {
		enc  string
		raw  string
		want string
	}{
		{EncodingKOI8R, "\xe4\xcf\xcb\xd5\xcd\xc5\xce\xd4.txt", "\u0414\u043e\u043a\u0443\u043c\u0435\u043d\u0442.txt"},
		{EncodingWin1250, "za\xbf\xf3\xb3\xe6_g\xea\x9cl\xb9.txt", "za\u017c\u00f3\u0142\u0107_g\u0119\u015bl\u0105.txt"},
		{EncodingMacintosh, "Caf\x8e_r\x8esum\x8e.txt", "Caf\u00e9_r\u00e9sum\u00e9.txt"},
	}
	for _, tc := range cases {
		got := DecodeRawPath([]byte(tc.raw), tc.enc)
		if got != tc.want {
			t.Fatalf("DecodeRawPath(%q, %s) = %q, want %q", tc.raw, tc.enc, got, tc.want)
		}
	}
}

func TestApplyEntriesSwitchUTF8ToGB18030AndBackToUTF8(t *testing.T) {
	origUTF8 := "docs/\u4e2d\u6587\u8bf4\u660e.txt"
	for _, count := range []int{4, 2500} {
		entries := make([]vfs.Entry, count)
		for i := range entries {
			entries[i] = vfs.Entry{
				ID:      vfs.EntryID(i),
				RawName: []byte(origUTF8),
				Path:    origUTF8,
			}
		}

		// 1. Force-switch to GB18030 -> every entry's Path must change to GB18030 interpretation.
		resGB, changedGB := ApplyEntries(entries, EncodingGB18030)
		if resGB != EncodingGB18030 || changedGB != count {
			t.Fatalf("count=%d switch to GB18030: resolved=%q changed=%d, want %d", count, resGB, changedGB, count)
		}
		if entries[0].Path == origUTF8 {
			t.Fatalf("expected GB18030 path to differ from UTF-8 original")
		}

		// 2. Switch BACK to UTF-8 -> every entry MUST be restored cleanly to origUTF8!
		resUTF8, changedBack := ApplyEntries(entries, EncodingUTF8)
		if resUTF8 != EncodingUTF8 || changedBack != count {
			t.Fatalf("count=%d switch back to UTF-8: resolved=%q changed=%d, want %d", count, resUTF8, changedBack, count)
		}
		for i := range entries {
			if entries[i].Path != origUTF8 {
				t.Fatalf("entry[%d].Path = %q after switching back to UTF-8, want %q", i, entries[i].Path, origUTF8)
			}
		}

		// 3. Re-applying UTF-8 again must be a zero-change idempotent fast skip.
		_, changedAgain := ApplyEntries(entries, EncodingUTF8)
		if changedAgain != 0 {
			t.Fatalf("expected 0 changed on idempotent UTF-8 apply, got %d", changedAgain)
		}
	}
}

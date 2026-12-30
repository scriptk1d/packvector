// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// BuildSFXStub returns a self-extracting executable prefix matching target ("windows" PE32+
// for .exe outputs, or "posix" shell script for .sh/.run/.sfx) for ZIP payloads.
func BuildSFXStub(target, outputPath, banner string) []byte {
	return BuildSFXStubForFormat("zip", target, outputPath, banner)
}

// BuildSFXStubForFormat returns a self-extracting executable prefix for formatID ("zip" or "7z")
// matching target ("windows" PE32+ for .exe outputs, or "posix" shell script for .sh/.run/.sfx).
func BuildSFXStubForFormat(formatID, target, outputPath, banner string) []byte {
	fid := strings.ToLower(strings.TrimSpace(formatID))
	switch fid {
	case "sevenz", "7zip":
		fid = "7z"
	}
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" || t == "auto" {
		if strings.EqualFold(filepath.Ext(outputPath), ".exe") {
			t = "windows"
		} else {
			t = "posix"
		}
	}
	if t == "windows" || t == "pe" || t == "win64" || t == "exe" {
		return buildWindowsPESFXStubForFormat(fid, banner)
	}
	if fid == "7z" {
		return []byte(buildPOSIX7zSFXStub(banner))
	}
	return []byte(buildPOSIXSFXStub(banner))
}

func buildPOSIXSFXStub(banner string) string {
	cleanBanner := strings.ReplaceAll(strings.ReplaceAll(banner, "\r", " "), "\n", " ")
	var echoLine string
	if cleanBanner != "" {
		cleanBanner = strings.ReplaceAll(cleanBanner, "'", "")
		echoLine = fmt.Sprintf("printf '%%s\\n' '%s'\n", cleanBanner)
	}
	return "#!/bin/sh\nset -eu\n" + echoLine +
		`TARGET="."
LIST_ONLY=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      printf 'Usage: %s [-l|--list] [-d|--dir DIR]\n' "$0"
      exit 0
      ;;
    -l|--list)
      LIST_ONLY=1
      shift
      ;;
    -d|--dir)
      shift
      [ "$#" -gt 0 ] || { printf 'error: missing directory for -d\n' >&2; exit 2; }
      TARGET="$1"
      shift
      ;;
    --dir=*)
      TARGET="${1#--dir=}"
      shift
      ;;
    *)
      TARGET="$1"
      shift
      ;;
  esac
done
if command -v packvector >/dev/null 2>&1; then
  if [ "$LIST_ONLY" -eq 1 ]; then
    exec packvector l "$0"
  fi
  mkdir -p "$TARGET"
  exec packvector x -o "$TARGET" "$0"
fi
if command -v python3 >/dev/null 2>&1; then
  if [ "$LIST_ONLY" -eq 1 ]; then
    exec python3 -c "import sys, zipfile; z=zipfile.ZipFile(sys.argv[1]); print('\n'.join(z.namelist()))" "$0"
  fi
  mkdir -p "$TARGET"
  exec python3 -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$0" "$TARGET"
fi
if command -v unzip >/dev/null 2>&1; then
  if [ "$LIST_ONLY" -eq 1 ]; then
    unzip -l "$0" || [ "$?" -eq 1 ]
    exit 0
  fi
  mkdir -p "$TARGET"
  set +e
  unzip -o -q "$0" -d "$TARGET"
  rc=$?
  set -e
  if [ "$rc" -le 1 ]; then
    exit 0
  fi
  exit "$rc"
fi
printf 'error: packvector, python3, or unzip is required to run this self-extracting archive\n' >&2
exit 1
# PACKVECTOR_ZIP_PAYLOAD_BELOW
`
}

func buildPOSIX7zSFXStub(banner string) string {
	cleanBanner := strings.ReplaceAll(strings.ReplaceAll(banner, "\r", " "), "\n", " ")
	var echoLine string
	if cleanBanner != "" {
		cleanBanner = strings.ReplaceAll(cleanBanner, "'", "")
		echoLine = fmt.Sprintf("printf '%%s\\n' '%s'\n", cleanBanner)
	}
	return "#!/bin/sh\nset -eu\n" + echoLine +
		`TARGET="."
LIST_ONLY=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      printf 'Usage: %s [-l|--list] [-d|--dir DIR]\n' "$0"
      exit 0
      ;;
    -l|--list)
      LIST_ONLY=1
      shift
      ;;
    -d|--dir)
      shift
      [ "$#" -gt 0 ] || { printf 'error: missing directory for -d\n' >&2; exit 2; }
      TARGET="$1"
      shift
      ;;
    --dir=*)
      TARGET="${1#--dir=}"
      shift
      ;;
    *)
      TARGET="$1"
      shift
      ;;
  esac
done
if command -v packvector >/dev/null 2>&1; then
  if [ "$LIST_ONLY" -eq 1 ]; then
    exec packvector l "$0"
  fi
  mkdir -p "$TARGET"
  exec packvector x -o "$TARGET" "$0"
fi
for sz_bin in 7zz 7z 7za; do
  if command -v "$sz_bin" >/dev/null 2>&1; then
    if [ "$LIST_ONLY" -eq 1 ]; then
      exec "$sz_bin" l "$0"
    fi
    mkdir -p "$TARGET"
    exec "$sz_bin" x -y -o"$TARGET" "$0"
  fi
done
printf 'error: packvector, 7zz, 7z, or 7za is required to run this self-extracting 7z archive\n' >&2
exit 1
# PACKVECTOR_7Z_PAYLOAD_BELOW
`
}

// buildWindowsPESFXStubForFormat synthesizes a self-contained 64-bit Windows PE32+ (.exe) header + .text + .rdata
// stub (2048 bytes, FileAlignment 0x200) that locates its own path via GetModuleFileNameW and spawns
// PowerShell ZIP extraction or cmd/7z extraction on the appended archive overlay while keeping PE32+ import tables valid.
func buildWindowsPESFXStubForFormat(formatID, banner string) []byte {
	const (
		fileAlign   = 0x200
		sectAlign   = 0x1000
		headersSize = 0x200
		textFileOff = 0x200
		textRawSize = 0x200
		textRVA     = 0x1000
		dataFileOff = 0x400
		dataRawSize = 0x400
		dataRVA     = 0x2000
		totalSize   = dataFileOff + dataRawSize // 0x800 (2048 bytes)
		imageBase   = uint64(0x140000000)
	)

	img := make([]byte, totalSize)

	// 1. Build .rdata (Imports from KERNEL32.dll + env var + extraction command).
	rdata := img[dataFileOff : dataFileOff+dataRawSize]
	// Offsets within .rdata:
	// 0x00..0x27: IMAGE_IMPORT_DESCRIPTOR[0] (20B) + zero terminator (20B)
	// 0x28..0x57: ILT (6 uint64s)
	// 0x58..0x87: IAT (6 uint64s)
	// 0x88..0x97: "KERNEL32.dll\0"
	const (
		iltOff     = 0x28
		iatOff     = 0x58
		dllNameOff = 0x88
		hintsStart = 0x98
	)
	copy(rdata[dllNameOff:], "KERNEL32.dll\x00")

	fnNames := []string{
		"GetModuleFileNameW",
		"SetEnvironmentVariableW",
		"CreateProcessW",
		"WaitForSingleObject",
		"ExitProcess",
	}
	cur := hintsStart
	var iatRVAs [5]uint32
	for i, name := range fnNames {
		hintRVA := uint32(dataRVA + cur)
		binary.LittleEndian.PutUint16(rdata[cur:cur+2], 0)
		copy(rdata[cur+2:], name)
		cur += 2 + len(name) + 1
		if cur&1 != 0 {
			cur++
		}
		binary.LittleEndian.PutUint64(rdata[iltOff+i*8:iltOff+(i+1)*8], uint64(hintRVA))
		binary.LittleEndian.PutUint64(rdata[iatOff+i*8:iatOff+(i+1)*8], uint64(hintRVA))
		iatRVAs[i] = uint32(dataRVA + iatOff + i*8)
	}

	// Write IMPORT_DESCRIPTOR for KERNEL32.dll at .rdata + 0x00.
	binary.LittleEndian.PutUint32(rdata[0:4], dataRVA+iltOff)
	binary.LittleEndian.PutUint32(rdata[12:16], dataRVA+dllNameOff)
	binary.LittleEndian.PutUint32(rdata[16:20], dataRVA+iatOff)

	envNameOff := cur
	envBytes := encodeUTF16LEZ("PV_SFX_EXE")
	copy(rdata[envNameOff:], envBytes)
	cur += len(envBytes)

	var cmdStr string
	if formatID == "7z" {
		cleanBanner := strings.NewReplacer(
			"\r", " ", "\n", " ", "\"", "", "'", "", "`", "", "$", "",
			"&", "", "|", "", ">", "", "<", "", "(", "", ")", "", "%", "", "^", "", "!", "",
		).Replace(strings.TrimSpace(banner))
		if len(cleanBanner) > 100 {
			cleanBanner = cleanBanner[:100]
		}
		echoCmd := ""
		if cleanBanner != "" {
			echoCmd = fmt.Sprintf("echo %s&", cleanBanner)
		}
		cmdStr = fmt.Sprintf(
			`cmd.exe /c %s(packvector x -o . "%%PV_SFX_EXE%%" 2>nul||7z x -y "%%PV_SFX_EXE%%" 2>nul||"%%ProgramFiles%%\7-Zip\7z.exe" x -y "%%PV_SFX_EXE%%")`,
			echoCmd,
		)
	} else {
		cleanBanner := strings.NewReplacer("\r", " ", "\n", " ", "\"", "", "'", "", "`", "", "$", "").Replace(strings.TrimSpace(banner))
		if len(cleanBanner) > 120 {
			cleanBanner = cleanBanner[:120]
		}
		psBanner := ""
		if cleanBanner != "" {
			psBanner = fmt.Sprintf("Write-Host '%s';", cleanBanner)
		}
		cmdStr = fmt.Sprintf(
			"powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"%sAdd-Type -AssemblyName System.IO.Compression.FileSystem;[IO.Compression.ZipFile]::ExtractToDirectory($env:PV_SFX_EXE,'.',$true)\"",
			psBanner,
		)
	}
	cmdBytes := encodeUTF16LEZ(cmdStr)
	cmdLineOff := cur
	if cmdLineOff+len(cmdBytes) > len(rdata) {
		if formatID == "7z" {
			cmdStr = `cmd.exe /c (packvector x -o . "%PV_SFX_EXE%"||7z x -y "%PV_SFX_EXE%")`
		} else {
			cmdStr = "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Add-Type -A System.IO.Compression.FileSystem;[IO.Compression.ZipFile]::ExtractToDirectory($env:PV_SFX_EXE,'.',$true)\""
		}
		cmdBytes = encodeUTF16LEZ(cmdStr)
	}
	copy(rdata[cmdLineOff:], cmdBytes)

	// 2. Emit AMD64 PIC self-extract stub in .text (RVA 0x1000).
	var code bytes.Buffer
	callIAT := func(slotIdx int) {
		code.Write([]byte{0xFF, 0x15}) // call qword ptr [rip + disp32]
		nextRVA := uint32(textRVA + code.Len() + 4)
		disp := int32(iatRVAs[slotIdx]) - int32(nextRVA)
		var d [4]byte
		binary.LittleEndian.PutUint32(d[:], uint32(disp))
		code.Write(d[:])
	}
	leaRVA := func(rex, regModRM []byte, targetRVA uint32) {
		code.Write(rex)
		code.Write([]byte{0x8D})
		code.Write(regModRM)
		nextRVA := uint32(textRVA + code.Len() + 4)
		disp := int32(targetRVA) - int32(nextRVA)
		var d [4]byte
		binary.LittleEndian.PutUint32(d[:], uint32(disp))
		code.Write(d[:])
	}

	// sub rsp, 0x2E8
	code.Write([]byte{0x48, 0x81, 0xEC, 0xE8, 0x02, 0x00, 0x00})
	// Zero [rsp+0x20 .. rsp+0xCF] (22 qwords): lea rdi, [rsp+0x20]; xor eax, eax; mov ecx, 0x16; rep stosq
	code.Write([]byte{0x48, 0x8D, 0x7C, 0x24, 0x20, 0x31, 0xC0, 0xB9, 0x16, 0x00, 0x00, 0x00, 0xF3, 0x48, 0xAB})
	// mov dword ptr [rsp+0x50], 104 (sizeof STARTUPINFOW)
	code.Write([]byte{0xC7, 0x44, 0x24, 0x50, 104, 0, 0, 0})

	// GetModuleFileNameW(NULL, &rsp+0xE0, 256)
	code.Write([]byte{0x31, 0xC9})                               // xor ecx, ecx
	code.Write([]byte{0x48, 0x8D, 0x94, 0x24, 0xE0, 0x00, 0, 0}) // lea rdx, [rsp+0xE0]
	code.Write([]byte{0x41, 0xB8, 0x00, 0x01, 0x00, 0x00})       // mov r8d, 256
	callIAT(0)

	// SetEnvironmentVariableW(&PV_SFX_EXE, &rsp+0xE0)
	leaRVA([]byte{0x48}, []byte{0x0D}, uint32(dataRVA+envNameOff)) // lea rcx, [rip+envName]
	code.Write([]byte{0x48, 0x8D, 0x94, 0x24, 0xE0, 0x00, 0, 0})   // lea rdx, [rsp+0xE0]
	callIAT(1)

	// CreateProcessW(NULL, &psCmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)
	code.Write([]byte{0x31, 0xC9})                                 // xor ecx, ecx
	leaRVA([]byte{0x48}, []byte{0x15}, uint32(dataRVA+cmdLineOff)) // lea rdx, [rip+psCmd]
	code.Write([]byte{0x45, 0x31, 0xC0})                           // xor r8d, r8d
	code.Write([]byte{0x45, 0x31, 0xC9})                           // xor r9d, r9d
	code.Write([]byte{0x48, 0x8D, 0x44, 0x24, 0x50})               // lea rax, [rsp+0x50]
	code.Write([]byte{0x48, 0x89, 0x44, 0x24, 0x40})               // mov [rsp+0x40], rax (arg9 = &si)
	code.Write([]byte{0x48, 0x8D, 0x84, 0x24, 0xB8, 0x00, 0, 0})   // lea rax, [rsp+0xB8]
	code.Write([]byte{0x48, 0x89, 0x44, 0x24, 0x48})               // mov [rsp+0x48], rax (arg10 = &pi)
	callIAT(2)

	// WaitForSingleObject(pi.hProcess, INFINITE)
	code.Write([]byte{0x48, 0x8B, 0x8C, 0x24, 0xB8, 0x00, 0, 0}) // mov rcx, [rsp+0xB8]
	code.Write([]byte{0xBA, 0xFF, 0xFF, 0xFF, 0xFF})             // mov edx, -1
	callIAT(3)

	// ExitProcess(0)
	code.Write([]byte{0x31, 0xC9})
	callIAT(4)

	copy(img[textFileOff:textFileOff+textRawSize], code.Bytes())

	// 3. Populate DOS Header + PE32+ Header + Optional Header + Section Table.
	img[0], img[1] = 'M', 'Z'
	binary.LittleEndian.PutUint16(img[2:4], 0x90)
	binary.LittleEndian.PutUint16(img[4:6], 3)
	binary.LittleEndian.PutUint16(img[8:10], 4)
	binary.LittleEndian.PutUint16(img[12:14], 0xFFFF)
	binary.LittleEndian.PutUint16(img[24:26], 0x40)
	binary.LittleEndian.PutUint32(img[0x3C:0x40], 0x80) // e_lfanew
	copy(img[0x4E:], "PackVector PE Self-Extracting Archive\r\n$")

	// PE signature at 0x80
	copy(img[0x80:0x84], []byte{'P', 'E', 0, 0})
	// COFF FileHeader at 0x84 (20 bytes)
	binary.LittleEndian.PutUint16(img[0x84:0x86], 0x8664) // IMAGE_FILE_MACHINE_AMD64
	binary.LittleEndian.PutUint16(img[0x86:0x88], 2)      // NumberOfSections
	binary.LittleEndian.PutUint16(img[0x94:0x96], 0xF0)   // SizeOfOptionalHeader (PE32+ = 240)
	binary.LittleEndian.PutUint16(img[0x96:0x98], 0x0022) // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

	// PE32+ OptionalHeader at 0x98 (240 bytes -> ends at 0x188)
	opt := img[0x98:0x188]
	binary.LittleEndian.PutUint16(opt[0:2], 0x020B) // PE32+ Magic
	opt[2], opt[3] = 1, 0
	binary.LittleEndian.PutUint32(opt[4:8], textRawSize)
	binary.LittleEndian.PutUint32(opt[8:12], dataRawSize)
	binary.LittleEndian.PutUint32(opt[16:20], textRVA) // AddressOfEntryPoint
	binary.LittleEndian.PutUint32(opt[20:24], textRVA) // BaseOfCode
	binary.LittleEndian.PutUint64(opt[24:32], imageBase)
	binary.LittleEndian.PutUint32(opt[32:36], sectAlign)
	binary.LittleEndian.PutUint32(opt[36:40], fileAlign)
	binary.LittleEndian.PutUint16(opt[40:42], 6) // MajorOSVersion
	binary.LittleEndian.PutUint16(opt[48:50], 6) // MajorSubsystemVersion
	binary.LittleEndian.PutUint32(opt[56:60], 0x3000)
	binary.LittleEndian.PutUint32(opt[60:64], headersSize)
	binary.LittleEndian.PutUint16(opt[68:70], 3)      // IMAGE_SUBSYSTEM_WINDOWS_CUI
	binary.LittleEndian.PutUint16(opt[70:72], 0x0160) // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT
	binary.LittleEndian.PutUint64(opt[72:80], 0x100000)
	binary.LittleEndian.PutUint64(opt[80:88], 0x1000)
	binary.LittleEndian.PutUint64(opt[88:96], 0x100000)
	binary.LittleEndian.PutUint64(opt[96:104], 0x1000)
	binary.LittleEndian.PutUint32(opt[108:112], 16) // NumberOfRvaAndSizes

	// DataDirectory[1] = IMPORT Table (offset 112 + 8 = 120)
	binary.LittleEndian.PutUint32(opt[120:124], dataRVA)
	binary.LittleEndian.PutUint32(opt[124:128], 40)
	// DataDirectory[12] = IAT (offset 112 + 12*8 = 208)
	binary.LittleEndian.PutUint32(opt[208:212], dataRVA+iatOff)
	binary.LittleEndian.PutUint32(opt[212:216], 48)

	// Section Table at 0x188 (two 40-byte entries)
	s0 := img[0x188 : 0x188+40]
	copy(s0[0:8], ".text\x00\x00\x00")
	binary.LittleEndian.PutUint32(s0[8:12], uint32(code.Len()))
	binary.LittleEndian.PutUint32(s0[12:16], textRVA)
	binary.LittleEndian.PutUint32(s0[16:20], textRawSize)
	binary.LittleEndian.PutUint32(s0[20:24], textFileOff)
	binary.LittleEndian.PutUint32(s0[36:40], 0x60000020)

	s1 := img[0x188+40 : 0x188+80]
	copy(s1[0:8], ".rdata\x00\x00")
	binary.LittleEndian.PutUint32(s1[8:12], dataRawSize)
	binary.LittleEndian.PutUint32(s1[12:16], dataRVA)
	binary.LittleEndian.PutUint32(s1[16:20], dataRawSize)
	binary.LittleEndian.PutUint32(s1[20:24], dataFileOff)
	binary.LittleEndian.PutUint32(s1[36:40], 0x40000040)

	return img
}

func encodeUTF16LEZ(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, (len(u)+1)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}

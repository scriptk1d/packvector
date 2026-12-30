// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package sevenz

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

const (
	FilterAuto  = "auto"
	FilterNone  = "none"
	FilterBCJ   = "bcj"
	FilterARM64 = "arm64"
	FilterDelta = "delta"
)

var (
	coderDelta = []byte{0x03}
	coderBCJ   = []byte{0x03, 0x03, 0x01, 0x03}
	coderARM64 = []byte{0x0a}
)

func normalizeSevenZipFilter(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", FilterAuto:
		return FilterAuto, nil
	case FilterNone, "off":
		return FilterNone, nil
	case FilterBCJ, "x86", "x64", "x86_64":
		return FilterBCJ, nil
	case FilterARM64, "aarch64":
		return FilterARM64, nil
	case FilterDelta:
		return FilterDelta, nil
	default:
		return "", fmt.Errorf("sevenz: unsupported preprocessing filter %q", raw)
	}
}

func makeFilterCoderMeta(filterKind string, unpackSize uint64) (szCoderMeta, bool) {
	switch filterKind {
	case FilterBCJ:
		return szCoderMeta{
			id:         coderBCJ,
			unpackSize: unpackSize,
		}, true
	case FilterARM64:
		return szCoderMeta{
			id:         coderARM64,
			unpackSize: unpackSize,
		}, true
	case FilterDelta:
		return szCoderMeta{
			id:         coderDelta,
			properties: []byte{0x00}, // distance = 1 (0x00 => distance 1 in 7z Delta spec)
			unpackSize: unpackSize,
		}, true
	default:
		return szCoderMeta{}, false
	}
}

func looksLikeExecutableFilterCandidate(entryPath string, execPerm bool) bool {
	if execPerm {
		return true
	}
	ext := strings.ToLower(path.Ext(entryPath))
	switch ext {
	case ".exe", ".dll", ".sys", ".so", ".dylib", ".bin", ".elf", ".node", ".ocx", ".drv", ".cpl", ".efi", ".ax", ".scr", ".o", ".a", ".lib":
		return true
	}
	// Shared libraries like libssl.so.3
	base := strings.ToLower(path.Base(entryPath))
	return strings.Contains(base, ".so.")
}

// detectAutoBinaryFilter inspects leading magic bytes of PE, ELF, and Mach-O executables
// to automatically select the matching executable instruction-branch filter (BCJ x86 or ARM64).
func detectAutoBinaryFilter(head []byte) string {
	// 1. ELF binary: 0x7f 'E' 'L' 'F'
	if len(head) >= 20 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F' {
		var machine uint16
		if head[5] == 2 { // ELFDATA2MSB (big-endian)
			machine = binary.BigEndian.Uint16(head[18:20])
		} else {
			machine = binary.LittleEndian.Uint16(head[18:20])
		}
		switch machine {
		case 0x0003, 0x003E: // EM_386, EM_X86_64
			return FilterBCJ
		case 0x00B7: // EM_AARCH64
			return FilterARM64
		}
		return ""
	}

	// 2. Windows PE/COFF: 'M' 'Z' ... e_lfanew -> "PE\0\0" + Machine uint16 LE
	if len(head) >= 64 && head[0] == 'M' && head[1] == 'Z' {
		peOff := int(binary.LittleEndian.Uint32(head[60:64]))
		if peOff >= 0 && peOff+6 <= len(head) && bytes.Equal(head[peOff:peOff+4], []byte{'P', 'E', 0, 0}) {
			machine := binary.LittleEndian.Uint16(head[peOff+4 : peOff+6])
			switch machine {
			case 0x014c, 0x8664: // IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_AMD64
				return FilterBCJ
			case 0xAA64: // IMAGE_FILE_MACHINE_ARM64
				return FilterARM64
			}
		}
		return ""
	}

	// 3. Mach-O 32/64 little-endian: cputype at [4:8]
	if len(head) >= 8 {
		magicLE := binary.LittleEndian.Uint32(head[0:4])
		if magicLE == 0xFEEDFACE || magicLE == 0xFEEDFACF {
			cpu := binary.LittleEndian.Uint32(head[4:8])
			switch cpu {
			case 7, 0x01000007: // CPU_TYPE_X86, CPU_TYPE_X86_64
				return FilterBCJ
			case 0x0100000C: // CPU_TYPE_ARM64
				return FilterARM64
			}
		}
	}
	return ""
}

type filterConverter interface {
	MinChunk() int
	Convert(b []byte) int
}

type bcjEncoder struct {
	ip, state uint32
}

func (c *bcjEncoder) MinChunk() int { return 5 }

func testX86MSByte(b byte) bool { return (b+1)&0xfe == 0 }

func (c *bcjEncoder) Convert(b []byte) int {
	const lookAhead = 4
	if len(b) < lookAhead+1 {
		return 0
	}
	var pos uint32
	mask := c.state & 7
	for {
		p := pos
		for ; int(p) < len(b)-lookAhead; p++ {
			if b[p]&0xfe == 0xe8 {
				break
			}
		}
		d := p - pos
		pos = p
		if int(p) >= len(b)-lookAhead {
			if d > 2 {
				c.state = 0
			} else {
				c.state = mask >> d
			}
			c.ip += pos
			return int(pos)
		}
		if d > 2 {
			mask = 0
		} else {
			mask >>= d
			if mask != 0 && (mask > 4 || mask == 3 || testX86MSByte(b[p+(mask>>1)+1])) {
				mask = (mask >> 1) | 4
				pos++
				continue
			}
		}
		if testX86MSByte(b[p+4]) {
			v := binary.LittleEndian.Uint32(b[p+1:])
			cur := c.ip + uint32(lookAhead+1) + pos
			pos += uint32(lookAhead + 1)
			v += cur
			if mask != 0 {
				sh := (mask & 6) << 2
				if testX86MSByte(byte(v >> sh)) {
					v ^= (uint32(0x100) << sh) - 1
					v += cur
				}
				mask = 0
			}
			binary.LittleEndian.PutUint32(b[p+1:], v)
			b[p+4] = 0 - (b[p+4] & 1)
		} else {
			mask = (mask >> 1) | 4
			pos++
		}
	}
}

type arm64Encoder struct {
	ip uint32
}

func (c *arm64Encoder) MinChunk() int { return 4 }

func (c *arm64Encoder) Convert(b []byte) int {
	if len(b) < 4 {
		return 0
	}
	var i int
	for i = 0; i < len(b)&^3; i, c.ip = i+4, c.ip+4 {
		v := binary.LittleEndian.Uint32(b[i:])
		if (v-0x94000000)&0xfc000000 == 0 {
			v += c.ip >> 2
			v &= 0x03ffffff
			v |= 0x94000000
			binary.LittleEndian.PutUint32(b[i:], v)
			continue
		}
		v -= 0x90000000
		if v&0x9f000000 == 0 {
			const (
				flag = uint32(1) << (24 - 4)
				mask = uint32(1)<<24 - flag<<1
			)
			v += flag
			if v&mask > 0 {
				continue
			}
			z, ip := v&0xffffffe0|v>>26, (c.ip>>(12-3)) & ^uint32(7)
			z += ip
			v &= 0x1f
			v |= 0x90000000
			v |= z << 26
			v |= 0x00ffffe0 & ((z & (flag<<1 - 1)) - flag)
			binary.LittleEndian.PutUint32(b[i:], v)
		}
	}
	return i
}

type deltaEncoder struct {
	prev byte
}

func (d *deltaEncoder) MinChunk() int { return 1 }

func (d *deltaEncoder) Convert(b []byte) int {
	for i, orig := range b {
		b[i] = orig - d.prev
		d.prev = orig
	}
	return len(b)
}

// szFilterWriter wraps dst without taking ownership of closing dst; Close only flushes trailing tail bytes.
type szFilterWriter struct {
	dst    io.Writer
	conv   filterConverter
	carry  []byte
	closed bool
}

func newFilterWriter(dst io.Writer, filterKind string) (io.WriteCloser, error) {
	var conv filterConverter
	switch filterKind {
	case FilterBCJ:
		conv = &bcjEncoder{}
	case FilterARM64:
		conv = &arm64Encoder{}
	case FilterDelta:
		conv = &deltaEncoder{}
	default:
		return nil, fmt.Errorf("sevenz: unknown filter %q", filterKind)
	}
	return &szFilterWriter{dst: dst, conv: conv}, nil
}

func (w *szFilterWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("sevenz: filter writer is closed")
	}
	if len(p) == 0 {
		return 0, nil
	}
	w.carry = append(w.carry, p...)
	if len(w.carry) >= w.conv.MinChunk() {
		n := w.conv.Convert(w.carry)
		if n > 0 {
			if _, err := w.dst.Write(w.carry[:n]); err != nil {
				return 0, err
			}
			rem := copy(w.carry, w.carry[n:])
			w.carry = w.carry[:rem]
		}
	}
	return len(p), nil
}

func (w *szFilterWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if len(w.carry) > 0 {
		n := w.conv.Convert(w.carry)
		if n > 0 {
			if _, err := w.dst.Write(w.carry[:n]); err != nil {
				return err
			}
			w.carry = w.carry[n:]
		}
		if len(w.carry) > 0 {
			if _, err := w.dst.Write(w.carry); err != nil {
				return err
			}
			w.carry = nil
		}
	}
	return nil
}

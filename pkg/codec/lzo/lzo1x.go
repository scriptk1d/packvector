// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzo

import (
	"encoding/binary"
	"errors"
)

var (
	errLZOInputOverrun  = errors.New("codec/lzo: input overrun")
	errLZOOutputOverrun = errors.New("codec/lzo: output overrun")
	errLZOLookbehind    = errors.New("codec/lzo: lookbehind overrun")
	errLZONoEOF         = errors.New("codec/lzo: missing EOF marker")
)

const (
	lzo1xHashBits  = 14
	lzo1xHashSize  = 1 << lzo1xHashBits
	lzo1xMaxM2Off  = 0x0800 // 2048
	lzo1xMaxM3Off  = 0x4000 // 16384
	lzo1xMaxM4Off  = 0xbfff // 49151
	lzo1xMaxM2Len  = 8
	lzo1xHashShift = 32 - lzo1xHashBits
)

func lzo1xHash(v uint32) uint32 {
	return (v * 0x1824429d) >> lzo1xHashShift
}

func appendLZOVarLen(dst []byte, n int) []byte {
	for n > 255 {
		dst = append(dst, 0)
		n -= 255
	}
	return append(dst, byte(n))
}

// compressLZO1X compresses src into a standard LZO1X-1 block (terminated with the 3-byte EOF marker).
func compressLZO1X(src []byte, dst []byte, dict *[lzo1xHashSize]uint32) []byte {
	dst = dst[:0]
	n := len(src)
	if n == 0 {
		return append(dst, 17, 0, 0)
	}
	if n <= 13 {
		return appendLZO1XTrailingLiterals(dst, src, true)
	}

	clear(dict[:])
	ip := 0
	ii := 0
	firstLit := true
	limit := n - 12

	for ip < limit {
		v := binary.LittleEndian.Uint32(src[ip : ip+4])
		h := lzo1xHash(v)
		ref := int(dict[h])
		dict[h] = uint32(ip)

		off := ip - ref
		if off <= 0 || off > lzo1xMaxM4Off || ref >= ip || binary.LittleEndian.Uint32(src[ref:ref+4]) != v {
			ip++
			continue
		}

		// Extend match length.
		mLen := 4
		maxLen := n - ip
		for mLen+8 <= maxLen &&
			binary.LittleEndian.Uint64(src[ref+mLen:ref+mLen+8]) == binary.LittleEndian.Uint64(src[ip+mLen:ip+mLen+8]) {
			mLen += 8
		}
		for mLen < maxLen && src[ref+mLen] == src[ip+mLen] {
			mLen++
		}

		// Emit pending literal run [ii:ip].
		litLen := ip - ii
		if litLen > 0 {
			if firstLit {
				if litLen <= 238 {
					dst = append(dst, byte(17+litLen))
				} else if litLen <= 3 {
					dst = append(dst, byte(17+litLen))
				} else {
					// Emit via standard literal token (t=0..15).
					dst = appendLZO1XLiteralRun(dst, src[ii:ip])
				}
			} else if litLen <= 3 {
				// Patch trailing literal count into the previous match token's low 2 bits.
				dst[len(dst)-2] |= byte(litLen)
			} else {
				dst = appendLZO1XLiteralRun(dst, src[ii:ip])
			}
			if firstLit && litLen <= 238 {
				dst = append(dst, src[ii:ip]...)
			} else if !firstLit && litLen <= 3 {
				dst = append(dst, src[ii:ip]...)
			}
		}
		firstLit = false

		// Emit match instruction (M2, M3, or M4).
		if mLen <= lzo1xMaxM2Len && off <= lzo1xMaxM2Off {
			off--
			dst = append(dst,
				byte(((mLen-1)<<5)|((off&7)<<2)),
				byte(off>>3),
			)
		} else if off <= lzo1xMaxM3Off {
			off--
			if mLen <= 33 {
				dst = append(dst, byte(32|(mLen-2)))
			} else {
				dst = append(dst, 32)
				dst = appendLZOVarLen(dst, mLen-33)
			}
			dst = append(dst, byte((off&63)<<2), byte(off>>6))
		} else {
			off -= 0x4000
			tag := byte(16 | ((off & 0x4000) >> 11))
			if mLen <= 9 {
				dst = append(dst, tag|byte(mLen-2))
			} else {
				dst = append(dst, tag)
				dst = appendLZOVarLen(dst, mLen-9)
			}
			dst = append(dst, byte((off&63)<<2), byte(off>>6))
		}

		ip += mLen
		ii = ip
	}

	// Emit remaining literals [ii:n].
	dst = appendLZO1XTrailingLiterals(dst, src[ii:n], firstLit)
	return dst
}

func appendLZO1XLiteralRun(dst, lit []byte) []byte {
	t := len(lit) - 3
	if t <= 15 {
		dst = append(dst, byte(t))
	} else {
		dst = append(dst, 0)
		dst = appendLZOVarLen(dst, t-15)
	}
	return append(dst, lit...)
}

func appendLZO1XTrailingLiterals(dst, lit []byte, firstLit bool) []byte {
	t := len(lit)
	if t > 0 {
		if firstLit && t <= 238 {
			dst = append(dst, byte(17+t))
			dst = append(dst, lit...)
		} else if !firstLit && t <= 3 {
			dst[len(dst)-2] |= byte(t)
			dst = append(dst, lit...)
		} else if t <= 3 {
			// Rare: firstLit is true but t > 238 cannot reach here.
			dst = append(dst, byte(17+t))
			dst = append(dst, lit...)
		} else {
			dst = appendLZO1XLiteralRun(dst, lit)
		}
	}
	// Standard 3-byte LZO1X EOF marker: M4 with dist=16384 (0x11, 0x00, 0x00).
	return append(dst, 17, 0, 0)
}

// decompressLZO1X decodes a standard LZO1X block into dst (pre-sized to expected uncompressed length).
func decompressLZO1X(src, dst []byte) (int, error) {
	inLen := len(src)
	outCap := len(dst)
	if inLen == 0 {
		return 0, errLZOInputOverrun
	}

	ip := 0
	op := 0

	t := int(src[ip])
	ip++

	// state: 0 = literal-or-match, 1 = after >=4 literals (M1 long match possible), 2 = match loop
	state := 0
	if t > 17 {
		lit := t - 17
		if ip+lit > inLen {
			return op, errLZOInputOverrun
		}
		if op+lit > outCap {
			return op, errLZOOutputOverrun
		}
		copy(dst[op:op+lit], src[ip:ip+lit])
		ip += lit
		op += lit
		if ip >= inLen {
			return op, errLZONoEOF
		}
		t = int(src[ip])
		ip++
		if lit < 4 {
			if t < 16 {
				state = 0
			} else {
				state = 2
			}
		} else {
			state = 1
		}
	}

	for {
		if state == 0 {
			if t < 16 {
				if t == 0 {
					for ip < inLen && src[ip] == 0 {
						t += 255
						ip++
					}
					if ip >= inLen {
						return op, errLZOInputOverrun
					}
					t += 15 + int(src[ip])
					ip++
				}
				lit := t + 3
				if ip+lit > inLen {
					return op, errLZOInputOverrun
				}
				if op+lit > outCap {
					return op, errLZOOutputOverrun
				}
				copy(dst[op:op+lit], src[ip:ip+lit])
				ip += lit
				op += lit
				if ip >= inLen {
					return op, errLZONoEOF
				}
				t = int(src[ip])
				ip++
				state = 1
				continue
			}
			state = 2
		}

		if state == 1 {
			if t < 16 {
				if ip >= inLen {
					return op, errLZOInputOverrun
				}
				dist := 1 + lzo1xMaxM2Off + (t >> 2) + (int(src[ip]) << 2)
				ip++
				if dist > op {
					return op, errLZOLookbehind
				}
				if op+3 > outCap {
					return op, errLZOOutputOverrun
				}
				ref := op - dist
				dst[op] = dst[ref]
				dst[op+1] = dst[ref+1]
				dst[op+2] = dst[ref+2]
				op += 3

				lit := t & 3
				if lit == 0 {
					if ip >= inLen {
						return op, errLZONoEOF
					}
					t = int(src[ip])
					ip++
					state = 0
					continue
				}
				if ip+lit > inLen {
					return op, errLZOInputOverrun
				}
				if op+lit > outCap {
					return op, errLZOOutputOverrun
				}
				for range lit {
					dst[op] = src[ip]
					op++
					ip++
				}
				if ip >= inLen {
					return op, errLZONoEOF
				}
				t = int(src[ip])
				ip++
				state = 2
				continue
			}
			state = 2
		}

		// state == 2: decode match (M2, M3, M4/EOF, or M1 short).
		var dist, mLen int
		switch {
		case t >= 64:
			if ip >= inLen {
				return op, errLZOInputOverrun
			}
			dist = 1 + ((t >> 2) & 7) + (int(src[ip]) << 3)
			ip++
			mLen = (t >> 5) + 1
		case t >= 32:
			mLen = t & 31
			if mLen == 0 {
				for ip < inLen && src[ip] == 0 {
					mLen += 255
					ip++
				}
				if ip >= inLen {
					return op, errLZOInputOverrun
				}
				mLen += 31 + int(src[ip])
				ip++
			}
			mLen += 2
			if ip+2 > inLen {
				return op, errLZOInputOverrun
			}
			t = int(src[ip])
			dist = 1 + (t >> 2) + (int(src[ip+1]) << 6)
			ip += 2
		case t >= 16:
			dist = (t & 8) << 11
			mLen = t & 7
			if mLen == 0 {
				for ip < inLen && src[ip] == 0 {
					mLen += 255
					ip++
				}
				if ip >= inLen {
					return op, errLZOInputOverrun
				}
				mLen += 7 + int(src[ip])
				ip++
			}
			mLen += 2
			if ip+2 > inLen {
				return op, errLZOInputOverrun
			}
			t = int(src[ip])
			dist += (t >> 2) + (int(src[ip+1]) << 6)
			ip += 2
			if dist == 0 {
				return op, nil
			}
			dist += 0x4000
		default:
			if ip >= inLen {
				return op, errLZOInputOverrun
			}
			dist = 1 + (t >> 2) + (int(src[ip]) << 2)
			ip++
			mLen = 2
		}

		if dist > op {
			return op, errLZOLookbehind
		}
		if op+mLen > outCap {
			return op, errLZOOutputOverrun
		}
		ref := op - dist
		if dist >= mLen {
			copy(dst[op:op+mLen], dst[ref:ref+mLen])
			op += mLen
		} else {
			for range mLen {
				dst[op] = dst[ref]
				op++
				ref++
			}
		}

		lit := t & 3
		if lit == 0 {
			if ip >= inLen {
				return op, errLZONoEOF
			}
			t = int(src[ip])
			ip++
			state = 0
			continue
		}
		if ip+lit > inLen {
			return op, errLZOInputOverrun
		}
		if op+lit > outCap {
			return op, errLZOOutputOverrun
		}
		for range lit {
			dst[op] = src[ip]
			op++
			ip++
		}
		if ip >= inLen {
			return op, errLZONoEOF
		}
		t = int(src[ip])
		ip++
		state = 2
	}
}

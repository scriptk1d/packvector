// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package lzmafast

// ringDict implements a fixed-capacity zero-allocation LZMA circular dictionary buffer
// with contiguous match-copy fast paths and explicit unread read/write cursors.
type ringDict struct {
	buf      []byte
	cap      int
	dictMax  int
	wpos     int
	rpos     int
	avail    int
	total    int64
	poolPtr  *[]byte
	poolTier int
}

func newRingDict(dictCap int) *ringDict {
	if dictCap < MinDictCap {
		dictCap = MinDictCap
	}
	bufCap := dictCap
	buf, ptr, tier := getBufTiered(bufCap)
	return &ringDict{
		buf:      buf,
		cap:      bufCap,
		dictMax:  dictCap,
		poolPtr:  ptr,
		poolTier: tier,
	}
}

func (d *ringDict) release() {
	if d.poolPtr != nil {
		putBufTiered(d.poolPtr, d.poolTier)
		d.poolPtr = nil
	}
	d.buf = nil
}

func (d *ringDict) resetHistory() {
	d.total = 0
}

func (d *ringDict) dictLen() int {
	if d.total >= int64(d.dictMax) {
		return d.dictMax
	}
	return int(d.total)
}

func (d *ringDict) freeSpace() int {
	return d.cap - d.avail
}

func (d *ringDict) prevByte() byte {
	if d.total == 0 {
		return 0
	}
	i := d.wpos - 1
	if i < 0 {
		i += d.cap
	}
	return d.buf[i]
}

func (d *ringDict) byteAt(dist int) byte {
	if dist <= 0 || int64(dist) > d.total || dist > d.dictMax {
		return 0
	}
	i := d.wpos - dist
	if i < 0 {
		i += d.cap
	}
	return d.buf[i]
}

func (d *ringDict) writeByte(c byte) {
	d.buf[d.wpos] = c
	d.wpos++
	if d.wpos == d.cap {
		d.wpos = 0
	}
	d.avail++
	d.total++
}

func (d *ringDict) writeMatch(dist, length int) error {
	if dist <= 0 || int64(dist) > d.total || dist > d.dictMax {
		return ErrCorruptStream
	}
	if d.wpos >= dist && d.wpos+length <= d.cap {
		dst := d.buf[d.wpos : d.wpos+length]
		if dist >= length {
			copy(dst, d.buf[d.wpos-dist:d.wpos-dist+length])
		} else if dist == 1 {
			v := d.buf[d.wpos-1]
			for k := range dst {
				dst[k] = v
			}
		} else {
			src := d.wpos - dist
			copied := copy(dst[:dist], d.buf[src:src+dist])
			for copied < length {
				copied += copy(dst[copied:], dst[:copied])
			}
		}
		d.wpos += length
		if d.wpos == d.cap {
			d.wpos = 0
		}
		d.avail += length
		d.total += int64(length)
		return nil
	}

	src := d.wpos - dist
	if src < 0 {
		src += d.cap
	}
	for range length {
		d.buf[d.wpos] = d.buf[src]
		d.wpos++
		if d.wpos == d.cap {
			d.wpos = 0
		}
		src++
		if src == d.cap {
			src = 0
		}
	}
	d.avail += length
	d.total += int64(length)
	return nil
}

func (d *ringDict) writeBytes(p []byte) int {
	take := min(len(p), d.cap-d.avail)
	if take <= 0 {
		return 0
	}
	first := min(take, d.cap-d.wpos)
	copy(d.buf[d.wpos:d.wpos+first], p[:first])
	if first < take {
		copy(d.buf[0:take-first], p[first:take])
	}
	d.wpos += take
	if d.wpos >= d.cap {
		d.wpos -= d.cap
	}
	d.avail += take
	d.total += int64(take)
	return take
}

func (d *ringDict) readOut(dst []byte) int {
	n := min(len(dst), d.avail)
	if n <= 0 {
		return 0
	}
	first := min(n, d.cap-d.rpos)
	copy(dst[:first], d.buf[d.rpos:d.rpos+first])
	if first < n {
		copy(dst[first:n], d.buf[0:n-first])
	}
	d.rpos += n
	if d.rpos >= d.cap {
		d.rpos -= d.cap
	}
	d.avail -= n
	return n
}

// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package tar

import (
	"io"
	"sync"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

type readAheadChunk struct {
	buf []byte
	n   int
	err error
}

// asyncReadAheadReader decouples stream decompression from TAR parsing and disk writes
// using a small bounded ring of pooled 1 MiB buffers so decompression and disk I/O overlap
// across cores without allocating multi-megabyte codec rings.
type asyncReadAheadReader struct {
	ch        chan readAheadChunk
	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
	inner     io.Closer

	curBuf []byte
	curPos int
	curEnd int
	eofErr error
}

func newAsyncReadAheadReader(rc io.ReadCloser, outerCloser io.Closer) *asyncReadAheadReader {
	r := &asyncReadAheadReader{
		ch:     make(chan readAheadChunk, 4),
		stopCh: make(chan struct{}),
		inner:  outerCloser,
	}
	r.wg.Add(1)
	go r.pump(rc)
	return r
}

func (r *asyncReadAheadReader) pump(src io.Reader) {
	defer r.wg.Done()
	defer close(r.ch)

	for {
		select {
		case <-r.stopCh:
			return
		default:
		}
		buf := vfs.GetLargeBuf()
		n, err := src.Read(buf)
		if n == 0 && err == nil {
			vfs.PutLargeBuf(buf)
			continue
		}
		if n == 0 {
			vfs.PutLargeBuf(buf)
			buf = nil
		}
		select {
		case r.ch <- readAheadChunk{buf: buf, n: n, err: err}:
		case <-r.stopCh:
			if buf != nil {
				vfs.PutLargeBuf(buf)
			}
			return
		}
		if err != nil {
			return
		}
	}
}

func (r *asyncReadAheadReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if r.curPos < r.curEnd {
			n := copy(p, r.curBuf[r.curPos:r.curEnd])
			r.curPos += n
			if r.curPos >= r.curEnd {
				vfs.PutLargeBuf(r.curBuf)
				r.curBuf = nil
				r.curPos = 0
				r.curEnd = 0
				if r.eofErr != nil {
					return n, r.eofErr
				}
			}
			return n, nil
		}
		if r.eofErr != nil {
			return 0, r.eofErr
		}
		chunk, ok := <-r.ch
		if !ok {
			r.eofErr = io.EOF
			return 0, io.EOF
		}
		if chunk.n > 0 {
			r.curBuf = chunk.buf
			r.curPos = 0
			r.curEnd = chunk.n
			if chunk.err != nil {
				r.eofErr = chunk.err
			}
			continue
		}
		if chunk.buf != nil {
			vfs.PutLargeBuf(chunk.buf)
		}
		if chunk.err != nil {
			r.eofErr = chunk.err
			return 0, chunk.err
		}
	}
}

func (r *asyncReadAheadReader) Close() error {
	var closeErr error
	r.closeOnce.Do(func() {
		close(r.stopCh)
		for chunk := range r.ch {
			if chunk.buf != nil {
				vfs.PutLargeBuf(chunk.buf)
			}
		}
		r.wg.Wait()
		if r.curBuf != nil {
			vfs.PutLargeBuf(r.curBuf)
			r.curBuf = nil
			r.curPos = 0
			r.curEnd = 0
		}
		if r.inner != nil {
			closeErr = r.inner.Close()
		}
	})
	return closeErr
}

// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package vfs

import (
	"errors"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ioringOffSqRing      = 0
	ioringOffCqRing      = 0x8000000
	ioringOffSqes        = 0x10000000
	ioringFeatSingleMmap = 1 << 0
	ioringEnterGetEvents = 1 << 0
	ioringOpRead         = 22
	ioringOpWrite        = 23
)

type ioSqringOffsets struct {
	Head        uint32
	Tail        uint32
	RingMask    uint32
	RingEntries uint32
	Flags       uint32
	Dropped     uint32
	Array       uint32
	Resv1       uint32
	UserAddr    uint64
}

type ioCqringOffsets struct {
	Head        uint32
	Tail        uint32
	RingMask    uint32
	RingEntries uint32
	Overflow    uint32
	Cqes        uint32
	Flags       uint32
	Resv1       uint32
	UserAddr    uint64
}

type ioUringParams struct {
	SqEntries    uint32
	CqEntries    uint32
	Flags        uint32
	SqThreadCPU  uint32
	SqThreadIdle uint32
	Features     uint32
	WqFd         uint32
	Resv         [3]uint32
	SqOff        ioSqringOffsets
	CqOff        ioCqringOffsets
}

type ioUringSQE struct {
	Opcode      uint8
	Flags       uint8
	Ioprio      uint16
	Fd          int32
	Off         uint64
	Addr        uint64
	Len         uint32
	OpFlags     uint32
	UserData    uint64
	BufIndex    uint16
	Personality uint16
	SpliceFdIn  int32
	Addr3       uint64
	Pad2        uint64
}

type ioUringCQE struct {
	UserData uint64
	Res      int32
	Flags    uint32
}

// BatchWriteOp describes a single positioned write submitted in a batch.
type BatchWriteOp struct {
	Fd     int
	Data   []byte
	Offset int64
}

// BatchReadOp describes a single positioned read submitted in a batch.
type BatchReadOp struct {
	Fd     int
	Buf    []byte
	Offset int64
	N      int // Populated with bytes read upon completion.
}

// BatchFileIO executes up to N file read/write operations in a single Linux io_uring_enter
// syscall, drastically reducing kernel transition overhead for high-file-count workloads.
// If io_uring is blocked by seccomp or unavailable, callers can inspect UsingIOUring() and
// it transparently falls back to standard pread/pwrite syscalls.
type BatchFileIO struct {
	mu       sync.Mutex
	ringFd   int
	sqRing   []byte
	cqRing   []byte
	sqes     []byte
	singleMM bool
	sqMask   uint32
	cqMask   uint32
	sqCap    uint32
	sqHead   *uint32
	sqTail   *uint32
	sqArray  []uint32
	cqHead   *uint32
	cqTail   *uint32
	cqes     []ioUringCQE
	sqeSlice []ioUringSQE
	closed   bool
}

// NewBatchFileIO initializes a pure-Go Linux io_uring ring (or a transparent fallback if
// io_uring_setup is disallowed by the host kernel/sandbox).
func NewBatchFileIO(entries uint32) (*BatchFileIO, error) {
	if entries == 0 {
		entries = 64
	}
	if entries > 256 {
		entries = 256
	}
	var params ioUringParams
	fd, _, errno := unix.Syscall6(
		unix.SYS_IO_URING_SETUP,
		uintptr(entries),
		uintptr(unsafe.Pointer(&params)),
		0, 0, 0, 0,
	)
	if errno != 0 {
		// Graceful fallback mode (ringFd = -1) when seccomp/old kernel disables io_uring.
		return &BatchFileIO{ringFd: -1}, nil
	}
	ringFd := int(fd)

	sqRingSz := int(params.SqOff.Array) + int(params.SqEntries)*4
	cqRingSz := int(params.CqOff.Cqes) + int(params.CqEntries)*int(unsafe.Sizeof(ioUringCQE{}))
	singleMM := params.Features&ioringFeatSingleMmap != 0
	if singleMM && cqRingSz > sqRingSz {
		sqRingSz = cqRingSz
	}

	sqRing, err := unix.Mmap(ringFd, ioringOffSqRing, sqRingSz, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		_ = unix.Close(ringFd)
		return &BatchFileIO{ringFd: -1}, nil
	}

	var cqRing []byte
	if singleMM {
		cqRing = sqRing
	} else {
		cqRing, err = unix.Mmap(ringFd, ioringOffCqRing, cqRingSz, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
		if err != nil {
			_ = unix.Munmap(sqRing)
			_ = unix.Close(ringFd)
			return &BatchFileIO{ringFd: -1}, nil
		}
	}

	sqesSz := int(params.SqEntries) * int(unsafe.Sizeof(ioUringSQE{}))
	sqes, err := unix.Mmap(ringFd, ioringOffSqes, sqesSz, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		if !singleMM {
			_ = unix.Munmap(cqRing)
		}
		_ = unix.Munmap(sqRing)
		_ = unix.Close(ringFd)
		return &BatchFileIO{ringFd: -1}, nil
	}

	sqBase := unsafe.Pointer(&sqRing[0])
	cqBase := unsafe.Pointer(&cqRing[0])
	sqeBase := unsafe.Pointer(&sqes[0])

	return &BatchFileIO{
		ringFd:   ringFd,
		sqRing:   sqRing,
		cqRing:   cqRing,
		sqes:     sqes,
		singleMM: singleMM,
		sqMask:   *(*uint32)(unsafe.Add(sqBase, params.SqOff.RingMask)),
		cqMask:   *(*uint32)(unsafe.Add(cqBase, params.CqOff.RingMask)),
		sqCap:    params.SqEntries,
		sqHead:   (*uint32)(unsafe.Add(sqBase, params.SqOff.Head)),
		sqTail:   (*uint32)(unsafe.Add(sqBase, params.SqOff.Tail)),
		sqArray:  unsafe.Slice((*uint32)(unsafe.Add(sqBase, params.SqOff.Array)), params.SqEntries),
		cqHead:   (*uint32)(unsafe.Add(cqBase, params.CqOff.Head)),
		cqTail:   (*uint32)(unsafe.Add(cqBase, params.CqOff.Tail)),
		cqes:     unsafe.Slice((*ioUringCQE)(unsafe.Add(cqBase, params.CqOff.Cqes)), params.CqEntries),
		sqeSlice: unsafe.Slice((*ioUringSQE)(sqeBase), params.SqEntries),
	}, nil
}

// UsingIOUring reports whether this BatchFileIO instance is backed by an active Linux io_uring ring.
func (b *BatchFileIO) UsingIOUring() bool {
	return b != nil && b.ringFd >= 0
}

// Close releases the io_uring memory mappings and file descriptor.
func (b *BatchFileIO) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	if b.ringFd < 0 {
		return nil
	}
	if b.sqes != nil {
		_ = unix.Munmap(b.sqes)
		b.sqes = nil
	}
	if !b.singleMM && b.cqRing != nil {
		_ = unix.Munmap(b.cqRing)
	}
	b.cqRing = nil
	if b.sqRing != nil {
		_ = unix.Munmap(b.sqRing)
		b.sqRing = nil
	}
	err := unix.Close(b.ringFd)
	b.ringFd = -1
	return err
}

// WriteFilesBatch submits all positioned writes in minimal io_uring_enter syscalls.
func (b *BatchFileIO) WriteFilesBatch(ops []BatchWriteOp) error {
	if len(ops) == 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errors.New("vfs: BatchFileIO closed")
	}
	if b.ringFd < 0 {
		return fallbackWriteBatch(ops)
	}

	batchMax := int(b.sqCap)
	for start := 0; start < len(ops); start += batchMax {
		end := min(start+batchMax, len(ops))
		chunk := ops[start:end]
		if err := b.submitAndWaitWrites(chunk); err != nil {
			return err
		}
	}
	runtime.KeepAlive(ops)
	return nil
}

func (b *BatchFileIO) submitAndWaitWrites(chunk []BatchWriteOp) error {
	tail := atomic.LoadUint32(b.sqTail)
	var submitted uint32
	for i, op := range chunk {
		if len(op.Data) == 0 {
			continue
		}
		slot := tail & b.sqMask
		b.sqeSlice[slot] = ioUringSQE{
			Opcode:   ioringOpWrite,
			Fd:       int32(op.Fd),
			Off:      uint64(op.Offset),
			Addr:     uint64(uintptr(unsafe.Pointer(&op.Data[0]))),
			Len:      uint32(len(op.Data)),
			UserData: uint64(i),
		}
		b.sqArray[slot] = slot
		tail++
		submitted++
	}
	if submitted == 0 {
		return nil
	}
	atomic.StoreUint32(b.sqTail, tail)

	if err := b.enterAndWait(submitted); err != nil {
		return err
	}

	var firstErr error
	head := atomic.LoadUint32(b.cqHead)
	for completed := uint32(0); completed < submitted; completed++ {
		cqe := b.cqes[head&b.cqMask]
		head++
		idx := int(cqe.UserData)
		if cqe.Res < 0 {
			if firstErr == nil {
				firstErr = syscall.Errno(-cqe.Res)
			}
			continue
		}
		op := chunk[idx]
		if int(cqe.Res) < len(op.Data) {
			// Finish any short write synchronously.
			rem := op.Data[cqe.Res:]
			off := op.Offset + int64(cqe.Res)
			for len(rem) > 0 {
				nw, err := unix.Pwrite(op.Fd, rem, off)
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
					break
				}
				rem = rem[nw:]
				off += int64(nw)
			}
		}
	}
	atomic.StoreUint32(b.cqHead, head)
	runtime.KeepAlive(chunk)
	return firstErr
}

// ReadRangesBatch submits all positioned reads in minimal io_uring_enter syscalls.
func (b *BatchFileIO) ReadRangesBatch(ops []BatchReadOp) error {
	if len(ops) == 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errors.New("vfs: BatchFileIO closed")
	}
	if b.ringFd < 0 {
		return fallbackReadBatch(ops)
	}

	batchMax := int(b.sqCap)
	for start := 0; start < len(ops); start += batchMax {
		end := min(start+batchMax, len(ops))
		chunk := ops[start:end]
		if err := b.submitAndWaitReads(chunk); err != nil {
			return err
		}
	}
	runtime.KeepAlive(ops)
	return nil
}

func (b *BatchFileIO) submitAndWaitReads(chunk []BatchReadOp) error {
	tail := atomic.LoadUint32(b.sqTail)
	var submitted uint32
	for i := range chunk {
		op := &chunk[i]
		op.N = 0
		if len(op.Buf) == 0 {
			continue
		}
		slot := tail & b.sqMask
		b.sqeSlice[slot] = ioUringSQE{
			Opcode:   ioringOpRead,
			Fd:       int32(op.Fd),
			Off:      uint64(op.Offset),
			Addr:     uint64(uintptr(unsafe.Pointer(&op.Buf[0]))),
			Len:      uint32(len(op.Buf)),
			UserData: uint64(i),
		}
		b.sqArray[slot] = slot
		tail++
		submitted++
	}
	if submitted == 0 {
		return nil
	}
	atomic.StoreUint32(b.sqTail, tail)

	if err := b.enterAndWait(submitted); err != nil {
		return err
	}

	var firstErr error
	head := atomic.LoadUint32(b.cqHead)
	for completed := uint32(0); completed < submitted; completed++ {
		cqe := b.cqes[head&b.cqMask]
		head++
		idx := int(cqe.UserData)
		if cqe.Res < 0 {
			if firstErr == nil {
				firstErr = syscall.Errno(-cqe.Res)
			}
			continue
		}
		chunk[idx].N = int(cqe.Res)
	}
	atomic.StoreUint32(b.cqHead, head)
	runtime.KeepAlive(chunk)
	return firstErr
}

func (b *BatchFileIO) enterAndWait(submitted uint32) error {
	for {
		_, _, errno := unix.Syscall6(
			unix.SYS_IO_URING_ENTER,
			uintptr(b.ringFd),
			uintptr(submitted),
			uintptr(submitted),
			uintptr(ioringEnterGetEvents),
			0, 0,
		)
		if errno == 0 {
			return nil
		}
		if errno == unix.EINTR {
			// Wait for remaining completions without re-submitting SQEs.
			submitted = 0
			continue
		}
		return errno
	}
}

func fallbackWriteBatch(ops []BatchWriteOp) error {
	for _, op := range ops {
		rem := op.Data
		off := op.Offset
		for len(rem) > 0 {
			nw, err := unix.Pwrite(op.Fd, rem, off)
			if err != nil {
				return err
			}
			if nw == 0 {
				return io.ErrShortWrite
			}
			rem = rem[nw:]
			off += int64(nw)
		}
	}
	return nil
}

func fallbackReadBatch(ops []BatchReadOp) error {
	for i := range ops {
		if len(ops[i].Buf) == 0 {
			ops[i].N = 0
			continue
		}
		nr, err := unix.Pread(ops[i].Fd, ops[i].Buf, ops[i].Offset)
		ops[i].N = nr
		if err != nil {
			return err
		}
	}
	return nil
}

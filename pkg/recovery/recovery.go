// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package recovery implements SIMD-accelerated Reed-Solomon (.pvrec) fault-tolerant
// recovery records capable of verifying and repairing corrupted or truncated archives.
package recovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scriptk1d/packvector/pkg/simd"
)

const (
	recVersion           uint16 = 1
	recHeaderFixed       int    = 64 // 8 magic + 2 ver + 2 K + 2 M + 2 flags + 8 origSize + 8 shardSize + 32 origSHA256
	maxDataShards        int    = 200
	maxTotalShards       int    = 255
	minShardBytes        int64  = 4 << 10
	maxShardBytes        int64  = 64 << 30
	stripeChunkSize      int    = 64 << 10 // L2-cache-friendly stripe size for AVX2/AVX-512/NEON GF(2^8)
	maxRecoverySlabBytes int64  = 32 << 20 // Single-read contiguous slab limit for Create
)

var (
	zero64K [stripeChunkSize]byte

	stripe64KPool = sync.Pool{
		New: func() any {
			b := make([]byte, stripeChunkSize)
			return &b
		},
	}

	origBuf256KPool = sync.Pool{
		New: func() any {
			b := make([]byte, 256<<10)
			return &b
		},
	}

	recoverySlabSizes = [...]int{
		256 << 10,
		1 << 20,
		4 << 20,
		8 << 20,
		16 << 20,
		32 << 20,
	}

	recoverySlabPools = [len(recoverySlabSizes)]sync.Pool{
		{New: func() any { b := make([]byte, recoverySlabSizes[0]); return &b }},
		{New: func() any { b := make([]byte, recoverySlabSizes[1]); return &b }},
		{New: func() any { b := make([]byte, recoverySlabSizes[2]); return &b }},
		{New: func() any { b := make([]byte, recoverySlabSizes[3]); return &b }},
		{New: func() any { b := make([]byte, recoverySlabSizes[4]); return &b }},
		{New: func() any { b := make([]byte, recoverySlabSizes[5]); return &b }},
	}

	sha256StatePool = sync.Pool{
		New: func() any {
			return &sha256State{h: sha256.New()}
		},
	}
)

func acquireRecoverySlab(size int) (*[]byte, int) {
	for idx, capBytes := range recoverySlabSizes {
		if size <= capBytes {
			return recoverySlabPools[idx].Get().(*[]byte), idx
		}
	}
	b := make([]byte, size)
	return &b, -1
}

func releaseRecoverySlab(ptr *[]byte, idx int) {
	if ptr == nil || idx < 0 || idx >= len(recoverySlabPools) {
		return
	}
	recoverySlabPools[idx].Put(ptr)
}

func acquireSHA256State() *sha256State {
	s := sha256StatePool.Get().(*sha256State)
	s.Reset()
	return s
}

func releaseSHA256State(s *sha256State) {
	if s == nil {
		return
	}
	s.Reset()
	sha256StatePool.Put(s)
}

func readFileRangeAt(ctx context.Context, f *os.File, dst []byte, baseOff int64) (int, error) {
	pos := 0
	for pos < len(dst) {
		if err := ctx.Err(); err != nil {
			return pos, err
		}
		n, err := f.ReadAt(dst[pos:], baseOff+int64(pos))
		if n > 0 {
			pos += n
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return pos, nil
			}
			return pos, err
		}
	}
	return pos, nil
}

var (
	recMagic = [8]byte{'P', 'V', 'R', 'E', 'C', '0', '0', '1'}

	ErrInvalidRecord  = errors.New("recovery: invalid or corrupted .pvrec header")
	ErrTooManyDamaged = errors.New("recovery: damaged shards exceed Reed-Solomon parity budget")
	ErrHashMismatch   = errors.New("recovery: repaired output SHA-256 verification failed")
)

// CreateOptions configures Reed-Solomon recovery record generation.
type CreateOptions struct {
	RedundancyPercent int // 1..50 (default 10)
	Concurrency       int // <=0 uses GOMAXPROCS
}

// ProtectReport summarizes a generated .pvrec recovery record.
type ProtectReport struct {
	ArchivePath    string
	RecordPath     string
	OriginalSize   int64
	DataShards     int
	ParityShards   int
	ShardSize      int64
	RedundancyPct  float64
	OriginalSHA256 [32]byte
	SIMDUsed       string
	Elapsed        time.Duration
}

// VerifyReport summarizes the health of an archive against its .pvrec record.
type VerifyReport struct {
	OriginalSize   int64
	DataShards     int
	ParityShards   int
	ShardSize      int64
	HealthyData    int
	DamagedData    []int
	HealthyParity  int
	DamagedParity  []int
	Repairable     bool
	OriginalSHA256 [32]byte
}

// RepairReport summarizes a completed Reed-Solomon archive repair.
type RepairReport struct {
	ArchivePath    string
	RecordPath     string
	OutputPath     string
	RecoveredCount int
	OriginalSize   int64
	OriginalSHA256 [32]byte
	SIMDUsed       string
	Elapsed        time.Duration
}

type recordHeader struct {
	Version        uint16
	DataShards     int
	ParityShards   int
	Flags          uint16
	OriginalSize   int64
	ShardSize      int64
	OriginalSHA256 [32]byte
	ShardHashes    [][32]byte // len == DataShards + ParityShards
	ParityOffset   int64
}

func chooseGeometry(origSize int64, redundancyPct int) (k, m int, shardSize int64) {
	if redundancyPct <= 0 {
		redundancyPct = 10
	}
	if redundancyPct > 50 {
		redundancyPct = 50
	}
	if origSize <= 0 {
		return 1, 1, minShardBytes
	}

	// Pick K so small files still get multiple recoverable shards and >1 GiB archives scale up to 200 shards.
	switch {
	case origSize <= 64<<10:
		k = 4
	case origSize <= 1<<20:
		k = 16
	case origSize <= 16<<20:
		k = 40
	case origSize <= 128<<20:
		k = 80
	case origSize <= 1<<30:
		k = 160
	default:
		k = maxDataShards
	}
	if k > maxDataShards {
		k = maxDataShards
	}

	shardSize = (origSize + int64(k) - 1) / int64(k)
	// Align shard size up to 64 bytes for clean AVX2/NEON vector access.
	shardSize = (shardSize + 63) &^ 63
	if shardSize < 64 {
		shardSize = 64
	}
	if k > 1 && origSize <= int64(k-1)*shardSize {
		k = max(int((origSize+shardSize-1)/shardSize), 1)
	}

	m = max((k*redundancyPct+99)/100, 1)
	if k+m > maxTotalShards {
		m = maxTotalShards - k
	}
	return k, m, shardSize
}

func readShardPadded(r io.ReaderAt, fileSize int64, shardIdx int, shardSize int64, dst []byte) error {
	clear(dst)
	off := int64(shardIdx) * shardSize
	if off >= fileSize {
		return nil
	}
	want := int(min(shardSize, fileSize-off))
	n, err := r.ReadAt(dst[:want], off)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if n < want {
		clear(dst[n:])
	}
	return nil
}

// Create generates a SIMD-accelerated Reed-Solomon recovery record (.pvrec) for archivePath.
func Create(ctx context.Context, archivePath, recPath string, opts CreateOptions) (ProtectReport, error) {
	start := time.Now()
	if recPath == "" {
		recPath = archivePath + ".pvrec"
	}

	inFile, err := os.Open(archivePath)
	if err != nil {
		return ProtectReport{}, err
	}
	defer inFile.Close()

	st, err := inFile.Stat()
	if err != nil {
		return ProtectReport{}, err
	}
	origSize := st.Size()
	k, m, shardSize := chooseGeometry(origSize, opts.RedundancyPercent)
	mat := buildCauchyMatrix(k, m)

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	// Acquire pooled SHA-256 states so large/batch recovery operations avoid heap churn.
	origState := acquireSHA256State()
	defer releaseSHA256State(origState)
	shardHashes := make([][32]byte, k+m)

	// Allocate parity buffers (for typical archives, parity is 10% of size).
	// For streaming memory safety on huge archives, we compute stripe-by-stripe into a temp parity file.
	tmpRec, err := os.CreateTemp(filepath.Dir(recPath), ".pvrec-tmp-*")
	if err != nil {
		return ProtectReport{}, err
	}
	tmpPath := tmpRec.Name()
	cleanupTmp := true
	defer func() {
		_ = tmpRec.Close()
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	headerLen := int64(recHeaderFixed + (k+m)*32)
	if err := tmpRec.Truncate(headerLen + int64(m)*shardSize); err != nil {
		return ProtectReport{}, err
	}

	var dataHashArr [maxDataShards]*sha256State
	var parityHashArr [maxTotalShards]*sha256State
	dataHashers := dataHashArr[:k]
	for i := range k {
		dataHashers[i] = acquireSHA256State()
	}
	defer func() {
		for i := range k {
			releaseSHA256State(dataHashers[i])
		}
	}()
	parityHashers := parityHashArr[:m]
	for i := range m {
		parityHashers[i] = acquireSHA256State()
	}
	defer func() {
		for i := range m {
			releaseSHA256State(parityHashers[i])
		}
	}()

	var origSHA [32]byte

	if origSize <= maxRecoverySlabBytes {
		var slab []byte
		if origSize > 0 {
			slabPtr, slabIdx := acquireRecoverySlab(int(origSize))
			defer releaseRecoverySlab(slabPtr, slabIdx)
			slab = (*slabPtr)[:origSize]

			rChunks := min(workers, max(1, int(origSize/(512<<10))))
			if rChunks <= 1 {
				nRead, rErr := readFileRangeAt(ctx, inFile, slab, 0)
				if rErr != nil {
					return ProtectReport{}, rErr
				}
				slab = slab[:nRead]
			} else {
				var (
					rWG     sync.WaitGroup
					readErr error
					errOnce sync.Once
				)
				chunkSpan := (origSize + int64(rChunks) - 1) / int64(rChunks)
				rWG.Add(rChunks)
				for c := range rChunks {
					startOff := int64(c) * chunkSpan
					if startOff >= origSize {
						rWG.Done()
						continue
					}
					endOff := min(startOff+chunkSpan, origSize)
					dst := slab[startOff:endOff]
					go func() {
						defer rWG.Done()
						nRead, rErr := readFileRangeAt(ctx, inFile, dst, startOff)
						if rErr != nil {
							errOnce.Do(func() { readErr = rErr })
							return
						}
						if nRead < len(dst) {
							clear(dst[nRead:])
						}
					}()
				}
				rWG.Wait()
				if readErr != nil {
					return ProtectReport{}, readErr
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return ProtectReport{}, err
		}

		// Hash original file bytes once from the L3-resident slab while worker cores compute shard hashes and parity.
		origDone := make(chan struct{})
		go func() {
			defer close(origDone)
			if len(slab) > 0 {
				origState.Write(slab)
			}
			origSHA = origState.Sum32()
		}()

		computeWorkers := workers
		if workers > 1 && origSize >= 256<<10 {
			computeWorkers = workers - 1
		}

		var nextData atomic.Int32
		dWorkers := min(computeWorkers, k)
		var dWG sync.WaitGroup
		dWG.Add(dWorkers)
		for range dWorkers {
			go func() {
				defer dWG.Done()
				for {
					s := int(nextData.Add(1) - 1)
					if s >= k {
						return
					}
					h := dataHashers[s]
					startOff := int64(s) * shardSize
					var partLen int64
					if startOff < int64(len(slab)) {
						endOff := min(startOff+shardSize, int64(len(slab)))
						h.Write(slab[startOff:endOff])
						partLen = endOff - startOff
					}
					remZero := shardSize - partLen
					for remZero > 0 {
						chunk := int(min(remZero, int64(len(zero64K))))
						h.Write(zero64K[:chunk])
						remZero -= int64(chunk)
					}
				}
			}()
		}
		dWG.Wait()

		var (
			nextParity atomic.Int32
			parityErr  error
			errOnce    sync.Once
			pWG        sync.WaitGroup
		)
		pWorkers := min(computeWorkers, m)
		pWG.Add(pWorkers)
		for range pWorkers {
			go func() {
				defer pWG.Done()
				pBufPtr := stripe64KPool.Get().(*[]byte)
				defer stripe64KPool.Put(pBufPtr)
				pBuf := *pBufPtr

				for {
					p := int(nextParity.Add(1) - 1)
					if p >= m {
						return
					}
					row := mat[k+p]
					ph := parityHashers[p]
					for stripeOff := int64(0); stripeOff < shardSize; stripeOff += int64(stripeChunkSize) {
						if err := ctx.Err(); err != nil {
							errOnce.Do(func() { parityErr = err })
							return
						}
						stripeLen := int(min(int64(stripeChunkSize), shardSize-stripeOff))
						dst := pBuf[:stripeLen]
						clear(dst)
						for s := range k {
							fileOff := int64(s)*shardSize + stripeOff
							if fileOff >= int64(len(slab)) {
								break
							}
							avail := min(stripeLen, len(slab)-int(fileOff))
							gfMulAddSlice(dst[:avail], slab[fileOff:fileOff+int64(avail)], row[s])
						}
						ph.Write(dst)
						outOff := headerLen + int64(p)*shardSize + stripeOff
						if _, wErr := tmpRec.WriteAt(dst, outOff); wErr != nil {
							errOnce.Do(func() { parityErr = wErr })
							return
						}
					}
				}
			}()
		}
		pWG.Wait()
		<-origDone
		if parityErr != nil {
			return ProtectReport{}, parityErr
		}
	} else {
		var (
			origErr  error
			origDone = make(chan struct{})
		)
		origBufPtr := origBuf256KPool.Get().(*[]byte)
		defer origBuf256KPool.Put(origBufPtr)
		origBuf := *origBufPtr

		go func() {
			defer close(origDone)
			var pos int64
			for pos < origSize {
				if err := ctx.Err(); err != nil {
					origErr = err
					return
				}
				n, rErr := inFile.ReadAt(origBuf, pos)
				if n > 0 {
					origState.Write(origBuf[:n])
					pos += int64(n)
				}
				if rErr == io.EOF {
					break
				}
				if rErr != nil {
					origErr = rErr
					return
				}
			}
			origSHA = origState.Sum32()
		}()

		var dataStripePtrArr [maxDataShards]*[]byte
		var dataStripesArr [maxDataShards][]byte
		dataStripePtrs := dataStripePtrArr[:k]
		dataStripes := dataStripesArr[:k]
		for s := range k {
			ptr := stripe64KPool.Get().(*[]byte)
			dataStripePtrs[s] = ptr
			dataStripes[s] = *ptr
		}
		defer func() {
			for s := range k {
				if dataStripePtrs[s] != nil {
					stripe64KPool.Put(dataStripePtrs[s])
				}
			}
		}()

		var parityStripePtrArr [maxTotalShards]*[]byte
		var parityStripesArr [maxTotalShards][]byte
		parityStripePtrs := parityStripePtrArr[:m]
		parityStripes := parityStripesArr[:m]
		for p := range m {
			ptr := stripe64KPool.Get().(*[]byte)
			parityStripePtrs[p] = ptr
			parityStripes[p] = *ptr
		}
		defer func() {
			for p := range m {
				if parityStripePtrs[p] != nil {
					stripe64KPool.Put(parityStripePtrs[p])
				}
			}
		}()

		// Striped SIMD encoding: read & hash K data shards in parallel, then compute M parity stripes via AVX-512/AVX2/NEON MulAddGF256!
		for stripeOff := int64(0); stripeOff < shardSize; stripeOff += int64(stripeChunkSize) {
			if err := ctx.Err(); err != nil {
				<-origDone
				return ProtectReport{}, err
			}
			stripeLen := int(min(int64(stripeChunkSize), shardSize-stripeOff))

			var (
				readWG  sync.WaitGroup
				nextS   atomic.Int32
				readErr error
				errOnce sync.Once
			)
			rWorkers := min(workers, k)
			readWG.Add(rWorkers)
			for range rWorkers {
				go func() {
					defer readWG.Done()
					for {
						s := int(nextS.Add(1) - 1)
						if s >= k {
							return
						}
						buf := dataStripes[s][:stripeLen]
						fileOff := int64(s)*shardSize + stripeOff
						if fileOff < origSize {
							toRead := int(min(int64(stripeLen), origSize-fileOff))
							n, rErr := inFile.ReadAt(buf[:toRead], fileOff)
							if rErr != nil && !errors.Is(rErr, io.EOF) {
								errOnce.Do(func() { readErr = rErr })
								return
							}
							if n < stripeLen {
								clear(buf[n:])
							}
						} else {
							clear(buf)
						}
						dataHashers[s].Write(buf)
					}
				}()
			}
			readWG.Wait()
			if readErr != nil {
				<-origDone
				return ProtectReport{}, readErr
			}

			// Fan out parity row computation across CPU cores; each core drives AVX-512/AVX2/NEON MulAddGF256!
			var (
				wg    sync.WaitGroup
				nextP atomic.Int32
			)
			wCount := min(workers, m)
			wg.Add(wCount)
			for range wCount {
				go func() {
					defer wg.Done()
					for {
						p := int(nextP.Add(1) - 1)
						if p >= m {
							return
						}
						row := mat[k+p]
						dst := parityStripes[p][:stripeLen]
						clear(dst)
						for s := range k {
							gfMulAddSlice(dst, dataStripes[s][:stripeLen], row[s])
						}
						parityHashers[p].Write(dst)
					}
				}()
			}
			wg.Wait()

			for p := range m {
				outOff := headerLen + int64(p)*shardSize + stripeOff
				if _, err := tmpRec.WriteAt(parityStripes[p][:stripeLen], outOff); err != nil {
					<-origDone
					return ProtectReport{}, err
				}
			}
		}

		<-origDone
		if origErr != nil {
			return ProtectReport{}, origErr
		}
	}

	for s := range k {
		shardHashes[s] = dataHashers[s].Sum32()
	}
	for p := range m {
		shardHashes[k+p] = parityHashers[p].Sum32()
	}

	hdrBytes := marshalHeader(recordHeader{
		Version:        recVersion,
		DataShards:     k,
		ParityShards:   m,
		OriginalSize:   origSize,
		ShardSize:      shardSize,
		OriginalSHA256: origSHA,
		ShardHashes:    shardHashes,
	})
	if _, err := tmpRec.WriteAt(hdrBytes, 0); err != nil {
		return ProtectReport{}, err
	}
	if err := tmpRec.Close(); err != nil {
		return ProtectReport{}, err
	}
	if err := os.Rename(tmpPath, recPath); err != nil {
		return ProtectReport{}, err
	}
	cleanupTmp = false

	return ProtectReport{
		ArchivePath:    archivePath,
		RecordPath:     recPath,
		OriginalSize:   origSize,
		DataShards:     k,
		ParityShards:   m,
		ShardSize:      shardSize,
		RedundancyPct:  float64(m) * 100.0 / float64(k),
		OriginalSHA256: origSHA,
		SIMDUsed:       simd.Capabilities().PrimarySIMD,
		Elapsed:        time.Since(start),
	}, nil
}

// Verify checks every data and parity shard's SHA-256 digest in parallel across CPU cores and reports repairability.
func Verify(ctx context.Context, archivePath, recPath string) (VerifyReport, error) {
	recFile, err := os.Open(recPath)
	if err != nil {
		return VerifyReport{}, err
	}
	defer recFile.Close()

	hdr, err := parseHeader(recFile)
	if err != nil {
		return VerifyReport{}, err
	}

	arcFile, arcErr := os.Open(archivePath)
	var arcSize int64
	if arcErr == nil {
		defer arcFile.Close()
		if st, sErr := arcFile.Stat(); sErr == nil {
			arcSize = st.Size()
		}
	}

	recStat, _ := recFile.Stat()
	recSize := int64(0)
	if recStat != nil {
		recSize = recStat.Size()
	}

	totalShards := hdr.DataShards + hdr.ParityShards
	healthy := make([]bool, totalShards)
	workers := min(max(runtime.GOMAXPROCS(0), 1), max(totalShards, 1))
	jobCh := make(chan int, totalShards)
	for idx := range totalShards {
		jobCh <- idx
	}
	close(jobCh)

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			buf := make([]byte, min(hdr.ShardSize, 256<<10))
			for idx := range jobCh {
				if ctx.Err() != nil {
					return
				}
				if idx < hdr.DataShards {
					if arcErr != nil {
						continue
					}
					h, hErr := hashShardFromReader(ctx, arcFile, min(arcSize, hdr.OriginalSize), int64(idx)*hdr.ShardSize, hdr.ShardSize, buf)
					if hErr == nil && h == hdr.ShardHashes[idx] {
						healthy[idx] = true
					}
				} else {
					p := idx - hdr.DataShards
					off := hdr.ParityOffset + int64(p)*hdr.ShardSize
					if off+hdr.ShardSize > recSize {
						continue
					}
					h, hErr := hashShardFromReader(ctx, recFile, recSize, off, hdr.ShardSize, buf)
					if hErr == nil && h == hdr.ShardHashes[idx] {
						healthy[idx] = true
					}
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return VerifyReport{}, err
	}

	rep := VerifyReport{
		OriginalSize:   hdr.OriginalSize,
		DataShards:     hdr.DataShards,
		ParityShards:   hdr.ParityShards,
		ShardSize:      hdr.ShardSize,
		OriginalSHA256: hdr.OriginalSHA256,
	}
	for s := range hdr.DataShards {
		if healthy[s] {
			rep.HealthyData++
		} else {
			rep.DamagedData = append(rep.DamagedData, s)
		}
	}
	for p := range hdr.ParityShards {
		if healthy[hdr.DataShards+p] {
			rep.HealthyParity++
		} else {
			rep.DamagedParity = append(rep.DamagedParity, p)
		}
	}
	rep.Repairable = (rep.HealthyData + rep.HealthyParity) >= hdr.DataShards
	return rep, nil
}

type rsDecodePool struct {
	wCount  int
	stepChs []chan int
	doneCh  chan struct{}
}

func newRSDecodePool(workers int, missing []int, k int, invMat [][]byte, inStripes, recovered [][]byte) *rsDecodePool {
	if len(missing) == 0 {
		return nil
	}
	wCount := min(max(workers, 1), len(missing))
	pool := &rsDecodePool{
		wCount:  wCount,
		stepChs: make([]chan int, wCount),
		doneCh:  make(chan struct{}, wCount),
	}
	for w := range wCount {
		ch := make(chan int, 1)
		pool.stepChs[w] = ch
		workerID := w
		go func() {
			for stripeLen := range ch {
				for idx := workerID; idx < len(missing); idx += wCount {
					targetDataShard := missing[idx]
					decodeRow := invMat[targetDataShard]
					dst := recovered[idx][:stripeLen]
					clear(dst)
					for j := range k {
						gfMulAddSlice(dst, inStripes[j][:stripeLen], decodeRow[j])
					}
				}
				pool.doneCh <- struct{}{}
			}
		}()
	}
	return pool
}

func (p *rsDecodePool) DecodeStripe(stripeLen int) {
	if p == nil {
		return
	}
	for _, ch := range p.stepChs {
		ch <- stripeLen
	}
	for range p.wCount {
		<-p.doneCh
	}
}

func (p *rsDecodePool) Close() {
	if p == nil {
		return
	}
	for _, ch := range p.stepChs {
		close(ch)
	}
}

// Repair reconstructs all damaged/missing data shards using SIMD Reed-Solomon decoding
// and verifies the reconstructed file's SHA-256 against the original. When repairing in-place
// (outputPath == archivePath) and the existing archive size is >= OriginalSize, only damaged
// shards are patched in place without requiring 2x temporary disk space.
func Repair(ctx context.Context, archivePath, recPath, outputPath string) (RepairReport, error) {
	start := time.Now()
	if outputPath == "" {
		outputPath = archivePath
	}

	vRep, err := Verify(ctx, archivePath, recPath)
	if err != nil {
		return RepairReport{}, err
	}
	if !vRep.Repairable {
		return RepairReport{}, fmt.Errorf("%w: need %d shards, only %d healthy (%d data + %d parity)",
			ErrTooManyDamaged, vRep.DataShards, vRep.HealthyData+vRep.HealthyParity, vRep.HealthyData, vRep.HealthyParity)
	}

	recFile, err := os.Open(recPath)
	if err != nil {
		return RepairReport{}, err
	}
	defer recFile.Close()
	hdr, err := parseHeader(recFile)
	if err != nil {
		return RepairReport{}, err
	}

	arcFile, arcErr := os.Open(archivePath)
	var arcSize int64
	if arcErr == nil {
		defer func() {
			if arcFile != nil {
				_ = arcFile.Close()
			}
		}()
		if st, sErr := arcFile.Stat(); sErr == nil {
			arcSize = st.Size()
		}
	}

	damagedDataSet := make(map[int]bool, len(vRep.DamagedData))
	for _, idx := range vRep.DamagedData {
		damagedDataSet[idx] = true
	}
	damagedParitySet := make(map[int]bool, len(vRep.DamagedParity))
	for _, idx := range vRep.DamagedParity {
		damagedParitySet[idx] = true
	}

	k := hdr.DataShards
	m := hdr.ParityShards
	fullMat := buildCauchyMatrix(k, m)

	// Pick K surviving shard indices (prefer healthy data shards first, then healthy parity shards).
	surviving := make([]int, 0, k)
	for s := range k {
		if !damagedDataSet[s] {
			surviving = append(surviving, s)
		}
	}
	for p := range m {
		if len(surviving) == k {
			break
		}
		if !damagedParitySet[p] {
			surviving = append(surviving, k+p)
		}
	}
	if len(surviving) < k {
		return RepairReport{}, ErrTooManyDamaged
	}

	subMat := make([][]byte, k)
	for i, rowIdx := range surviving {
		subMat[i] = fullMat[rowIdx]
	}
	invMat, err := invertMatrix(subMat)
	if err != nil {
		return RepairReport{}, err
	}

	workers := max(runtime.GOMAXPROCS(0), 1)
	missingData := vRep.DamagedData
	inPlace := filepath.Clean(outputPath) == filepath.Clean(archivePath) && arcErr == nil && arcSize >= hdr.OriginalSize

	// Pre-allocate stripe buffers and persistent worker goroutines once across the entire repair.
	maxStripe := int(min(int64(stripeChunkSize), hdr.ShardSize))
	inStripes := make([][]byte, k)
	for i := range k {
		inStripes[i] = make([]byte, maxStripe)
	}
	recovered := make([][]byte, len(missingData))
	for i := range missingData {
		recovered[i] = make([]byte, maxStripe)
	}
	pool := newRSDecodePool(workers, missingData, k, invMat, inStripes, recovered)
	defer pool.Close()

	loadSurvivingStripes := func(dataSrc io.ReaderAt, dataSize int64, stripeOff int64, stripeLen int) error {
		for i, shardIdx := range surviving {
			buf := inStripes[i][:stripeLen]
			if shardIdx < k {
				fileOff := int64(shardIdx)*hdr.ShardSize + stripeOff
				if dataSrc != nil && fileOff < dataSize {
					toRead := int(min(int64(stripeLen), dataSize-fileOff))
					n, rErr := dataSrc.ReadAt(buf[:toRead], fileOff)
					if rErr != nil && !errors.Is(rErr, io.EOF) {
						return rErr
					}
					if n < stripeLen {
						clear(buf[n:])
					}
				} else {
					clear(buf)
				}
			} else {
				pIdx := shardIdx - k
				recOff := hdr.ParityOffset + int64(pIdx)*hdr.ShardSize + stripeOff
				n, rErr := recFile.ReadAt(buf, recOff)
				if rErr != nil && !errors.Is(rErr, io.EOF) {
					return rErr
				}
				if n < stripeLen {
					return ErrInvalidRecord
				}
			}
		}
		return nil
	}

	if inPlace {
		_ = arcFile.Close()
		arcFile = nil

		rwFile, err := os.OpenFile(archivePath, os.O_RDWR, 0)
		if err != nil {
			return RepairReport{}, err
		}
		defer rwFile.Close()

		if len(missingData) > 0 {
			for stripeOff := int64(0); stripeOff < hdr.ShardSize; stripeOff += int64(stripeChunkSize) {
				if err := ctx.Err(); err != nil {
					return RepairReport{}, err
				}
				stripeLen := int(min(int64(stripeChunkSize), hdr.ShardSize-stripeOff))
				if err := loadSurvivingStripes(rwFile, min(arcSize, hdr.OriginalSize), stripeOff, stripeLen); err != nil {
					return RepairReport{}, err
				}
				pool.DecodeStripe(stripeLen)

				for idx, targetDataShard := range missingData {
					outOff := int64(targetDataShard)*hdr.ShardSize + stripeOff
					if outOff < hdr.OriginalSize {
						wLen := int(min(int64(stripeLen), hdr.OriginalSize-outOff))
						if _, err := rwFile.WriteAt(recovered[idx][:wLen], outOff); err != nil {
							return RepairReport{}, err
						}
					}
				}
			}
		}

		if arcSize != hdr.OriginalSize {
			if err := rwFile.Truncate(hdr.OriginalSize); err != nil {
				return RepairReport{}, err
			}
		}

		gotSHA, err := verifyReaderSHA256(ctx, io.NewSectionReader(rwFile, 0, hdr.OriginalSize), hdr.OriginalSHA256)
		if err != nil {
			return RepairReport{}, err
		}
		if err := rwFile.Close(); err != nil {
			return RepairReport{}, err
		}
		return RepairReport{
			ArchivePath:    archivePath,
			RecordPath:     recPath,
			OutputPath:     outputPath,
			RecoveredCount: len(missingData),
			OriginalSize:   hdr.OriginalSize,
			OriginalSHA256: gotSHA,
			SIMDUsed:       simd.Capabilities().PrimarySIMD,
			Elapsed:        time.Since(start),
		}, nil
	}

	tmpOut, err := os.CreateTemp(filepath.Dir(outputPath), ".pvrepair-tmp-*")
	if err != nil {
		return RepairReport{}, err
	}
	tmpPath := tmpOut.Name()
	cleanupTmp := true
	defer func() {
		_ = tmpOut.Close()
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpOut.Truncate(hdr.OriginalSize); err != nil {
		return RepairReport{}, err
	}

	// Reconstruct stripe-by-stripe using AVX2/NEON SIMD MulAddGF256!
	for stripeOff := int64(0); stripeOff < hdr.ShardSize; stripeOff += int64(stripeChunkSize) {
		if err := ctx.Err(); err != nil {
			return RepairReport{}, err
		}
		stripeLen := int(min(int64(stripeChunkSize), hdr.ShardSize-stripeOff))
		var dataSrc io.ReaderAt
		if arcErr == nil {
			dataSrc = arcFile
		}
		if err := loadSurvivingStripes(dataSrc, min(arcSize, hdr.OriginalSize), stripeOff, stripeLen); err != nil {
			return RepairReport{}, err
		}

		// Write healthy data stripes directly to output.
		for i, shardIdx := range surviving {
			if shardIdx < k {
				outOff := int64(shardIdx)*hdr.ShardSize + stripeOff
				if outOff < hdr.OriginalSize {
					wLen := int(min(int64(stripeLen), hdr.OriginalSize-outOff))
					if _, err := tmpOut.WriteAt(inStripes[i][:wLen], outOff); err != nil {
						return RepairReport{}, err
					}
				}
			}
		}

		// Reconstruct all missing data shards in parallel via SIMD GF(2^8).
		if len(missingData) > 0 {
			pool.DecodeStripe(stripeLen)
			for idx, targetDataShard := range missingData {
				outOff := int64(targetDataShard)*hdr.ShardSize + stripeOff
				if outOff < hdr.OriginalSize {
					wLen := int(min(int64(stripeLen), hdr.OriginalSize-outOff))
					if _, err := tmpOut.WriteAt(recovered[idx][:wLen], outOff); err != nil {
						return RepairReport{}, err
					}
				}
			}
		}
	}

	// Verify reconstructed file's full SHA-256 matches original byte-for-byte!
	gotSHA, err := verifyReaderSHA256(ctx, io.NewSectionReader(tmpOut, 0, hdr.OriginalSize), hdr.OriginalSHA256)
	if err != nil {
		return RepairReport{}, err
	}
	if err := tmpOut.Close(); err != nil {
		return RepairReport{}, err
	}
	// Close open source handles before atomic rename so Windows allows in-place replacement.
	if arcFile != nil {
		_ = arcFile.Close()
		arcFile = nil
	}
	_ = recFile.Close()
	if err := os.Rename(tmpPath, outputPath); err != nil {
		return RepairReport{}, err
	}
	cleanupTmp = false

	return RepairReport{
		ArchivePath:    archivePath,
		RecordPath:     recPath,
		OutputPath:     outputPath,
		RecoveredCount: len(missingData),
		OriginalSize:   hdr.OriginalSize,
		OriginalSHA256: gotSHA,
		SIMDUsed:       simd.Capabilities().PrimarySIMD,
		Elapsed:        time.Since(start),
	}, nil
}

func verifyReaderSHA256(ctx context.Context, r io.Reader, want [32]byte) ([32]byte, error) {
	h := sha256.New()
	buf := make([]byte, 256<<10)
	for {
		if err := ctx.Err(); err != nil {
			return [32]byte{}, err
		}
		n, err := r.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return [32]byte{}, err
		}
	}
	var got [32]byte
	copy(got[:], h.Sum(nil))
	if got != want {
		return got, ErrHashMismatch
	}
	return got, nil
}

func marshalHeader(h recordHeader) []byte {
	total := recHeaderFixed + len(h.ShardHashes)*32
	out := make([]byte, total)
	copy(out[0:8], recMagic[:])
	binary.LittleEndian.PutUint16(out[8:10], h.Version)
	binary.LittleEndian.PutUint16(out[10:12], uint16(h.DataShards))
	binary.LittleEndian.PutUint16(out[12:14], uint16(h.ParityShards))
	binary.LittleEndian.PutUint16(out[14:16], h.Flags)
	binary.LittleEndian.PutUint64(out[16:24], uint64(h.OriginalSize))
	binary.LittleEndian.PutUint64(out[24:32], uint64(h.ShardSize))
	copy(out[32:64], h.OriginalSHA256[:])
	off := recHeaderFixed
	for i := range h.ShardHashes {
		copy(out[off:off+32], h.ShardHashes[i][:])
		off += 32
	}
	return out
}

func parseHeader(r io.ReaderAt) (recordHeader, error) {
	var fixed [recHeaderFixed]byte
	if _, err := r.ReadAt(fixed[:], 0); err != nil {
		return recordHeader{}, ErrInvalidRecord
	}
	if !bytes.Equal(fixed[0:8], recMagic[:]) {
		return recordHeader{}, ErrInvalidRecord
	}
	ver := binary.LittleEndian.Uint16(fixed[8:10])
	if ver != recVersion {
		return recordHeader{}, fmt.Errorf("%w: unsupported version %d", ErrInvalidRecord, ver)
	}
	k := int(binary.LittleEndian.Uint16(fixed[10:12]))
	m := int(binary.LittleEndian.Uint16(fixed[12:14]))
	if k <= 0 || m <= 0 || k+m > maxTotalShards {
		return recordHeader{}, ErrInvalidRecord
	}
	flags := binary.LittleEndian.Uint16(fixed[14:16])
	origSize := int64(binary.LittleEndian.Uint64(fixed[16:24]))
	shardSize := int64(binary.LittleEndian.Uint64(fixed[24:32]))
	if shardSize <= 0 || shardSize > maxShardBytes {
		return recordHeader{}, ErrInvalidRecord
	}
	if origSize < 0 || origSize > int64(k)*shardSize || (k > 1 && origSize <= int64(k-1)*shardSize) {
		return recordHeader{}, ErrInvalidRecord
	}
	var origSHA [32]byte
	copy(origSHA[:], fixed[32:64])

	hashBytes := make([]byte, (k+m)*32)
	if _, err := r.ReadAt(hashBytes, int64(recHeaderFixed)); err != nil {
		return recordHeader{}, ErrInvalidRecord
	}
	hashes := make([][32]byte, k+m)
	for i := range hashes {
		copy(hashes[i][:], hashBytes[i*32:(i+1)*32])
	}
	return recordHeader{
		Version:        ver,
		DataShards:     k,
		ParityShards:   m,
		Flags:          flags,
		OriginalSize:   origSize,
		ShardSize:      shardSize,
		OriginalSHA256: origSHA,
		ShardHashes:    hashes,
		ParityOffset:   int64(recHeaderFixed + len(hashBytes)),
	}, nil
}

func hashShardFromReader(ctx context.Context, r io.ReaderAt, fileSize, off, shardSize int64, buf []byte) ([32]byte, error) {
	h := sha256.New()
	rem := shardSize
	cur := off
	for rem > 0 {
		if err := ctx.Err(); err != nil {
			return [32]byte{}, err
		}
		step := int(min(rem, int64(len(buf))))
		chunk := buf[:step]
		clear(chunk)
		if cur < fileSize {
			avail := int(min(int64(step), fileSize-cur))
			n, err := r.ReadAt(chunk[:avail], cur)
			if err != nil && !errors.Is(err, io.EOF) {
				return [32]byte{}, err
			}
			if n < avail {
				clear(chunk[n:])
			}
		}
		h.Write(chunk)
		cur += int64(step)
		rem -= int64(step)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

type sha256State struct {
	h      hash.Hash
	sumBuf [sha256.Size]byte
}

func newSHA256State() *sha256State {
	return &sha256State{h: sha256.New()}
}

func (s *sha256State) Reset() {
	s.h.Reset()
}

func (s *sha256State) Write(p []byte) {
	_, _ = s.h.Write(p)
}

func (s *sha256State) Sum32() [32]byte {
	_ = s.h.Sum(s.sumBuf[:0])
	return s.sumBuf
}

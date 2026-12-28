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
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/scriptk1d/packvector/pkg/simd"
)

const (
	recVersion      uint16 = 1
	recHeaderFixed  int    = 64 // 8 magic + 2 ver + 2 K + 2 M + 2 flags + 8 origSize + 8 shardSize + 32 origSHA256
	maxDataShards   int    = 200
	maxTotalShards  int    = 255
	minShardBytes   int64  = 4 << 10
	stripeChunkSize int    = 64 << 10 // L2-cache-friendly stripe size for AVX2/NEON GF(2^8)
)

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

	// Pick K so small files still get multiple recoverable shards and large files stay <= 200 shards.
	switch {
	case origSize <= 64<<10:
		k = 4
	case origSize <= 1<<20:
		k = 16
	case origSize <= 16<<20:
		k = 40
	case origSize <= 128<<20:
		k = 80
	default:
		k = 160
	}
	if k > maxDataShards {
		k = maxDataShards
	}
	m = max((k*redundancyPct+99)/100, 1)
	if k+m > maxTotalShards {
		m = maxTotalShards - k
	}

	shardSize = (origSize + int64(k) - 1) / int64(k)
	// Align shard size up to 64 bytes for clean AVX2/NEON vector access.
	shardSize = (shardSize + 63) &^ 63
	if shardSize < 64 {
		shardSize = 64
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

	// Read/hash original file & shard hashes while computing parity shards in striped cache-hot passes.
	origHasher := sha256.New()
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

	// Compute original file SHA-256 concurrently while encoding parity shards across all CPU cores!
	dataHashers := make([]*sha256State, k)
	for i := range k {
		dataHashers[i] = newSHA256State()
	}
	parityHashers := make([]*sha256State, m)
	for i := range m {
		parityHashers[i] = newSHA256State()
	}

	var (
		origSHA  [32]byte
		origErr  error
		origDone = make(chan struct{})
	)
	go func() {
		defer close(origDone)
		if origSize <= 0 {
			copy(origSHA[:], origHasher.Sum(nil))
			return
		}
		buf := make([]byte, 256<<10)
		var pos int64
		for pos < origSize {
			if err := ctx.Err(); err != nil {
				origErr = err
				return
			}
			n, rErr := inFile.ReadAt(buf, pos)
			if n > 0 {
				origHasher.Write(buf[:n])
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
		copy(origSHA[:], origHasher.Sum(nil))
	}()

	// Pre-allocate reusable stripe buffers once (zero per-stripe heap allocations).
	maxStripe := int(min(int64(stripeChunkSize), shardSize))
	dataStripes := make([][]byte, k)
	for s := range k {
		dataStripes[s] = make([]byte, maxStripe)
	}
	parityStripes := make([][]byte, m)
	for p := range m {
		parityStripes[p] = make([]byte, maxStripe)
	}

	// Striped SIMD encoding: read & hash K data shards in parallel, then compute M parity stripes via AVX2/NEON MulAddGF256!
	for stripeOff := int64(0); stripeOff < shardSize; stripeOff += int64(stripeChunkSize) {
		if err := ctx.Err(); err != nil {
			<-origDone
			return ProtectReport{}, err
		}
		stripeLen := int(min(int64(stripeChunkSize), shardSize-stripeOff))

		var (
			readWG  sync.WaitGroup
			readErr error
			errOnce sync.Once
		)
		sCh := make(chan int, k)
		for s := range k {
			sCh <- s
		}
		close(sCh)
		rWorkers := min(workers, k)
		readWG.Add(rWorkers)
		for range rWorkers {
			go func() {
				defer readWG.Done()
				for s := range sCh {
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

		// Fan out parity row computation across CPU cores; each core drives AVX2/NEON MulAddGF256!
		var wg sync.WaitGroup
		wCount := min(workers, m)
		pCh := make(chan int, m)
		for p := range m {
			pCh <- p
		}
		close(pCh)

		wg.Add(wCount)
		for range wCount {
			go func() {
				defer wg.Done()
				for p := range pCh {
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

// Verify checks every data and parity shard's SHA-256 digest and reports repairability.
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

	rep := VerifyReport{
		OriginalSize:   hdr.OriginalSize,
		DataShards:     hdr.DataShards,
		ParityShards:   hdr.ParityShards,
		ShardSize:      hdr.ShardSize,
		OriginalSHA256: hdr.OriginalSHA256,
	}

	buf := make([]byte, min(hdr.ShardSize, 256<<10))
	for s := range hdr.DataShards {
		if err := ctx.Err(); err != nil {
			return VerifyReport{}, err
		}
		if arcErr != nil {
			rep.DamagedData = append(rep.DamagedData, s)
			continue
		}
		h := hashShardFromReader(arcFile, arcSize, int64(s)*hdr.ShardSize, hdr.ShardSize, buf)
		if h == hdr.ShardHashes[s] {
			rep.HealthyData++
		} else {
			rep.DamagedData = append(rep.DamagedData, s)
		}
	}

	recStat, _ := recFile.Stat()
	recSize := int64(0)
	if recStat != nil {
		recSize = recStat.Size()
	}
	for p := range hdr.ParityShards {
		if err := ctx.Err(); err != nil {
			return VerifyReport{}, err
		}
		off := hdr.ParityOffset + int64(p)*hdr.ShardSize
		if off+hdr.ShardSize > recSize {
			rep.DamagedParity = append(rep.DamagedParity, p)
			continue
		}
		h := hashShardFromReader(recFile, recSize, off, hdr.ShardSize, buf)
		if h == hdr.ShardHashes[hdr.DataShards+p] {
			rep.HealthyParity++
		} else {
			rep.DamagedParity = append(rep.DamagedParity, p)
		}
	}

	rep.Repairable = (rep.HealthyData + rep.HealthyParity) >= hdr.DataShards
	return rep, nil
}

// Repair reconstructs all damaged/missing data shards using SIMD Reed-Solomon decoding,
// verifies the reconstructed file's SHA-256 against the original, and writes outputPath atomically.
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
		defer arcFile.Close()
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

	workers := max(runtime.GOMAXPROCS(0), 1)
	missingData := vRep.DamagedData

	// Reconstruct stripe-by-stripe using AVX2/NEON SIMD MulAddGF256!
	for stripeOff := int64(0); stripeOff < hdr.ShardSize; stripeOff += int64(stripeChunkSize) {
		if err := ctx.Err(); err != nil {
			return RepairReport{}, err
		}
		stripeLen := int(min(int64(stripeChunkSize), hdr.ShardSize-stripeOff))

		// Load the K surviving stripes.
		inStripes := make([][]byte, k)
		for i, shardIdx := range surviving {
			buf := make([]byte, stripeLen)
			if shardIdx < k {
				// Healthy data shard
				fileOff := int64(shardIdx)*hdr.ShardSize + stripeOff
				if arcErr == nil && fileOff < arcSize {
					toRead := int(min(int64(stripeLen), arcSize-fileOff))
					n, _ := arcFile.ReadAt(buf[:toRead], fileOff)
					if n < toRead {
						clear(buf[n:])
					}
				}
			} else {
				// Healthy parity shard
				pIdx := shardIdx - k
				recOff := hdr.ParityOffset + int64(pIdx)*hdr.ShardSize + stripeOff
				if _, err := recFile.ReadAt(buf, recOff); err != nil && !errors.Is(err, io.EOF) {
					return RepairReport{}, err
				}
			}
			inStripes[i] = buf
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
			recovered := make([][]byte, len(missingData))
			for idx := range missingData {
				recovered[idx] = make([]byte, stripeLen)
			}

			var wg sync.WaitGroup
			jobCh := make(chan int, len(missingData))
			for idx := range missingData {
				jobCh <- idx
			}
			close(jobCh)

			wCount := min(workers, len(missingData))
			wg.Add(wCount)
			for range wCount {
				go func() {
					defer wg.Done()
					for idx := range jobCh {
						targetDataShard := missingData[idx]
						decodeRow := invMat[targetDataShard]
						dst := recovered[idx]
						for j := range k {
							gfMulAddSlice(dst, inStripes[j], decodeRow[j])
						}
					}
				}()
			}
			wg.Wait()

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
	if _, err := tmpOut.Seek(0, io.SeekStart); err != nil {
		return RepairReport{}, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, tmpOut); err != nil {
		return RepairReport{}, err
	}
	var gotSHA [32]byte
	copy(gotSHA[:], h.Sum(nil))
	if !bytes.Equal(gotSHA[:], hdr.OriginalSHA256[:]) {
		return RepairReport{}, ErrHashMismatch
	}
	if err := tmpOut.Close(); err != nil {
		return RepairReport{}, err
	}
	// Close open source handles before atomic rename so Windows allows in-place replacement.
	if arcFile != nil {
		_ = arcFile.Close()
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
	if origSize < 0 || shardSize <= 0 || shardSize > 4<<30 {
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

func hashShardFromReader(r io.ReaderAt, fileSize, off, shardSize int64, buf []byte) [32]byte {
	h := sha256.New()
	rem := shardSize
	cur := off
	for rem > 0 {
		step := int(min(rem, int64(len(buf))))
		chunk := buf[:step]
		clear(chunk)
		if cur < fileSize {
			avail := int(min(int64(step), fileSize-cur))
			n, _ := r.ReadAt(chunk[:avail], cur)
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
	return out
}

type sha256State struct {
	h interface {
		io.Writer
		Sum([]byte) []byte
	}
}

func newSHA256State() *sha256State {
	return &sha256State{h: sha256.New()}
}

func (s *sha256State) Write(p []byte) {
	_, _ = s.h.Write(p)
}

func (s *sha256State) Sum32() [32]byte {
	var out [32]byte
	copy(out[:], s.h.Sum(nil))
	return out
}

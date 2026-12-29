// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package recovery

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/scriptk1d/packvector/pkg/simd"
)

const (
	revVersion        uint16 = 1
	revHeaderFixed    int    = 40 // 8 magic + 2 ver + 16 setID + 2 parityIdx + 2 K + 2 M + 8 shardSize
	maxRevHeaderBytes int    = 256 << 10
	maxVolumeNameLen  int    = 512
)

var (
	revMagic = [8]byte{'P', 'V', 'R', 'E', 'V', '0', '0', '1'}

	ErrInvalidVolumeRecord = errors.New("recovery: invalid or corrupted .pvrev volume header")
)

// VolumeOptions configures Reed-Solomon multi-volume recovery (.pvrev) generation.
type VolumeOptions struct {
	RecoveryVolumes   int // explicit M; if <= 0, derived from RedundancyPercent (minimum 1)
	RedundancyPercent int // 1..100 (default 20 when RecoveryVolumes <= 0)
	Concurrency       int // <= 0 uses GOMAXPROCS
}

// VolumeProtectReport summarizes generated .pvrev multi-volume recovery parity files.
type VolumeProtectReport struct {
	SetID           [16]byte
	SetStem         string
	VolumePaths     []string
	RecoveryPaths   []string
	DataVolumes     int
	RecoveryVolumes int
	ShardSize       int64
	TotalDataBytes  int64
	RedundancyPct   float64
	SIMDUsed        string
	Elapsed         time.Duration
}

// VolumeVerifyReport summarizes the health of a split multi-volume set and its .pvrev parity volumes.
type VolumeVerifyReport struct {
	SetID           [16]byte
	Directory       string
	DataVolumes     int
	RecoveryVolumes int
	ShardSize       int64
	TotalDataBytes  int64
	VolumeNames     []string
	VolumeSizes     []int64
	HealthyData     int
	MissingData     []int
	DamagedData     []int
	HealthyRecovery int
	MissingRecovery []int
	DamagedRecovery []int
	Repairable      bool
}

// VolumeRepairReport summarizes a completed multi-volume missing/corrupted volume repair.
type VolumeRepairReport struct {
	SetID           [16]byte
	Directory       string
	RepairedVolumes []string
	RecoveredCount  int
	DataVolumes     int
	RecoveryVolumes int
	TotalDataBytes  int64
	SIMDUsed        string
	Elapsed         time.Duration
}

type revHeader struct {
	Version      uint16
	SetID        [16]byte
	ParityIndex  int
	DataCount    int
	ParityCount  int
	ShardSize    int64
	VolumeNames  []string
	VolumeSizes  []int64
	ShardHashes  [][32]byte // len == DataCount + ParityCount
	ParityOffset int64
}

func isCleanSingleBasename(name string) bool {
	if len(name) == 0 || len(name) > maxVolumeNameLen || !utf8.ValidString(name) {
		return false
	}
	if name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return false
	}
	if filepath.VolumeName(name) != "" || filepath.Base(name) != name {
		return false
	}
	return true
}

func isAllDigitsASCII(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// stripRevSuffix extracts <stem> from "<stem>.r01.pvrev" (case-insensitive) if matched.
func stripRevSuffix(base string) (string, bool) {
	lower := strings.ToLower(base)
	if !strings.HasSuffix(lower, ".pvrev") {
		return "", false
	}
	withoutExt := base[:len(base)-len(".pvrev")]
	dot := strings.LastIndexByte(withoutExt, '.')
	if dot <= 0 || dot+2 >= len(withoutExt) {
		return "", false
	}
	tag := withoutExt[dot+1:]
	if (tag[0] == 'r' || tag[0] == 'R') && isAllDigitsASCII(tag[1:]) {
		return withoutExt[:dot], true
	}
	return withoutExt, true
}

func deriveSingleVolumeStem(base string) string {
	if stem, ok := stripRevSuffix(base); ok {
		return stem
	}
	lower := strings.ToLower(base)

	// e.g. archive.part01.rar or archive.part1.rar
	if strings.HasSuffix(lower, ".rar") {
		noRar := base[:len(base)-4]
		noRarLower := lower[:len(lower)-4]
		if dot := strings.LastIndex(noRarLower, ".part"); dot > 0 && isAllDigitsASCII(noRar[dot+5:]) {
			return noRar[:dot]
		}
		return noRar
	}

	dot := strings.LastIndexByte(base, '.')
	if dot > 0 {
		ext := lower[dot+1:]
		// .001, .002, ...
		if isAllDigitsASCII(ext) {
			return base[:dot]
		}
		// .z01, .z02, .zip, .r00, .r01
		if ext == "zip" || ((ext[0] == 'z' || ext[0] == 'r') && isAllDigitsASCII(ext[1:])) {
			return base[:dot]
		}
	}
	return base
}

func deriveVolumeSetStem(volumePaths []string) string {
	if len(volumePaths) == 0 {
		return "volume"
	}
	stem := deriveSingleVolumeStem(filepath.Base(volumePaths[0]))
	if stem == "" {
		return filepath.Base(volumePaths[0])
	}
	return stem
}

// CreateVolumeSet computes M Cauchy Reed-Solomon recovery parity volumes (<setStem>.r01.pvrev, ...)
// across K ordered split archive volumes (1 <= K <= 200, K+M <= 255) using 64 KiB SIMD GF(2^8) stripes.
func CreateVolumeSet(ctx context.Context, volumePaths []string, outDir string, opts VolumeOptions) (VolumeProtectReport, error) {
	start := time.Now()
	k := len(volumePaths)
	if k < 1 || k > maxDataShards {
		return VolumeProtectReport{}, fmt.Errorf("recovery: volume count %d outside supported range [1, %d]", k, maxDataShards)
	}

	m := opts.RecoveryVolumes
	if m <= 0 {
		pct := opts.RedundancyPercent
		if pct <= 0 {
			pct = 20
		}
		if pct > 100 {
			pct = 100
		}
		m = max((k*pct+99)/100, 1)
		if k+m > maxTotalShards {
			m = maxTotalShards - k
		}
	}
	if m < 1 || k+m > maxTotalShards {
		return VolumeProtectReport{}, fmt.Errorf("recovery: invalid geometry K=%d M=%d (K+M must be <= %d)", k, m, maxTotalShards)
	}

	if outDir == "" {
		outDir = filepath.Dir(volumePaths[0])
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return VolumeProtectReport{}, err
	}

	volFiles := make([]*os.File, 0, k)
	defer func() {
		for _, f := range volFiles {
			if f != nil {
				_ = f.Close()
			}
		}
	}()

	volNames := make([]string, k)
	volSizes := make([]int64, k)
	seenNames := make(map[string]bool, k)
	var maxVolSize int64
	var totalDataBytes int64

	for i, vp := range volumePaths {
		base := filepath.Base(vp)
		if !isCleanSingleBasename(base) {
			return VolumeProtectReport{}, fmt.Errorf("%w: unsafe volume filename %q", ErrInvalidVolumeRecord, base)
		}
		if seenNames[base] {
			return VolumeProtectReport{}, fmt.Errorf("%w: duplicate volume basename %q", ErrInvalidVolumeRecord, base)
		}
		seenNames[base] = true
		volNames[i] = base

		f, err := os.Open(vp)
		if err != nil {
			return VolumeProtectReport{}, err
		}
		volFiles = append(volFiles, f)

		st, err := f.Stat()
		if err != nil {
			return VolumeProtectReport{}, err
		}
		sz := st.Size()
		if sz < 0 || sz > maxShardBytes {
			return VolumeProtectReport{}, fmt.Errorf("%w: unsupported volume size %d", ErrInvalidVolumeRecord, sz)
		}
		volSizes[i] = sz
		totalDataBytes += sz
		if sz > maxVolSize {
			maxVolSize = sz
		}
	}

	shardSize := (maxVolSize + 63) &^ 63
	if shardSize < 64 {
		shardSize = 64
	}

	var setID [16]byte
	if _, err := rand.Read(setID[:]); err != nil {
		return VolumeProtectReport{}, err
	}
	setStem := deriveVolumeSetStem(volumePaths)

	// Compute deterministic header size so parity payload can be streamed directly before hashes finalize.
	dummyHashes := make([][32]byte, k+m)
	headerLen := int64(len(marshalRevHeader(revHeader{
		Version:     revVersion,
		SetID:       setID,
		ParityIndex: 0,
		DataCount:   k,
		ParityCount: m,
		ShardSize:   shardSize,
		VolumeNames: volNames,
		VolumeSizes: volSizes,
		ShardHashes: dummyHashes,
	})))

	tmpFiles := make([]*os.File, 0, m)
	tmpPaths := make([]string, 0, m)
	cleanupTmp := true
	defer func() {
		for _, f := range tmpFiles {
			if f != nil {
				_ = f.Close()
			}
		}
		if cleanupTmp {
			for _, p := range tmpPaths {
				_ = os.Remove(p)
			}
		}
	}()

	for range m {
		tf, err := os.CreateTemp(outDir, ".pvrev-tmp-*")
		if err != nil {
			return VolumeProtectReport{}, err
		}
		if err := tf.Truncate(headerLen + shardSize); err != nil {
			_ = tf.Close()
			_ = os.Remove(tf.Name())
			return VolumeProtectReport{}, err
		}
		tmpFiles = append(tmpFiles, tf)
		tmpPaths = append(tmpPaths, tf.Name())
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	mat := buildCauchyMatrix(k, m)
	dataHashers := make([]*sha256State, k)
	for i := range k {
		dataHashers[i] = newSHA256State()
	}
	parityHashers := make([]*sha256State, m)
	for i := range m {
		parityHashers[i] = newSHA256State()
	}

	maxStripe := int(min(int64(stripeChunkSize), shardSize))
	dataStripes := make([][]byte, k)
	for i := range k {
		dataStripes[i] = make([]byte, maxStripe)
	}
	parityStripes := make([][]byte, m)
	for i := range m {
		parityStripes[i] = make([]byte, maxStripe)
	}

	// Persistent parity encode pool so no goroutines are spawned per 64 KiB stripe.
	encodeRows := make([]int, m)
	for p := range m {
		encodeRows[p] = k + p
	}
	encPool := newRSDecodePool(workers, encodeRows, k, mat, dataStripes, parityStripes)
	defer encPool.Close()

	for stripeOff := int64(0); stripeOff < shardSize; stripeOff += int64(stripeChunkSize) {
		if err := ctx.Err(); err != nil {
			return VolumeProtectReport{}, err
		}
		stripeLen := int(min(int64(stripeChunkSize), shardSize-stripeOff))

		// Read and hash exact data volume bytes in parallel.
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
					if stripeOff < volSizes[s] {
						avail := int(min(int64(stripeLen), volSizes[s]-stripeOff))
						n, rErr := volFiles[s].ReadAt(buf[:avail], stripeOff)
						if rErr != nil && !errors.Is(rErr, io.EOF) {
							errOnce.Do(func() { readErr = rErr })
							return
						}
						if n != avail {
							errOnce.Do(func() { readErr = io.ErrUnexpectedEOF })
							return
						}
						dataHashers[s].Write(buf[:avail])
						if avail < stripeLen {
							clear(buf[avail:])
						}
					} else {
						clear(buf)
					}
				}
			}()
		}
		readWG.Wait()
		if readErr != nil {
			return VolumeProtectReport{}, readErr
		}

		// Compute all M parity stripes concurrently using AVX-512/AVX2/NEON MulAddGF256.
		encPool.DecodeStripe(stripeLen)

		for p := range m {
			pStripe := parityStripes[p][:stripeLen]
			parityHashers[p].Write(pStripe)
			if _, err := tmpFiles[p].WriteAt(pStripe, headerLen+stripeOff); err != nil {
				return VolumeProtectReport{}, err
			}
		}
	}

	shardHashes := make([][32]byte, k+m)
	for s := range k {
		shardHashes[s] = dataHashers[s].Sum32()
	}
	for p := range m {
		shardHashes[k+p] = parityHashers[p].Sum32()
	}

	recoveryPaths := make([]string, m)
	for p := range m {
		hdrBytes := marshalRevHeader(revHeader{
			Version:     revVersion,
			SetID:       setID,
			ParityIndex: p,
			DataCount:   k,
			ParityCount: m,
			ShardSize:   shardSize,
			VolumeNames: volNames,
			VolumeSizes: volSizes,
			ShardHashes: shardHashes,
		})
		if _, err := tmpFiles[p].WriteAt(hdrBytes, 0); err != nil {
			return VolumeProtectReport{}, err
		}
		if err := tmpFiles[p].Close(); err != nil {
			return VolumeProtectReport{}, err
		}
		tmpFiles[p] = nil

		finalPath := filepath.Join(outDir, fmt.Sprintf("%s.r%02d.pvrev", setStem, p+1))
		if err := os.Rename(tmpPaths[p], finalPath); err != nil {
			return VolumeProtectReport{}, err
		}
		recoveryPaths[p] = finalPath
	}
	cleanupTmp = false

	return VolumeProtectReport{
		SetID:           setID,
		SetStem:         setStem,
		VolumePaths:     slices.Clone(volumePaths),
		RecoveryPaths:   recoveryPaths,
		DataVolumes:     k,
		RecoveryVolumes: m,
		ShardSize:       shardSize,
		TotalDataBytes:  totalDataBytes,
		RedundancyPct:   float64(m) * 100.0 / float64(k),
		SIMDUsed:        simd.Capabilities().PrimarySIMD,
		Elapsed:         time.Since(start),
	}, nil
}

type discoveredRevFile struct {
	path string
	size int64
	hdr  revHeader
}

func sameRevSetMetadata(a, b revHeader) bool {
	if a.SetID != b.SetID || a.DataCount != b.DataCount || a.ParityCount != b.ParityCount || a.ShardSize != b.ShardSize {
		return false
	}
	if !slices.Equal(a.VolumeNames, b.VolumeNames) || !slices.Equal(a.VolumeSizes, b.VolumeSizes) {
		return false
	}
	return slices.Equal(a.ShardHashes, b.ShardHashes)
}

func discoverSetRecords(anyPathInSet string) (dir string, canonical revHeader, byParity map[int]discoveredRevFile, orderedPaths []string, err error) {
	if anyPathInSet == "" {
		return "", revHeader{}, nil, nil, ErrInvalidVolumeRecord
	}
	dir = filepath.Dir(anyPathInSet)
	base := filepath.Base(anyPathInSet)

	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", revHeader{}, nil, nil, err
	}

	var allRevs []discoveredRevFile
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(strings.ToLower(ent.Name()), ".pvrev") {
			continue
		}
		fp := filepath.Join(dir, ent.Name())
		f, oErr := os.Open(fp)
		if oErr != nil {
			continue
		}
		st, sErr := f.Stat()
		hdr, pErr := parseRevHeader(f)
		_ = f.Close()
		if sErr != nil || pErr != nil {
			continue
		}
		allRevs = append(allRevs, discoveredRevFile{
			path: fp,
			size: st.Size(),
			hdr:  hdr,
		})
	}
	if len(allRevs) == 0 {
		return "", revHeader{}, nil, nil, fmt.Errorf("%w: no valid .pvrev recovery volumes found in %s", ErrInvalidVolumeRecord, dir)
	}

	var matched *discoveredRevFile

	// 1. Direct .pvrev path match (if anyPathInSet is itself an existing .pvrev file).
	cleanInput := filepath.Clean(anyPathInSet)
	for i := range allRevs {
		if filepath.Clean(allRevs[i].path) == cleanInput {
			matched = &allRevs[i]
			break
		}
	}

	// 2. Exact VolumeNames membership in embedded PVREV001 headers (works even if anyPathInSet was deleted!).
	if matched == nil {
		for i := range allRevs {
			if slices.Contains(allRevs[i].hdr.VolumeNames, base) {
				matched = &allRevs[i]
				break
			}
		}
	}

	// 3. Fallback stem match (e.g. caller passed a deleted .r01.pvrev path while .r02.pvrev survived).
	if matched == nil {
		wantStem := strings.ToLower(deriveSingleVolumeStem(base))
		for i := range allRevs {
			revStem, ok := stripRevSuffix(filepath.Base(allRevs[i].path))
			if ok && strings.ToLower(revStem) == wantStem {
				matched = &allRevs[i]
				break
			}
		}
	}

	if matched == nil {
		return "", revHeader{}, nil, nil, fmt.Errorf("%w: no matching .pvrev volume set found for %q", ErrInvalidVolumeRecord, base)
	}

	canonical = matched.hdr
	byParity = make(map[int]discoveredRevFile, canonical.ParityCount)
	for _, rec := range allRevs {
		if !sameRevSetMetadata(canonical, rec.hdr) {
			continue
		}
		// Prefer complete file size if duplicate copies exist in directory.
		existing, exists := byParity[rec.hdr.ParityIndex]
		wantSize := rec.hdr.ParityOffset + canonical.ShardSize
		if !exists || (existing.size != wantSize && rec.size == wantSize) {
			byParity[rec.hdr.ParityIndex] = rec
		}
	}

	keys := make([]int, 0, len(byParity))
	for p := range byParity {
		keys = append(keys, p)
	}
	slices.Sort(keys)
	orderedPaths = make([]string, 0, len(keys))
	for _, p := range keys {
		orderedPaths = append(orderedPaths, byParity[p].path)
	}
	return dir, canonical, byParity, orderedPaths, nil
}

// DiscoverRecoveryVolumes locates all surviving .pvrev recovery volumes belonging to the same
// volume set as anyPathInSet (which may be any existing or deleted data volume or .pvrev path).
func DiscoverRecoveryVolumes(anyPathInSet string) ([]string, error) {
	_, _, _, paths, err := discoverSetRecords(anyPathInSet)
	if err != nil {
		return nil, err
	}
	return paths, nil
}

func verifyVolumeSetWithRecords(ctx context.Context, dir string, hdr revHeader, byParity map[int]discoveredRevFile, concurrency int) (VolumeVerifyReport, error) {
	k := hdr.DataCount
	m := hdr.ParityCount
	total := k + m

	healthy := make([]bool, total)
	missing := make([]bool, total)

	workers := concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}
	workers = min(workers, max(total, 1))

	jobCh := make(chan int, total)
	for idx := range total {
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
				if idx < k {
					vp := filepath.Join(dir, hdr.VolumeNames[idx])
					f, err := os.Open(vp)
					if err != nil {
						if errors.Is(err, os.ErrNotExist) {
							missing[idx] = true
						}
						continue
					}
					st, sErr := f.Stat()
					if sErr == nil && st.Size() == hdr.VolumeSizes[idx] {
						got, hErr := hashExactRange(ctx, f, 0, hdr.VolumeSizes[idx], buf)
						if hErr == nil && got == hdr.ShardHashes[idx] {
							healthy[idx] = true
						}
					}
					_ = f.Close()
				} else {
					p := idx - k
					rec, ok := byParity[p]
					if !ok {
						missing[idx] = true
						continue
					}
					if rec.size != rec.hdr.ParityOffset+hdr.ShardSize {
						continue
					}
					f, err := os.Open(rec.path)
					if err != nil {
						if errors.Is(err, os.ErrNotExist) {
							missing[idx] = true
						}
						continue
					}
					got, hErr := hashExactRange(ctx, f, rec.hdr.ParityOffset, hdr.ShardSize, buf)
					_ = f.Close()
					if hErr == nil && got == hdr.ShardHashes[idx] {
						healthy[idx] = true
					}
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return VolumeVerifyReport{}, err
	}

	var totalBytes int64
	for _, sz := range hdr.VolumeSizes {
		totalBytes += sz
	}

	rep := VolumeVerifyReport{
		SetID:           hdr.SetID,
		Directory:       dir,
		DataVolumes:     k,
		RecoveryVolumes: m,
		ShardSize:       hdr.ShardSize,
		TotalDataBytes:  totalBytes,
		VolumeNames:     slices.Clone(hdr.VolumeNames),
		VolumeSizes:     slices.Clone(hdr.VolumeSizes),
	}
	for s := range k {
		if healthy[s] {
			rep.HealthyData++
		} else {
			rep.DamagedData = append(rep.DamagedData, s)
			if missing[s] {
				rep.MissingData = append(rep.MissingData, s)
			}
		}
	}
	for p := range m {
		if healthy[k+p] {
			rep.HealthyRecovery++
		} else {
			rep.DamagedRecovery = append(rep.DamagedRecovery, p)
			if missing[k+p] {
				rep.MissingRecovery = append(rep.MissingRecovery, p)
			}
		}
	}
	rep.Repairable = (rep.HealthyData + rep.HealthyRecovery) >= k
	return rep, nil
}

// VerifyVolumeSet verifies all data volumes and .pvrev recovery volumes in parallel using
// metadata from any surviving .pvrev header (even if .001 or other data volumes were deleted).
func VerifyVolumeSet(ctx context.Context, anyPathInSet string) (VolumeVerifyReport, error) {
	dir, hdr, byParity, _, err := discoverSetRecords(anyPathInSet)
	if err != nil {
		return VolumeVerifyReport{}, err
	}
	return verifyVolumeSetWithRecords(ctx, dir, hdr, byParity, 0)
}

// RepairVolumeSet reconstructs all missing or corrupted data volumes in the set atomically
// using Cauchy Reed-Solomon GF(2^8) matrix inversion and SIMD MulAddGF256, verifying each
// reconstructed volume's exact byte length and SHA-256 digest before atomic rename.
func RepairVolumeSet(ctx context.Context, anyPathInSet string, concurrency int) (VolumeRepairReport, error) {
	start := time.Now()
	workers := concurrency
	if workers <= 0 {
		workers = max(runtime.GOMAXPROCS(0), 1)
	}

	dir, hdr, byParity, _, err := discoverSetRecords(anyPathInSet)
	if err != nil {
		return VolumeRepairReport{}, err
	}

	vRep, err := verifyVolumeSetWithRecords(ctx, dir, hdr, byParity, workers)
	if err != nil {
		return VolumeRepairReport{}, err
	}
	if !vRep.Repairable {
		return VolumeRepairReport{}, fmt.Errorf("%w: need %d volumes, only %d healthy (%d data + %d recovery)",
			ErrTooManyDamaged, vRep.DataVolumes, vRep.HealthyData+vRep.HealthyRecovery, vRep.HealthyData, vRep.HealthyRecovery)
	}

	missingData := vRep.DamagedData
	if len(missingData) == 0 {
		return VolumeRepairReport{
			SetID:           hdr.SetID,
			Directory:       dir,
			RecoveredCount:  0,
			DataVolumes:     hdr.DataCount,
			RecoveryVolumes: hdr.ParityCount,
			TotalDataBytes:  vRep.TotalDataBytes,
			SIMDUsed:        simd.Capabilities().PrimarySIMD,
			Elapsed:         time.Since(start),
		}, nil
	}

	k := hdr.DataCount
	m := hdr.ParityCount
	damagedDataSet := make(map[int]bool, len(vRep.DamagedData))
	for _, idx := range vRep.DamagedData {
		damagedDataSet[idx] = true
	}
	damagedRevSet := make(map[int]bool, len(vRep.DamagedRecovery))
	for _, idx := range vRep.DamagedRecovery {
		damagedRevSet[idx] = true
	}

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
		if !damagedRevSet[p] {
			surviving = append(surviving, k+p)
		}
	}
	if len(surviving) < k {
		return VolumeRepairReport{}, ErrTooManyDamaged
	}

	fullMat := buildCauchyMatrix(k, m)
	subMat := make([][]byte, k)
	for i, rowIdx := range surviving {
		subMat[i] = fullMat[rowIdx]
	}
	invMat, err := invertMatrix(subMat)
	if err != nil {
		return VolumeRepairReport{}, err
	}

	type survivingSource struct {
		file      *os.File
		baseOff   int64
		validLen  int64
		isDataVol bool
	}
	sources := make([]survivingSource, 0, k)
	defer func() {
		for _, src := range sources {
			if src.file != nil {
				_ = src.file.Close()
			}
		}
	}()

	for _, shardIdx := range surviving {
		if shardIdx < k {
			vp := filepath.Join(dir, hdr.VolumeNames[shardIdx])
			f, oErr := os.Open(vp)
			if oErr != nil {
				return VolumeRepairReport{}, oErr
			}
			sources = append(sources, survivingSource{
				file:      f,
				baseOff:   0,
				validLen:  hdr.VolumeSizes[shardIdx],
				isDataVol: true,
			})
		} else {
			p := shardIdx - k
			rec := byParity[p]
			f, oErr := os.Open(rec.path)
			if oErr != nil {
				return VolumeRepairReport{}, oErr
			}
			sources = append(sources, survivingSource{
				file:      f,
				baseOff:   rec.hdr.ParityOffset,
				validLen:  hdr.ShardSize,
				isDataVol: false,
			})
		}
	}

	tmpOuts := make([]*os.File, 0, len(missingData))
	tmpPaths := make([]string, 0, len(missingData))
	cleanupTmp := true
	defer func() {
		for _, tf := range tmpOuts {
			if tf != nil {
				_ = tf.Close()
			}
		}
		if cleanupTmp {
			for _, tp := range tmpPaths {
				_ = os.Remove(tp)
			}
		}
	}()

	for _, targetVol := range missingData {
		tf, cErr := os.CreateTemp(dir, ".pvvol-repair-*")
		if cErr != nil {
			return VolumeRepairReport{}, cErr
		}
		if tErr := tf.Truncate(hdr.VolumeSizes[targetVol]); tErr != nil {
			_ = tf.Close()
			_ = os.Remove(tf.Name())
			return VolumeRepairReport{}, tErr
		}
		tmpOuts = append(tmpOuts, tf)
		tmpPaths = append(tmpPaths, tf.Name())
	}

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

	for stripeOff := int64(0); stripeOff < hdr.ShardSize; stripeOff += int64(stripeChunkSize) {
		if err := ctx.Err(); err != nil {
			return VolumeRepairReport{}, err
		}
		stripeLen := int(min(int64(stripeChunkSize), hdr.ShardSize-stripeOff))

		// Read K surviving stripes in parallel.
		var (
			readWG  sync.WaitGroup
			readErr error
			errOnce sync.Once
		)
		rCh := make(chan int, k)
		for i := range k {
			rCh <- i
		}
		close(rCh)

		rWorkers := min(workers, k)
		readWG.Add(rWorkers)
		for range rWorkers {
			go func() {
				defer readWG.Done()
				for i := range rCh {
					src := sources[i]
					buf := inStripes[i][:stripeLen]
					if stripeOff < src.validLen {
						avail := int(min(int64(stripeLen), src.validLen-stripeOff))
						n, rErr := src.file.ReadAt(buf[:avail], src.baseOff+stripeOff)
						if rErr != nil && !errors.Is(rErr, io.EOF) {
							errOnce.Do(func() { readErr = rErr })
							return
						}
						if n != avail {
							errOnce.Do(func() { readErr = io.ErrUnexpectedEOF })
							return
						}
						if avail < stripeLen {
							clear(buf[avail:])
						}
					} else {
						clear(buf)
					}
				}
			}()
		}
		readWG.Wait()
		if readErr != nil {
			return VolumeRepairReport{}, readErr
		}

		pool.DecodeStripe(stripeLen)

		for idx, targetVol := range missingData {
			volSize := hdr.VolumeSizes[targetVol]
			if stripeOff < volSize {
				wLen := int(min(int64(stripeLen), volSize-stripeOff))
				if _, wErr := tmpOuts[idx].WriteAt(recovered[idx][:wLen], stripeOff); wErr != nil {
					return VolumeRepairReport{}, wErr
				}
			}
		}
	}

	// Close surviving read handles and verify every reconstructed volume's full SHA-256 on disk before rename.
	for i := range sources {
		if sources[i].file != nil {
			_ = sources[i].file.Close()
			sources[i].file = nil
		}
	}

	repairedPaths := make([]string, len(missingData))
	for idx, targetVol := range missingData {
		volSize := hdr.VolumeSizes[targetVol]
		if _, vErr := verifyReaderSHA256(ctx, io.NewSectionReader(tmpOuts[idx], 0, volSize), hdr.ShardHashes[targetVol]); vErr != nil {
			return VolumeRepairReport{}, vErr
		}
		if cErr := tmpOuts[idx].Close(); cErr != nil {
			return VolumeRepairReport{}, cErr
		}
		tmpOuts[idx] = nil

		destPath := filepath.Join(dir, hdr.VolumeNames[targetVol])
		if rErr := os.Rename(tmpPaths[idx], destPath); rErr != nil {
			return VolumeRepairReport{}, rErr
		}
		repairedPaths[idx] = destPath
	}
	cleanupTmp = false

	slices.SortFunc(repairedPaths, cmp.Compare)
	return VolumeRepairReport{
		SetID:           hdr.SetID,
		Directory:       dir,
		RepairedVolumes: repairedPaths,
		RecoveredCount:  len(missingData),
		DataVolumes:     k,
		RecoveryVolumes: m,
		TotalDataBytes:  vRep.TotalDataBytes,
		SIMDUsed:        simd.Capabilities().PrimarySIMD,
		Elapsed:         time.Since(start),
	}, nil
}

func hashExactRange(ctx context.Context, r io.ReaderAt, off, size int64, buf []byte) ([32]byte, error) {
	h := sha256.New()
	rem := size
	cur := off
	for rem > 0 {
		if err := ctx.Err(); err != nil {
			return [32]byte{}, err
		}
		step := int(min(rem, int64(len(buf))))
		n, err := r.ReadAt(buf[:step], cur)
		if err != nil && !errors.Is(err, io.EOF) {
			return [32]byte{}, err
		}
		if n != step {
			return [32]byte{}, io.ErrUnexpectedEOF
		}
		h.Write(buf[:step])
		cur += int64(step)
		rem -= int64(step)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func marshalRevHeader(h revHeader) []byte {
	namesBytes := 0
	for _, name := range h.VolumeNames {
		namesBytes += 2 + len(name)
	}
	total := revHeaderFixed + namesBytes + len(h.VolumeSizes)*8 + len(h.ShardHashes)*32
	out := make([]byte, total)

	copy(out[0:8], revMagic[:])
	binary.LittleEndian.PutUint16(out[8:10], h.Version)
	copy(out[10:26], h.SetID[:])
	binary.LittleEndian.PutUint16(out[26:28], uint16(h.ParityIndex))
	binary.LittleEndian.PutUint16(out[28:30], uint16(h.DataCount))
	binary.LittleEndian.PutUint16(out[30:32], uint16(h.ParityCount))
	binary.LittleEndian.PutUint64(out[32:40], uint64(h.ShardSize))

	off := revHeaderFixed
	for _, name := range h.VolumeNames {
		binary.LittleEndian.PutUint16(out[off:off+2], uint16(len(name)))
		off += 2
		copy(out[off:off+len(name)], name)
		off += len(name)
	}
	for _, sz := range h.VolumeSizes {
		binary.LittleEndian.PutUint64(out[off:off+8], uint64(sz))
		off += 8
	}
	for i := range h.ShardHashes {
		copy(out[off:off+32], h.ShardHashes[i][:])
		off += 32
	}
	return out
}

func parseRevHeader(r io.ReaderAt) (revHeader, error) {
	var fixed [revHeaderFixed]byte
	if _, err := r.ReadAt(fixed[:], 0); err != nil {
		return revHeader{}, ErrInvalidVolumeRecord
	}
	if !bytes.Equal(fixed[0:8], revMagic[:]) {
		return revHeader{}, ErrInvalidVolumeRecord
	}
	ver := binary.LittleEndian.Uint16(fixed[8:10])
	if ver != revVersion {
		return revHeader{}, fmt.Errorf("%w: unsupported version %d", ErrInvalidVolumeRecord, ver)
	}
	var setID [16]byte
	copy(setID[:], fixed[10:26])
	pIdx := int(binary.LittleEndian.Uint16(fixed[26:28]))
	k := int(binary.LittleEndian.Uint16(fixed[28:30]))
	m := int(binary.LittleEndian.Uint16(fixed[30:32]))
	if k < 1 || k > maxDataShards || m < 1 || k+m > maxTotalShards || pIdx < 0 || pIdx >= m {
		return revHeader{}, ErrInvalidVolumeRecord
	}
	shardSize := int64(binary.LittleEndian.Uint64(fixed[32:40]))
	if shardSize < 64 || shardSize > maxShardBytes || shardSize%64 != 0 {
		return revHeader{}, ErrInvalidVolumeRecord
	}

	// Read bounded variable header tail (names + sizes + hashes).
	maxTail := k*(2+maxVolumeNameLen) + k*8 + (k+m)*32
	if maxTail > maxRevHeaderBytes {
		maxTail = maxRevHeaderBytes
	}
	tailBuf := make([]byte, maxTail)
	nRead, rErr := r.ReadAt(tailBuf, int64(revHeaderFixed))
	if rErr != nil && !errors.Is(rErr, io.EOF) {
		return revHeader{}, ErrInvalidVolumeRecord
	}
	tail := tailBuf[:nRead]

	pos := 0
	names := make([]string, k)
	seen := make(map[string]bool, k)
	for i := range k {
		if pos+2 > len(tail) {
			return revHeader{}, ErrInvalidVolumeRecord
		}
		nLen := int(binary.LittleEndian.Uint16(tail[pos : pos+2]))
		pos += 2
		if nLen < 1 || nLen > maxVolumeNameLen || pos+nLen > len(tail) {
			return revHeader{}, ErrInvalidVolumeRecord
		}
		name := string(tail[pos : pos+nLen])
		pos += nLen
		if !isCleanSingleBasename(name) || seen[name] {
			return revHeader{}, ErrInvalidVolumeRecord
		}
		seen[name] = true
		names[i] = name
	}

	needRem := k*8 + (k+m)*32
	if pos+needRem > len(tail) {
		return revHeader{}, ErrInvalidVolumeRecord
	}

	sizes := make([]int64, k)
	var maxVolSize int64
	for i := range k {
		sz := int64(binary.LittleEndian.Uint64(tail[pos : pos+8]))
		pos += 8
		if sz < 0 || sz > shardSize {
			return revHeader{}, ErrInvalidVolumeRecord
		}
		if sz > maxVolSize {
			maxVolSize = sz
		}
		sizes[i] = sz
	}
	expectedShard := max((maxVolSize+63)&^63, 64)
	if shardSize != expectedShard {
		return revHeader{}, ErrInvalidVolumeRecord
	}

	hashes := make([][32]byte, k+m)
	for i := range k + m {
		copy(hashes[i][:], tail[pos:pos+32])
		pos += 32
	}

	return revHeader{
		Version:      ver,
		SetID:        setID,
		ParityIndex:  pIdx,
		DataCount:    k,
		ParityCount:  m,
		ShardSize:    shardSize,
		VolumeNames:  names,
		VolumeSizes:  sizes,
		ShardHashes:  hashes,
		ParityOffset: int64(revHeaderFixed + pos),
	}, nil
}

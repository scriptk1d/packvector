// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package recovery

import (
	"bytes"
	"cmp"
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	par2MagicStr      = "PAR2\x00PKT"
	par2HeaderLen     = 64
	par2TypeMain      = "PAR 2.0\x00Main\x00\x00\x00\x00"
	par2TypeFileDesc  = "PAR 2.0\x00FileDesc"
	par2TypeIFSC      = "PAR 2.0\x00IFSC\x00\x00\x00\x00"
	par2TypeRecvSlic  = "PAR 2.0\x00RecvSlic"
	par2TypeCreator   = "PAR 2.0\x00Creator\x00"
	par2MaxDataSlices = 32768
	par2DefaultRedPct = 10
	par2CreatorBanner = "PackVector PAR2 (GF16) Engine"
)

var (
	par2Exp   [65536]uint16
	par2Log   [65536]uint16
	par2Bases [par2MaxDataSlices]uint16

	ErrInvalidPAR2 = errors.New("recovery/par2: invalid or corrupted PAR2 container")
)

func init() {
	const poly = 0x1100B // x^16 + x^12 + x^3 + x + 1
	v := 1
	for i := range 65535 {
		par2Exp[i] = uint16(v)
		par2Log[v] = uint16(i)
		v <<= 1
		if v&0x10000 != 0 {
			v ^= poly
		}
	}
	par2Exp[65535] = par2Exp[0]

	// Precompute the 32,768 standard PAR 2.0 generator bases:
	// n^k where gcd(k, 65535) == 1 (i.e. k not divisible by 3, 5, 17, or 257).
	idx := 0
	for k := 1; k < 65535 && idx < par2MaxDataSlices; k++ {
		if k%3 == 0 || k%5 == 0 || k%17 == 0 || k%257 == 0 {
			continue
		}
		par2Bases[idx] = par2Exp[k]
		idx++
	}
}

func gf16Mul(a, b uint16) uint16 {
	if a == 0 || b == 0 {
		return 0
	}
	return par2Exp[(int(par2Log[a])+int(par2Log[b]))%65535]
}

func gf16Inv(a uint16) uint16 {
	if a == 0 {
		panic("par2: division by zero in GF(2^16)")
	}
	return par2Exp[(65535-int(par2Log[a]))%65535]
}

func gf16Pow(a uint16, exp uint32) uint16 {
	if exp == 0 {
		return 1
	}
	if a == 0 {
		return 0
	}
	return par2Exp[(int(par2Log[a])*int(exp%65535))%65535]
}

// gf16MulAdd accumulates src * coeff in GF(2^16) into dst (little-endian 16-bit words).
// Splits multiplication into two 256-entry LUT lookups (low byte and high byte) for cache-hot speed.
func gf16MulAdd(dst, src []byte, coeff uint16) {
	if coeff == 0 {
		return
	}
	n := len(src)
	if coeff == 1 {
		for i := range n {
			dst[i] ^= src[i]
		}
		return
	}
	var loTab, hiTab [256]uint16
	for b := range 256 {
		loTab[b] = gf16Mul(coeff, uint16(b))
		hiTab[b] = gf16Mul(coeff, uint16(b)<<8)
	}
	for i := 0; i+1 < n; i += 2 {
		prod := loTab[src[i]] ^ hiTab[src[i+1]]
		dst[i] ^= byte(prod)
		dst[i+1] ^= byte(prod >> 8)
	}
}

func invertGF16Matrix(src [][]uint16) ([][]uint16, error) {
	n := len(src)
	aug := make([][]uint16, n)
	for i := range n {
		row := make([]uint16, 2*n)
		copy(row[:n], src[i])
		row[n+i] = 1
		aug[i] = row
	}
	for col := range n {
		pivot := -1
		for r := col; r < n; r++ {
			if aug[r][col] != 0 {
				pivot = r
				break
			}
		}
		if pivot < 0 {
			return nil, errors.New("recovery/par2: singular GF(2^16) recovery matrix")
		}
		if pivot != col {
			aug[col], aug[pivot] = aug[pivot], aug[col]
		}
		invP := gf16Inv(aug[col][col])
		if invP != 1 {
			for j := col; j < 2*n; j++ {
				aug[col][j] = gf16Mul(aug[col][j], invP)
			}
		}
		for r := range n {
			if r == col || aug[r][col] == 0 {
				continue
			}
			f := aug[r][col]
			for j := col; j < 2*n; j++ {
				aug[r][j] ^= gf16Mul(f, aug[col][j])
			}
		}
	}
	inv := make([][]uint16, n)
	for i := range n {
		inv[i] = aug[i][n : 2*n]
	}
	return inv, nil
}

// PAR2Options configures standard PAR 2.0 parity volume creation.
type PAR2Options struct {
	RedundancyPercent int   // 1..100 (default 10)
	SliceSize         int64 // 0 for auto multiple of 4 bytes (at least 4 bytes)
}

// PAR2CreateReport summarizes created PAR 2.0 index and parity volumes.
type PAR2CreateReport struct {
	IndexPath     string
	VolumePaths   []string
	RecoverySetID [16]byte
	SliceSize     int64
	DataSlices    int
	ParitySlices  int
	InputFiles    []string
	Elapsed       time.Duration
}

// PAR2VerifyReport summarizes file/slice integrity across a PAR 2.0 recovery set.
type PAR2VerifyReport struct {
	IndexPath       string
	RecoverySetID   [16]byte
	SliceSize       int64
	TotalFiles      int
	TotalDataSlices int
	HealthySlices   int
	MissingFiles    []string
	DamagedFiles    []string
	RecoverySlices  int
	NeededRecovery  int
	Repairable      bool
}

// PAR2RepairReport summarizes repaired data via PAR 2.0 parity volumes.
type PAR2RepairReport struct {
	IndexPath       string
	RecoverySetID   [16]byte
	RepairedFiles   []string
	RecoveredSlices int
	Elapsed         time.Duration
}

type par2FileMeta struct {
	fileID      [16]byte
	relName     string
	diskPath    string
	size        int64
	hashFull    [16]byte
	hash16K     [16]byte
	sliceHashes [][20]byte // 16B MD5 + 4B CRC32LE
	numSlices   int
}

// CreatePAR2 creates a PAR 2.0 index (.par2) plus Reed-Solomon GF(2^16) parity volume (.vol00+NN.par2).
func CreatePAR2(ctx context.Context, inputFiles []string, indexPath string, opts PAR2Options) (PAR2CreateReport, error) {
	t0 := time.Now()
	if len(inputFiles) == 0 {
		return PAR2CreateReport{}, errors.New("recovery/par2: at least one input file required")
	}
	redPct := opts.RedundancyPercent
	if redPct < 1 || redPct > 100 {
		redPct = par2DefaultRedPct
	}
	baseDir := filepath.Dir(indexPath)
	if baseDir == "" || baseDir == "." {
		baseDir = filepath.Dir(inputFiles[0])
	}
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return PAR2CreateReport{}, err
	}

	var totalBytes int64
	type rawFile struct {
		diskPath string
		relName  string
		size     int64
	}
	var inputs []rawFile
	for _, p := range inputFiles {
		st, err := os.Stat(p)
		if err != nil {
			return PAR2CreateReport{}, err
		}
		if st.IsDir() {
			return PAR2CreateReport{}, fmt.Errorf("recovery/par2: directory %q cannot be passed directly", p)
		}
		totalBytes += st.Size()
		rel := filepath.Base(p)
		inputs = append(inputs, rawFile{diskPath: p, relName: rel, size: st.Size()})
	}

	sliceSize := opts.SliceSize
	if sliceSize <= 0 {
		sliceSize = computePAR2SliceSize(totalBytes, len(inputs))
	}
	sliceSize = ((sliceSize + 3) / 4) * 4
	if sliceSize < 4 {
		sliceSize = 4
	}

	metas := make([]par2FileMeta, 0, len(inputs))
	for _, rf := range inputs {
		if err := ctx.Err(); err != nil {
			return PAR2CreateReport{}, err
		}
		f, err := os.Open(rf.diskPath)
		if err != nil {
			return PAR2CreateReport{}, err
		}
		hFull := md5.New()
		h16k := md5.New()
		nSlices := int((rf.size + sliceSize - 1) / sliceSize)
		if rf.size == 0 {
			nSlices = 0
		}
		if nSlices == 0 && rf.size > 0 {
			nSlices = 1
		}
		sHashes := make([][20]byte, 0, nSlices)
		buf := make([]byte, sliceSize)
		var readSoFar int64
		for sIdx := range nSlices {
			_ = sIdx
			clear(buf)
			toRead := int(min(sliceSize, rf.size-readSoFar))
			if toRead > 0 {
				if _, rErr := io.ReadFull(f, buf[:toRead]); rErr != nil {
					_ = f.Close()
					return PAR2CreateReport{}, rErr
				}
				_, _ = hFull.Write(buf[:toRead])
				if readSoFar < 16384 {
					rem16k := int(min(int64(toRead), 16384-readSoFar))
					_, _ = h16k.Write(buf[:rem16k])
				}
				readSoFar += int64(toRead)
			}
			sMD5 := md5.Sum(buf)
			sCRC := crc32.ChecksumIEEE(buf)
			var entry [20]byte
			copy(entry[:16], sMD5[:])
			binary.LittleEndian.PutUint32(entry[16:20], sCRC)
			sHashes = append(sHashes, entry)
		}
		_ = f.Close()

		var fm par2FileMeta
		fm.diskPath = rf.diskPath
		fm.relName = filepath.ToSlash(rf.relName)
		fm.size = rf.size
		copy(fm.hashFull[:], hFull.Sum(nil))
		copy(fm.hash16K[:], h16k.Sum(nil))
		fm.numSlices = nSlices
		fm.sliceHashes = sHashes

		// PAR2 FileID = MD5(hash_16k || uint64(length) || name)
		fidH := md5.New()
		_, _ = fidH.Write(fm.hash16K[:])
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(fm.size))
		_, _ = fidH.Write(lenBuf[:])
		_, _ = fidH.Write([]byte(fm.relName))
		copy(fm.fileID[:], fidH.Sum(nil))

		metas = append(metas, fm)
	}

	slices.SortFunc(metas, func(a, b par2FileMeta) int {
		return bytes.Compare(a.fileID[:], b.fileID[:])
	})

	totalSlices := 0
	for i := range metas {
		totalSlices += metas[i].numSlices
	}
	if totalSlices == 0 {
		totalSlices = 1
	}
	if totalSlices > par2MaxDataSlices {
		return PAR2CreateReport{}, fmt.Errorf("recovery/par2: total slices %d exceed %d limit", totalSlices, par2MaxDataSlices)
	}
	paritySlices := max(1, (totalSlices*redPct+99)/100)

	// Build Main packet body -> derive RecoverySetID = MD5(MainBody).
	var mainBody bytes.Buffer
	var u64 [8]byte
	var u32 [4]byte
	binary.LittleEndian.PutUint64(u64[:], uint64(sliceSize))
	mainBody.Write(u64[:])
	binary.LittleEndian.PutUint32(u32[:], uint32(len(metas)))
	mainBody.Write(u32[:])
	for i := range metas {
		mainBody.Write(metas[i].fileID[:])
	}
	setID := md5.Sum(mainBody.Bytes())

	mainPkt := encodePAR2Packet(par2TypeMain, setID, mainBody.Bytes())
	var metaPackets bytes.Buffer
	metaPackets.Write(mainPkt)

	for i := range metas {
		fm := &metas[i]
		// FileDesc packet
		var fd bytes.Buffer
		fd.Write(fm.fileID[:])
		fd.Write(fm.hashFull[:])
		fd.Write(fm.hash16K[:])
		binary.LittleEndian.PutUint64(u64[:], uint64(fm.size))
		fd.Write(u64[:])
		fd.WriteString(fm.relName)
		for fd.Len()%4 != 0 {
			fd.WriteByte(0)
		}
		metaPackets.Write(encodePAR2Packet(par2TypeFileDesc, setID, fd.Bytes()))

		// IFSC packet
		if fm.numSlices > 0 {
			var ifsc bytes.Buffer
			ifsc.Write(fm.fileID[:])
			for _, sh := range fm.sliceHashes {
				ifsc.Write(sh[:])
			}
			metaPackets.Write(encodePAR2Packet(par2TypeIFSC, setID, ifsc.Bytes()))
		}
	}
	creatorPkt := encodePAR2Packet(par2TypeCreator, setID, padTo4([]byte(par2CreatorBanner)))

	// Compute parity slices over GF(2^16) cleanly streaming one data slice at a time.
	parityBufs := make([][]byte, paritySlices)
	for p := range paritySlices {
		parityBufs[p] = make([]byte, sliceSize)
	}
	globalSlice := 0
	sliceData := make([]byte, sliceSize)
	for i := range metas {
		fm := &metas[i]
		if fm.numSlices == 0 {
			continue
		}
		f, err := os.Open(fm.diskPath)
		if err != nil {
			return PAR2CreateReport{}, err
		}
		var rem int64 = fm.size
		for sIdx := 0; sIdx < fm.numSlices; sIdx++ {
			if err := ctx.Err(); err != nil {
				_ = f.Close()
				return PAR2CreateReport{}, err
			}
			clear(sliceData)
			want := int(min(sliceSize, rem))
			if want > 0 {
				if _, rErr := io.ReadFull(f, sliceData[:want]); rErr != nil {
					_ = f.Close()
					return PAR2CreateReport{}, rErr
				}
				rem -= int64(want)
			}
			base := par2Bases[globalSlice]
			for p := range paritySlices {
				coeff := gf16Pow(base, uint32(p))
				gf16MulAdd(parityBufs[p], sliceData, coeff)
			}
			globalSlice++
		}
		_ = f.Close()
	}

	// Write index .par2 and volume .vol00+NN.par2 atomically.
	var idxBuf bytes.Buffer
	idxBuf.Write(metaPackets.Bytes())
	idxBuf.Write(creatorPkt)
	if err := os.WriteFile(indexPath, idxBuf.Bytes(), 0o644); err != nil {
		return PAR2CreateReport{}, err
	}

	stem := strings.TrimSuffix(indexPath, filepath.Ext(indexPath))
	volPath := fmt.Sprintf("%s.vol00+%02d.par2", stem, paritySlices)
	var volBuf bytes.Buffer
	volBuf.Write(mainPkt)
	for i := range metas {
		fm := &metas[i]
		var fd bytes.Buffer
		fd.Write(fm.fileID[:])
		fd.Write(fm.hashFull[:])
		fd.Write(fm.hash16K[:])
		binary.LittleEndian.PutUint64(u64[:], uint64(fm.size))
		fd.Write(u64[:])
		fd.WriteString(fm.relName)
		for fd.Len()%4 != 0 {
			fd.WriteByte(0)
		}
		volBuf.Write(encodePAR2Packet(par2TypeFileDesc, setID, fd.Bytes()))
	}
	for p := range paritySlices {
		var rsBody bytes.Buffer
		binary.LittleEndian.PutUint32(u32[:], uint32(p))
		rsBody.Write(u32[:])
		rsBody.Write(parityBufs[p])
		volBuf.Write(encodePAR2Packet(par2TypeRecvSlic, setID, rsBody.Bytes()))
	}
	volBuf.Write(creatorPkt)
	if err := os.WriteFile(volPath, volBuf.Bytes(), 0o644); err != nil {
		return PAR2CreateReport{}, err
	}

	inList := make([]string, len(metas))
	for i := range metas {
		inList[i] = metas[i].relName
	}
	return PAR2CreateReport{
		IndexPath:     indexPath,
		VolumePaths:   []string{volPath},
		RecoverySetID: setID,
		SliceSize:     sliceSize,
		DataSlices:    totalSlices,
		ParitySlices:  paritySlices,
		InputFiles:    inList,
		Elapsed:       time.Since(t0),
	}, nil
}

type par2LoadedSet struct {
	setID      [16]byte
	sliceSize  int64
	files      []par2FileMeta
	recvSlices map[uint32][]byte
}

func loadPAR2Set(ctx context.Context, indexPath string) (*par2LoadedSet, error) {
	dir := filepath.Dir(indexPath)
	base := filepath.Base(indexPath)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	if idx := strings.Index(strings.ToLower(stem), ".vol"); idx > 0 {
		stem = stem[:idx]
	}

	candidates := []string{indexPath}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, de := range entries {
			if de.IsDir() {
				continue
			}
			n := de.Name()
			if strings.HasSuffix(strings.ToLower(n), ".par2") && strings.HasPrefix(n, stem) {
				full := filepath.Join(dir, n)
				if full != indexPath {
					candidates = append(candidates, full)
				}
			}
		}
	}

	var (
		hasMain    bool
		setID      [16]byte
		sliceSize  int64
		mainOrder  [][16]byte
		fileDescs  = make(map[[16]byte]*par2FileMeta)
		ifscs      = make(map[[16]byte][][20]byte)
		recvSlices = make(map[uint32][]byte)
	)

	for _, p := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for pos := 0; pos+par2HeaderLen <= len(raw); {
			if string(raw[pos:pos+8]) != par2MagicStr {
				// Scan forward for next valid packet header in partially damaged .par2 files.
				next := bytes.Index(raw[pos+1:], []byte(par2MagicStr))
				if next < 0 {
					break
				}
				pos += 1 + next
				continue
			}
			pktLen := binary.LittleEndian.Uint64(raw[pos+8 : pos+16])
			if pktLen < par2HeaderLen || pktLen%4 != 0 || uint64(pos)+pktLen > uint64(len(raw)) {
				pos += 8
				continue
			}
			pkt := raw[pos : pos+int(pktLen)]
			pos += int(pktLen)

			expectMD5 := md5.Sum(pkt[32:])
			if !bytes.Equal(expectMD5[:], pkt[16:32]) {
				continue // skip corrupted packet
			}
			var curSet [16]byte
			copy(curSet[:], pkt[32:48])
			if hasMain && curSet != setID {
				continue
			}
			pType := string(pkt[48:64])
			body := pkt[par2HeaderLen:]

			switch pType {
			case par2TypeMain:
				if len(body) < 12 {
					continue
				}
				if !hasMain {
					setID = curSet
					sliceSize = int64(binary.LittleEndian.Uint64(body[0:8]))
					cnt := int(binary.LittleEndian.Uint32(body[8:12]))
					if 12+cnt*16 > len(body) || sliceSize <= 0 || sliceSize%4 != 0 {
						continue
					}
					for i := range cnt {
						var fid [16]byte
						copy(fid[:], body[12+i*16:12+(i+1)*16])
						mainOrder = append(mainOrder, fid)
					}
					hasMain = true
				}
			case par2TypeFileDesc:
				if len(body) < 56 {
					continue
				}
				var fm par2FileMeta
				copy(fm.fileID[:], body[0:16])
				copy(fm.hashFull[:], body[16:32])
				copy(fm.hash16K[:], body[32:48])
				fm.size = int64(binary.LittleEndian.Uint64(body[48:56]))
				fm.relName = strings.TrimRight(string(body[56:]), "\x00")
				fm.diskPath = filepath.Join(dir, filepath.FromSlash(fm.relName))
				if _, exists := fileDescs[fm.fileID]; !exists {
					fileDescs[fm.fileID] = &fm
				}
			case par2TypeIFSC:
				if len(body) < 16 {
					continue
				}
				var fid [16]byte
				copy(fid[:], body[0:16])
				if _, exists := ifscs[fid]; exists {
					continue
				}
				rem := body[16:]
				cnt := len(rem) / 20
				entries := make([][20]byte, cnt)
				for i := range cnt {
					copy(entries[i][:], rem[i*20:(i+1)*20])
				}
				ifscs[fid] = entries
			case par2TypeRecvSlic:
				if len(body) < 4 {
					continue
				}
				exp := binary.LittleEndian.Uint32(body[0:4])
				if _, exists := recvSlices[exp]; !exists {
					recvSlices[exp] = bytes.Clone(body[4:])
				}
			}
		}
	}

	if !hasMain || len(mainOrder) == 0 {
		return nil, ErrInvalidPAR2
	}

	orderedFiles := make([]par2FileMeta, 0, len(mainOrder))
	for _, fid := range mainOrder {
		fd, ok := fileDescs[fid]
		if !ok {
			return nil, ErrInvalidPAR2
		}
		fm := *fd
		fm.sliceHashes = ifscs[fid]
		fm.numSlices = len(fm.sliceHashes)
		if fm.size > 0 && fm.numSlices == 0 {
			fm.numSlices = int((fm.size + sliceSize - 1) / sliceSize)
		}
		orderedFiles = append(orderedFiles, fm)
	}

	return &par2LoadedSet{
		setID:      setID,
		sliceSize:  sliceSize,
		files:      orderedFiles,
		recvSlices: recvSlices,
	}, nil
}

// VerifyPAR2 verifies files and recovery slices in a PAR 2.0 recovery set.
func VerifyPAR2(ctx context.Context, indexPath string) (PAR2VerifyReport, error) {
	st, err := loadPAR2Set(ctx, indexPath)
	if err != nil {
		return PAR2VerifyReport{}, err
	}

	rep := PAR2VerifyReport{
		IndexPath:      indexPath,
		RecoverySetID:  st.setID,
		SliceSize:      st.sliceSize,
		TotalFiles:     len(st.files),
		RecoverySlices: len(st.recvSlices),
	}

	sliceBuf := make([]byte, st.sliceSize)
	for i := range st.files {
		fm := &st.files[i]
		rep.TotalDataSlices += fm.numSlices
		f, oErr := os.Open(fm.diskPath)
		if oErr != nil {
			rep.MissingFiles = append(rep.MissingFiles, fm.relName)
			rep.NeededRecovery += fm.numSlices
			continue
		}
		info, _ := f.Stat()
		if info == nil || info.Size() != fm.size {
			rep.DamagedFiles = append(rep.DamagedFiles, fm.relName)
		}

		badInFile := 0
		var rem int64 = fm.size
		for sIdx := range fm.numSlices {
			if err := ctx.Err(); err != nil {
				_ = f.Close()
				return PAR2VerifyReport{}, err
			}
			clear(sliceBuf)
			want := int(min(st.sliceSize, rem))
			readOK := true
			if want > 0 {
				if _, rErr := io.ReadFull(f, sliceBuf[:want]); rErr != nil {
					readOK = false
				}
				rem -= int64(want)
			}
			if !readOK {
				badInFile++
				continue
			}
			sMD5 := md5.Sum(sliceBuf)
			if sIdx < len(fm.sliceHashes) {
				if !bytes.Equal(sMD5[:], fm.sliceHashes[sIdx][:16]) {
					badInFile++
					continue
				}
			}
			rep.HealthySlices++
		}
		_ = f.Close()

		if badInFile > 0 {
			if !slices.Contains(rep.DamagedFiles, fm.relName) {
				rep.DamagedFiles = append(rep.DamagedFiles, fm.relName)
			}
			rep.NeededRecovery += badInFile
		}
	}

	rep.Repairable = rep.NeededRecovery > 0 && rep.RecoverySlices >= rep.NeededRecovery
	return rep, nil
}

// RepairPAR2 repairs damaged or missing files belonging to a PAR 2.0 recovery set via GF(2^16) matrix inversion.
func RepairPAR2(ctx context.Context, indexPath string) (PAR2RepairReport, error) {
	t0 := time.Now()
	st, err := loadPAR2Set(ctx, indexPath)
	if err != nil {
		return PAR2RepairReport{}, err
	}

	type sliceStatus struct {
		fileIdx   int
		localIdx  int
		globalIdx int
		healthy   bool
		data      []byte
	}
	var allSlices []sliceStatus
	var badIdx []int
	globalIdx := 0

	sliceBuf := make([]byte, st.sliceSize)
	for fIdx := range st.files {
		fm := &st.files[fIdx]
		f, oErr := os.Open(fm.diskPath)
		var fileSizeActual int64
		if oErr == nil {
			if fi, sErr := f.Stat(); sErr == nil {
				fileSizeActual = fi.Size()
			}
		}
		var rem int64 = fm.size
		for sIdx := range fm.numSlices {
			if err := ctx.Err(); err != nil {
				if f != nil {
					_ = f.Close()
				}
				return PAR2RepairReport{}, err
			}
			ss := sliceStatus{
				fileIdx:   fIdx,
				localIdx:  sIdx,
				globalIdx: globalIdx,
			}
			globalIdx++

			healthy := false
			clear(sliceBuf)
			if f != nil && fileSizeActual == fm.size {
				want := int(min(st.sliceSize, rem))
				off := int64(sIdx) * st.sliceSize
				if want == 0 {
					healthy = true
				} else if _, rErr := f.ReadAt(sliceBuf[:want], off); rErr == nil {
					sMD5 := md5.Sum(sliceBuf)
					if sIdx < len(fm.sliceHashes) && bytes.Equal(sMD5[:], fm.sliceHashes[sIdx][:16]) {
						healthy = true
						ss.data = bytes.Clone(sliceBuf)
					}
				}
			}
			rem -= min(st.sliceSize, rem)
			ss.healthy = healthy
			allSlices = append(allSlices, ss)
			if !healthy {
				badIdx = append(badIdx, len(allSlices)-1)
			}
		}
		if f != nil {
			_ = f.Close()
		}
	}

	if len(badIdx) == 0 {
		return PAR2RepairReport{
			IndexPath:     indexPath,
			RecoverySetID: st.setID,
			Elapsed:       time.Since(t0),
		}, nil
	}
	if len(badIdx) > len(st.recvSlices) {
		return PAR2RepairReport{}, fmt.Errorf("%w: need %d recovery slices, found %d", ErrTooManyDamaged, len(badIdx), len(st.recvSlices))
	}

	exps := make([]uint32, 0, len(st.recvSlices))
	for e, b := range st.recvSlices {
		if int64(len(b)) == st.sliceSize {
			exps = append(exps, e)
		}
	}
	slices.Sort(exps)
	r := len(badIdx)
	if len(exps) < r {
		return PAR2RepairReport{}, fmt.Errorf("%w: valid recovery slices %d < damaged %d", ErrTooManyDamaged, len(exps), r)
	}
	selectedExps := exps[:r]

	// Subtract contributions of all healthy data slices from each selected recovery slice.
	rhs := make([][]byte, r)
	for row := range r {
		rhs[row] = bytes.Clone(st.recvSlices[selectedExps[row]])
	}
	for i := range allSlices {
		if !allSlices[i].healthy {
			continue
		}
		base := par2Bases[allSlices[i].globalIdx]
		for row := range r {
			coeff := gf16Pow(base, selectedExps[row])
			gf16MulAdd(rhs[row], allSlices[i].data, coeff)
		}
	}

	// Build r x r Vandermonde decode matrix over GF(2^16) and invert.
	mat := make([][]uint16, r)
	for row := range r {
		mat[row] = make([]uint16, r)
		for col := range r {
			base := par2Bases[allSlices[badIdx[col]].globalIdx]
			mat[row][col] = gf16Pow(base, selectedExps[row])
		}
	}
	inv, err := invertGF16Matrix(mat)
	if err != nil {
		return PAR2RepairReport{}, err
	}

	for col := range r {
		rec := make([]byte, st.sliceSize)
		for row := range r {
			gf16MulAdd(rec, rhs[row], inv[col][row])
		}
		allSlices[badIdx[col]].data = rec
	}

	// Reconstruct modified files and verify full MD5 hashes atomically.
	var repairedFiles []string
	dirtyFiles := make(map[int]bool)
	for _, bi := range badIdx {
		dirtyFiles[allSlices[bi].fileIdx] = true
	}

	sliceCursor := 0
	for fIdx := range st.files {
		fm := &st.files[fIdx]
		nSl := fm.numSlices
		deferSlices := allSlices[sliceCursor : sliceCursor+nSl]
		sliceCursor += nSl
		if !dirtyFiles[fIdx] {
			continue
		}
		tmpOut, cErr := os.CreateTemp(filepath.Dir(fm.diskPath), ".packvector-par2-repair-*")
		if cErr != nil {
			return PAR2RepairReport{}, cErr
		}
		tmpPath := tmpOut.Name()
		hFull := md5.New()
		var rem int64 = fm.size
		for sIdx := range deferSlices {
			want := int(min(st.sliceSize, rem))
			if want > 0 {
				chunk := deferSlices[sIdx].data[:want]
				if _, wErr := tmpOut.Write(chunk); wErr != nil {
					_ = tmpOut.Close()
					_ = os.Remove(tmpPath)
					return PAR2RepairReport{}, wErr
				}
				_, _ = hFull.Write(chunk)
				rem -= int64(want)
			}
		}
		_ = tmpOut.Sync()
		_ = tmpOut.Close()

		if !bytes.Equal(hFull.Sum(nil), fm.hashFull[:]) {
			_ = os.Remove(tmpPath)
			return PAR2RepairReport{}, fmt.Errorf("%w: %s MD5 mismatch after PAR2 reconstruction", ErrHashMismatch, fm.relName)
		}
		if rErr := os.Rename(tmpPath, fm.diskPath); rErr != nil {
			_ = os.Remove(tmpPath)
			return PAR2RepairReport{}, rErr
		}
		repairedFiles = append(repairedFiles, fm.relName)
	}

	slices.SortFunc(repairedFiles, cmp.Compare[string])
	return PAR2RepairReport{
		IndexPath:       indexPath,
		RecoverySetID:   st.setID,
		RepairedFiles:   repairedFiles,
		RecoveredSlices: r,
		Elapsed:         time.Since(t0),
	}, nil
}

func computePAR2SliceSize(totalBytes int64, fileCount int) int64 {
	targetSlices := int64(max(20, min(1000, fileCount*8)))
	if totalBytes <= 4096 {
		return 256
	}
	sz := totalBytes / targetSlices
	sz = max(int64(256), min(sz, 1<<20))
	return ((sz + 3) / 4) * 4
}

func encodePAR2Packet(pktType string, setID [16]byte, body []byte) []byte {
	paddedLen := ((len(body) + 3) / 4) * 4
	totalLen := par2HeaderLen + paddedLen
	pkt := make([]byte, totalLen)
	copy(pkt[0:8], par2MagicStr)
	binary.LittleEndian.PutUint64(pkt[8:16], uint64(totalLen))
	copy(pkt[32:48], setID[:])
	copy(pkt[48:64], pktType)
	copy(pkt[64:], body)
	sum := md5.Sum(pkt[32:])
	copy(pkt[16:32], sum[:])
	return pkt
}

func padTo4(b []byte) []byte {
	rem := len(b) % 4
	if rem == 0 {
		return b
	}
	out := make([]byte, len(b)+(4-rem))
	copy(out, b)
	return out
}

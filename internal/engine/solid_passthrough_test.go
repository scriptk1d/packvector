// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"

	_ "github.com/scriptk1d/packvector/pkg/format/sevenz"
)

func read7zTotalPackBytesFromFile(t *testing.T, raw []byte) uint64 {
	t.Helper()
	if len(raw) < 32 || !bytes.Equal(raw[:6], []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}) {
		t.Fatalf("invalid 7z signature header (len=%d)", len(raw))
	}
	nextOff := binary.LittleEndian.Uint64(raw[12:20])
	nextPos := int(32 + nextOff)
	if nextPos >= len(raw) {
		t.Fatalf("next header offset %d out of range (len=%d)", nextPos, len(raw))
	}
	switch raw[nextPos] {
	case 0x01: // kHeader (uncompressed main header)
		return nextOff
	case 0x17: // kEncodedHeader
		if nextPos+2 >= len(raw) || raw[nextPos+1] != 0x06 {
			t.Fatalf("expected kPackInfo after kEncodedHeader at %d", nextPos)
		}
		packPos, _ := decode7zVarUint64Test(t, raw[nextPos+2:])
		return packPos
	default:
		t.Fatalf("unexpected 7z header tag 0x%02x", raw[nextPos])
		return 0
	}
}

func decode7zVarUint64Test(t *testing.T, data []byte) (uint64, int) {
	t.Helper()
	if len(data) == 0 {
		t.Fatal("truncated varuint64")
	}
	b := data[0]
	l := bits.LeadingZeros8(^b)
	if 1+l > len(data) {
		t.Fatal("truncated varuint64 payload")
	}
	var v uint64
	if l < 7 {
		v |= uint64(b&((1<<(8-l))-1)) << (8 * l)
	}
	for i := range l {
		v |= uint64(data[1+i]) << (8 * i)
	}
	return v, 1 + l
}

func makeDeterministicEnginePayload(size int, salt uint64) []byte {
	out := make([]byte, size)
	tpl := []byte("packvector-solid-7z-session-passthrough-block-0123456789abcdef\n")
	split := (size * 7) / 10
	for p := 0; p < split; {
		p += copy(out[p:split], tpl)
	}
	st := salt | 1
	for p := split; p+8 <= size; p += 8 {
		st ^= st >> 12
		st ^= st << 25
		st ^= st >> 27
		binary.LittleEndian.PutUint64(out[p:], st*0x2545F4914F6CDD1D)
	}
	return out
}

func makeEngineELF64(size int, salt uint64) []byte {
	out := make([]byte, size)
	copy(out[:4], []byte{0x7f, 'E', 'L', 'F'})
	out[4] = 2
	out[5] = 1
	binary.LittleEndian.PutUint16(out[16:18], 2)
	binary.LittleEndian.PutUint16(out[18:20], 0x003E)
	copy(out[64:], makeDeterministicEnginePayload(size-64, salt))
	for off := 128; off+5 < size; off += 256 {
		out[off] = 0xe8
		binary.LittleEndian.PutUint32(out[off+1:off+5], uint32(0x2000+off))
	}
	return out
}

func readSessionEntryBytes(t *testing.T, ctx context.Context, sess *engine.Session, entryPath string, limit int64) []byte {
	t.Helper()
	e, ok := sess.FindEntryByPath(entryPath)
	if !ok {
		t.Fatalf("missing entry %q", entryPath)
	}
	b, _, _, err := sess.ReadEntryPreviewWithLimit(ctx, e.ID, limit)
	if err != nil {
		t.Fatalf("ReadEntryPreviewWithLimit(%q): %v", entryPath, err)
	}
	return b
}

func TestSessionSolid7zMultiFolderPassthroughPlainAndEncrypted(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	for _, tc := range []struct {
		name           string
		encrypt        bool
		encryptHeaders bool
		pwd            string
	}{
		{name: "plain_solid"},
		{name: "encrypted_header_solid", encrypt: true, encryptHeaders: true, pwd: "Solid7zPassthrough#2026"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub := filepath.Join(tmp, tc.name)
			srcDir := filepath.Join(sub, "bundle")
			if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}

			aData := makeDeterministicEnginePayload(32<<10, 0x111111)
			bData := makeDeterministicEnginePayload(24<<10, 0x222222)
			cData := makeDeterministicEnginePayload(20<<10, 0x333333)
			dData := makeDeterministicEnginePayload(16<<10, 0x444444)
			eData := []byte("updated-d-entry-content-after-edit\n")

			if err := os.WriteFile(filepath.Join(srcDir, "alpha.bin"), aData, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(srcDir, "sub", "beta.bin"), bData, 0o644); err != nil {
				t.Fatal(err)
			}

			arcPath := filepath.Join(sub, "solid.7z")
			wOpts := vfs.WriteOptions{
				CodecID: "lzma2",
				Level:   1,
				Solid:   true,
			}
			if tc.encrypt {
				wOpts.Encryption = vfs.EncryptAES256
				wOpts.EncryptHeaders = tc.encryptHeaders
				wOpts.Password = []byte(tc.pwd)
			}
			if _, err := engine.ExecutePack(ctx, engine.PackJob{
				OutputPath: arcPath,
				Inputs:     []string{srcDir},
				FormatID:   "7z",
				WriteOpts:  wOpts,
			}); err != nil {
				t.Fatalf("ExecutePack solid 7z: %v", err)
			}

			raw0, err := os.ReadFile(arcPath)
			if err != nil {
				t.Fatal(err)
			}
			packBytes0 := read7zTotalPackBytesFromFile(t, raw0)
			if packBytes0 == 0 {
				t.Fatal("expected non-zero packBytes for folder 0")
			}
			origFolder0 := bytes.Clone(raw0[32 : 32+packBytes0])

			var pwdProv vfs.PasswordProvider
			if tc.encrypt {
				pwdProv = vfs.StaticPassword(tc.pwd)
			}

			sess := engine.NewSession()
			defer sess.Close()
			if err := sess.OpenRootFile(ctx, arcPath, pwdProv); err != nil {
				t.Fatalf("OpenRootFile: %v", err)
			}
			_, caps, _, ok := sess.ActiveLayerMeta()
			if !ok || caps.Topology != vfs.TopologySolidStream {
				t.Fatalf("expected TopologySolidStream, got ok=%v caps=%+v", ok, caps)
			}

			// 1. Add gamma.bin + delta.bin -> Folder 0 MUST remain bit-identical at offset 32; new files enter Folder 1.
			gammaDisk := filepath.Join(sub, "gamma.bin")
			deltaDisk := filepath.Join(sub, "delta.bin")
			if err := os.WriteFile(gammaDisk, cData, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(deltaDisk, dData, 0o644); err != nil {
				t.Fatal(err)
			}
			added, err := sess.AddPathsToActive(ctx, "bundle", []string{gammaDisk, deltaDisk}, pwdProv, nil)
			if err != nil || added != 2 {
				t.Fatalf("AddPathsToActive: added=%d err=%v", added, err)
			}

			raw1, err := os.ReadFile(arcPath)
			if err != nil {
				t.Fatal(err)
			}
			packBytes1 := read7zTotalPackBytesFromFile(t, raw1)
			if packBytes1 <= packBytes0 {
				t.Fatalf("expected packBytes1 > packBytes0, got %d <= %d", packBytes1, packBytes0)
			}
			if !bytes.Equal(raw1[32:32+packBytes0], origFolder0) {
				t.Fatal("folder 0 bytes changed after AddPathsToActive (expected bit-identical passthrough)")
			}
			origFolder1 := bytes.Clone(raw1[32+packBytes0 : 32+packBytes1])

			// 2. Rename bundle/sub/beta.bin -> beta_renamed.bin -> BOTH Folder 0 and Folder 1 MUST stay bit-identical!
			renamed, err := sess.RenamePathInActive(ctx, "bundle/sub/beta.bin", "beta_renamed.bin", pwdProv, nil)
			if err != nil || renamed != 1 {
				t.Fatalf("RenamePathInActive: renamed=%d err=%v", renamed, err)
			}
			raw2, err := os.ReadFile(arcPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(raw2[32:32+packBytes0], origFolder0) {
				t.Fatal("folder 0 bytes changed after RenamePathInActive")
			}
			if !bytes.Equal(raw2[32+packBytes0:32+packBytes1], origFolder1) {
				t.Fatal("folder 1 bytes changed after RenamePathInActive")
			}

			// 3. Delete bundle/gamma.bin (breaks Folder 1 ONLY) -> Folder 0 MUST stay bit-identical!
			removed, err := sess.DeletePathsFromActive(ctx, []string{"bundle/gamma.bin"}, pwdProv, nil)
			if err != nil || removed != 1 {
				t.Fatalf("DeletePathsFromActive: removed=%d err=%v", removed, err)
			}
			raw3, err := os.ReadFile(arcPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(raw3[32:32+packBytes0], origFolder0) {
				t.Fatal("folder 0 bytes changed after deleting file from folder 1")
			}

			// 4. Update bundle/delta.bin -> Folder 0 STILL remains bit-identical!
			if err := sess.UpdateEntryBytesInActive(ctx, "bundle/delta.bin", eData, pwdProv, nil); err != nil {
				t.Fatalf("UpdateEntryBytesInActive: %v", err)
			}
			raw4, err := os.ReadFile(arcPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(raw4[32:32+packBytes0], origFolder0) {
				t.Fatal("folder 0 bytes changed after updating entry in folder 1")
			}

			// Re-open in a fresh Session and verify integrity + every entry's contents.
			verifySess := engine.NewSession()
			defer verifySess.Close()
			if err := verifySess.OpenRootFile(ctx, arcPath, pwdProv); err != nil {
				t.Fatalf("reopen mutated solid 7z: %v", err)
			}
			ti, err := verifySess.TestActiveIntegrity(ctx, nil, nil)
			if err != nil || len(ti.FailedEntries) > 0 || ti.TestedFiles < 3 {
				t.Fatalf("TestActiveIntegrity failed: ti=%+v err=%v", ti, err)
			}
			if _, ok := verifySess.FindEntryByPath("bundle/gamma.bin"); ok {
				t.Fatal("bundle/gamma.bin should have been deleted")
			}
			if _, ok := verifySess.FindEntryByPath("bundle/sub/beta.bin"); ok {
				t.Fatal("old bundle/sub/beta.bin should have been renamed away")
			}
			if got := readSessionEntryBytes(t, ctx, verifySess, "bundle/alpha.bin", 128<<10); !bytes.Equal(got, aData) {
				t.Fatal("bundle/alpha.bin payload mismatch")
			}
			if got := readSessionEntryBytes(t, ctx, verifySess, "bundle/sub/beta_renamed.bin", 128<<10); !bytes.Equal(got, bData) {
				t.Fatal("bundle/sub/beta_renamed.bin payload mismatch")
			}
			if got := readSessionEntryBytes(t, ctx, verifySess, "bundle/delta.bin", 128<<10); !bytes.Equal(got, eData) {
				t.Fatal("bundle/delta.bin updated payload mismatch")
			}

			// Optional 7z/7zz CLI verification if installed in PATH.
			for _, bin := range []string{"7zz", "7z"} {
				if exe, lookErr := exec.LookPath(bin); lookErr == nil {
					args := []string{"t", "-y"}
					if tc.encrypt {
						args = append(args, "-p"+tc.pwd)
					}
					args = append(args, arcPath)
					out, cmdErr := exec.Command(exe, args...).CombinedOutput()
					if cmdErr != nil {
						t.Fatalf("%s test failed on mutated solid 7z: %v\n%s", bin, cmdErr, string(out))
					}
					break
				}
			}
		})
	}
}

func TestSessionSolid7zDeleteFolder0PreservesBCJFolder1(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "pkg")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	doc1 := makeDeterministicEnginePayload(20<<10, 0x7001)
	doc2 := makeDeterministicEnginePayload(16<<10, 0x7002)
	elf1 := makeEngineELF64(16<<10, 0x8001)
	elf2 := makeEngineELF64(16<<10, 0x8002)

	if err := os.WriteFile(filepath.Join(srcDir, "readme.txt"), doc1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "drop.txt"), doc2, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "a.elf"), elf1, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "b.elf"), elf2, 0o755); err != nil {
		t.Fatal(err)
	}

	arcPath := filepath.Join(tmp, "mixed_bcj.7z")
	if _, err := engine.ExecutePack(ctx, engine.PackJob{
		OutputPath: arcPath,
		Inputs:     []string{srcDir},
		FormatID:   "7z",
		WriteOpts: vfs.WriteOptions{
			CodecID: "lzma2",
			Level:   1,
			Solid:   true,
			Filter:  "auto",
		},
	}); err != nil {
		t.Fatalf("ExecutePack mixed solid: %v", err)
	}

	// Locate BCJ folder 1 packed bytes using StreamID + folder 0 length via a separate solid check:
	// First rename a.elf -> a_ren.elf (both folders stay bit-identical), verify file bytes didn't change at pack region.
	rawOrig, err := os.ReadFile(arcPath)
	if err != nil {
		t.Fatal(err)
	}
	packTotalOrig := read7zTotalPackBytesFromFile(t, rawOrig)
	allPackOrig := bytes.Clone(rawOrig[32 : 32+packTotalOrig])

	sess := engine.NewSession()
	defer sess.Close()
	if err := sess.OpenRootFile(ctx, arcPath, nil); err != nil {
		t.Fatal(err)
	}

	// Inspect entries to confirm 2 distinct StreamIDs (folder 0 = plain, folder 1 = BCJ).
	eA, okA := sess.FindEntryByPath("pkg/a.elf")
	eB, okB := sess.FindEntryByPath("pkg/b.elf")
	eR, okR := sess.FindEntryByPath("pkg/readme.txt")
	if !okA || !okB || !okR {
		t.Fatalf("missing entries: a=%v b=%v r=%v", okA, okB, okR)
	}
	if eA.StreamID != eB.StreamID || eA.StreamID == eR.StreamID {
		t.Fatalf("expected a.elf & b.elf in distinct BCJ folder from readme.txt: a=%d b=%d r=%d", eA.StreamID, eB.StreamID, eR.StreamID)
	}

	// Rename a.elf -> all solid streams on disk must remain 100% bit-identical!
	if _, err := sess.RenamePathInActive(ctx, "pkg/a.elf", "a_ren.elf", nil, nil); err != nil {
		t.Fatalf("RenamePathInActive: %v", err)
	}
	rawAfterRename, err := os.ReadFile(arcPath)
	if err != nil {
		t.Fatal(err)
	}
	packAfterRename := read7zTotalPackBytesFromFile(t, rawAfterRename)
	if !bytes.Equal(rawAfterRename[32:32+packAfterRename], allPackOrig) {
		t.Fatal("solid pack streams changed during rename")
	}

	// Delete drop.txt from folder 0 -> folder 0 recompresses, BCJ folder 1 MUST remain preserved verbatim inside pack region!
	// Note: folder 1 sits at the tail of allPackOrig (and we can check trailing non-empty chunk / exact match if size >= 4KiB).
	if _, err := sess.DeletePathsFromActive(ctx, []string{"pkg/drop.txt"}, nil, nil); err != nil {
		t.Fatalf("DeletePathsFromActive: %v", err)
	}
	rawAfterDel, err := os.ReadFile(arcPath)
	if err != nil {
		t.Fatal(err)
	}
	packAfterDel := read7zTotalPackBytesFromFile(t, rawAfterDel)
	// Because readme.txt was recompressed alone (smaller than readme+drop) while BCJ folder 1 was copied verbatim,
	// the trailing bytes of the packed stream region must match the tail of allPackOrig!
	delPack := rawAfterDel[32 : 32+packAfterDel]
	if len(delPack) < 4096 || len(allPackOrig) < 4096 {
		t.Fatalf("unexpected small packed region: del=%d orig=%d", len(delPack), len(allPackOrig))
	}
	// Look up a 4 KiB slice near the end of allPackOrig (inside BCJ folder 1) and verify it appears verbatim in delPack!
	tailSlice := allPackOrig[len(allPackOrig)-4096:]
	if !bytes.Contains(delPack, tailSlice) {
		t.Fatal(fmt.Sprintf("BCJ folder 1 tail (4096 bytes) was not passed through verbatim when folder 0 was broken (origPack=%d delPack=%d)", len(allPackOrig), len(delPack)))
	}

	ti, err := sess.TestActiveIntegrity(ctx, nil, nil)
	if err != nil || len(ti.FailedEntries) > 0 || ti.TestedFiles != 3 {
		t.Fatalf("TestActiveIntegrity failed: ti=%+v err=%v", ti, err)
	}
	if got := readSessionEntryBytes(t, ctx, sess, "pkg/readme.txt", 128<<10); !bytes.Equal(got, doc1) {
		t.Fatal("pkg/readme.txt mismatch")
	}
	if got := readSessionEntryBytes(t, ctx, sess, "pkg/a_ren.elf", 128<<10); !bytes.Equal(got, elf1) {
		t.Fatal("pkg/a_ren.elf mismatch")
	}
	if got := readSessionEntryBytes(t, ctx, sess, "pkg/b.elf", 128<<10); !bytes.Equal(got, elf2) {
		t.Fatal("pkg/b.elf mismatch")
	}
}

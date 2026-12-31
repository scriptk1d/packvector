// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

type failingWriter struct {
	limit   int
	written int
}

func (f *failingWriter) Write(p []byte) (int, error) {
	if f.written >= f.limit {
		return 0, errors.New("simulated ENOSPC: disk full")
	}
	rem := f.limit - f.written
	if len(p) > rem {
		f.written += rem
		return rem, errors.New("simulated ENOSPC: disk full")
	}
	f.written += len(p)
	return len(p), nil
}

// C01: Inaction / empty inputs / 0-byte archive must fail cleanly or produce valid empty output without panics.
func TestChaos_C01_InactionEmptyInputs(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Empty input list must error cleanly and not create an output file.
	outEmpty := filepath.Join(tmp, "empty_inputs.zip")
	if _, err := ExecutePack(ctx, PackJob{OutputPath: outEmpty, Inputs: nil}); err == nil {
		t.Fatal("expected error when Inputs is empty")
	}
	if _, err := os.Stat(outEmpty); !os.IsNotExist(err) {
		t.Fatalf("output archive should not exist after empty-input error, stat err=%v", err)
	}

	// 2. Empty directory packed into multiple formats must not panic and must reopen cleanly.
	emptyDir := filepath.Join(tmp, "empty_dir")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, ext := range []string{".zip", ".pck", ".mar", ".vpk"} {
		out := filepath.Join(tmp, "empty_dir"+ext)
		if _, err := ExecutePack(ctx, PackJob{OutputPath: out, Inputs: []string{emptyDir}}); err != nil {
			t.Fatalf("pack empty dir to %s failed: %v", ext, err)
		}
		f, err := os.Open(out)
		if err != nil {
			t.Fatalf("open %s: %v", out, err)
		}
		fi, _ := f.Stat()
		rd, err := vfs.DefaultRegistry.Open(ctx, f, vfs.OpenOptions{Name: out, Size: fi.Size()})
		if err != nil {
			_ = f.Close()
			t.Fatalf("reopen empty %s: %v", ext, err)
		}
		_ = rd.Close()
		_ = f.Close()
	}

	// 3. 0-byte file must never panic on Detect/Open.
	zeroFile := filepath.Join(tmp, "zero.pck")
	if err := os.WriteFile(zeroFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	zf, _ := os.Open(zeroFile)
	defer func() { _ = zf.Close() }()
	if rd, openErr := vfs.DefaultRegistry.Open(ctx, zf, vfs.OpenOptions{Name: zeroFile, Size: 0}); openErr == nil {
		_ = rd.Close()
		t.Fatal("expected error opening 0-byte .pck file")
	}
}

// C02: Zip-Slip / path traversal in crafted MAR and PCK archives must NEVER escape destination directory.
func TestChaos_C02_PathTraversalContainment(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dest := filepath.Join(tmp, "extract_jail")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	escapeSentinel := filepath.Join(tmp, "escaped.txt")

	// Craft malicious MAR1 archive with raw traversal path "../../escaped.txt".
	var marBuf bytes.Buffer
	payload := []byte("pwned")
	evilName := "../../escaped.txt"
	payloadOff := uint32(8)
	indexOff := payloadOff + uint32(len(payload))
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], 0x4D415231)
	binary.BigEndian.PutUint32(hdr[4:8], indexOff)
	marBuf.Write(hdr[:])
	marBuf.Write(payload)
	var sz [4]byte
	binary.BigEndian.PutUint32(sz[:], uint32(12+len(evilName)+1))
	marBuf.Write(sz[:])
	var ent [12]byte
	binary.BigEndian.PutUint32(ent[0:4], payloadOff)
	binary.BigEndian.PutUint32(ent[4:8], uint32(len(payload)))
	binary.BigEndian.PutUint32(ent[8:12], 0o644)
	marBuf.Write(ent[:])
	marBuf.WriteString(evilName)
	marBuf.WriteByte(0)

	marDrv, ok := vfs.DefaultRegistry.Driver("mar")
	if !ok {
		t.Fatal("mar driver not registered")
	}
	rd, err := marDrv.Open(ctx, bytes.NewReader(marBuf.Bytes()), vfs.OpenOptions{Size: int64(marBuf.Len())})
	if err != nil {
		t.Fatalf("open crafted mar: %v", err)
	}
	defer func() { _ = rd.Close() }()

	_, _ = ExecuteExtract(ctx, rd, ExtractJob{
		ArchiveName: "evil.mar",
		BaseDestDir: dest,
		WriterOpts:  security.RootWriterOptions{Policy: security.ConflictPolicyOverwriteAll},
	})
	if _, err := os.Stat(escapeSentinel); !os.IsNotExist(err) {
		t.Fatalf("P0 SECURITY VIOLATION: file escaped extraction jail to %s", escapeSentinel)
	}

	// Craft malicious PCK v2 archive with "res://../../../escaped.txt".
	var pckBuf bytes.Buffer
	evilPCK := "res://../../../escaped.txt\x00\x00" // 28 bytes (4-byte aligned)
	dirSize := int64(4 + len(evilPCK) + 36)
	fileBase := (100 + dirSize + 15) &^ 15
	var phdr [100]byte
	binary.LittleEndian.PutUint32(phdr[0:4], 0x43504447)
	binary.LittleEndian.PutUint32(phdr[4:8], 2)
	binary.LittleEndian.PutUint64(phdr[24:32], uint64(fileBase))
	binary.LittleEndian.PutUint32(phdr[96:100], 1)
	pckBuf.Write(phdr[:])
	var plen [4]byte
	binary.LittleEndian.PutUint32(plen[:], uint32(len(evilPCK)))
	pckBuf.Write(plen[:])
	pckBuf.WriteString(evilPCK)
	var pmeta [36]byte
	binary.LittleEndian.PutUint64(pmeta[0:8], 0)
	binary.LittleEndian.PutUint64(pmeta[8:16], uint64(len(payload)))
	pckBuf.Write(pmeta[:])
	for int64(pckBuf.Len()) < fileBase {
		pckBuf.WriteByte(0)
	}
	pckBuf.Write(payload)

	pckDrv, ok := vfs.DefaultRegistry.Driver("pck")
	if !ok {
		t.Fatal("pck driver not registered")
	}
	prd, err := pckDrv.Open(ctx, bytes.NewReader(pckBuf.Bytes()), vfs.OpenOptions{Size: int64(pckBuf.Len())})
	if err != nil {
		t.Fatalf("open crafted pck: %v", err)
	}
	defer func() { _ = prd.Close() }()

	_, _ = ExecuteExtract(ctx, prd, ExtractJob{
		ArchiveName: "evil.pck",
		BaseDestDir: dest,
		WriterOpts:  security.RootWriterOptions{Policy: security.ConflictPolicyOverwriteAll},
	})
	if _, err := os.Stat(escapeSentinel); !os.IsNotExist(err) {
		t.Fatalf("P0 SECURITY VIOLATION: PCK file escaped extraction jail to %s", escapeSentinel)
	}
}

// C03: Unicode, Emoji, spaces, deep paths, and 0-byte files round-trip across formats.
func TestChaos_C03_UnicodeAndBoundaryFiles(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	want := map[string][]byte{
		"unicode_dir/caf\u00e9_file.txt":           []byte("hello utf-8"),
		"emoji_\U0001f680/deep/sub/space file.bin": bytes.Repeat([]byte{0x00, 0xfe, 0x42}, 333),
		"empty_zero.dat":                           {},
	}
	for rel, data := range want {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, ext := range []string{".pck", ".mar", ".vpk", ".warc", ".romfs", ".tar.bz2", ".wim"} {
		out := filepath.Join(tmp, "unicode"+ext)
		if _, err := ExecutePack(ctx, PackJob{
			OutputPath:    out,
			Inputs:        []string{srcDir},
			TestAfterPack: true,
		}); err != nil {
			t.Fatalf("pack %s failed: %v", ext, err)
		}
		f, err := os.Open(out)
		if err != nil {
			t.Fatal(err)
		}
		fi, _ := f.Stat()
		rd, err := vfs.DefaultRegistry.Open(ctx, f, vfs.OpenOptions{Name: out, Size: fi.Size()})
		if err != nil {
			_ = f.Close()
			t.Fatalf("open %s: %v", ext, err)
		}
		dest := filepath.Join(tmp, "out_"+strings.ReplaceAll(ext, ".", "_"))
		res, err := ExecuteExtract(ctx, rd, ExtractJob{
			ArchiveName: filepath.Base(out),
			BaseDestDir: dest,
			WriterOpts:  security.RootWriterOptions{Policy: security.ConflictPolicyOverwriteAll},
		})
		_ = rd.Close()
		_ = f.Close()
		if err != nil {
			t.Fatalf("extract %s failed: %v", ext, err)
		}
		for rel, exp := range want {
			got, err := os.ReadFile(filepath.Join(res.FinalDestDir, "src", filepath.FromSlash(rel)))
			if err != nil {
				got, err = os.ReadFile(filepath.Join(res.FinalDestDir, filepath.FromSlash(rel)))
			}
			if err != nil {
				t.Fatalf("%s missing %q: %v", ext, rel, err)
			}
			if !bytes.Equal(got, exp) {
				t.Fatalf("%s content mismatch for %q: got %d bytes, want %d", ext, rel, len(got), len(exp))
			}
		}
	}
}

// C04: Truncated / extreme count / out-of-bounds corrupted headers must return errors without panic/OOM.
func TestChaos_C04_CorruptHeadersNoPanicOrOOM(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		id   string
		data []byte
	}{
		{"pck", func() []byte {
			b := make([]byte, 100)
			binary.LittleEndian.PutUint32(b[0:4], 0x43504447)
			binary.LittleEndian.PutUint32(b[4:8], 2)
			binary.LittleEndian.PutUint32(b[96:100], 0xffffffff) // absurd file count
			return b
		}()},
		{"mar", func() []byte {
			b := make([]byte, 16)
			binary.BigEndian.PutUint32(b[0:4], 0x4D415231)
			binary.BigEndian.PutUint32(b[4:8], 8)
			binary.BigEndian.PutUint32(b[8:12], 0xffffffff) // absurd index size
			return b
		}()},
		{"vpk", func() []byte {
			b := make([]byte, 28)
			binary.LittleEndian.PutUint32(b[0:4], 0x55AA1234)
			binary.LittleEndian.PutUint32(b[4:8], 2)
			binary.LittleEndian.PutUint32(b[8:12], 0xffffffff) // absurd tree size
			return b
		}()},
		{"wad", func() []byte {
			b := make([]byte, 12)
			copy(b[0:4], "IWAD")
			binary.LittleEndian.PutUint32(b[4:8], 0xffffffff) // absurd lump count
			binary.LittleEndian.PutUint32(b[8:12], 12)
			return b
		}()},
		{"romfs", []byte("-rom1fs-\xff\xff\xff\xff\x00\x00\x00\x00vol\x00")},
	}

	for _, tc := range cases {
		drv, ok := vfs.DefaultRegistry.Driver(tc.id)
		if !ok {
			t.Fatalf("driver %s not registered", tc.id)
		}
		rd, err := drv.Open(ctx, bytes.NewReader(tc.data), vfs.OpenOptions{Size: int64(len(tc.data))})
		if err == nil {
			_ = rd.Close()
			t.Fatalf("%s accepted corrupt/extreme header without error", tc.id)
		}
	}
}

// C05: Double-Close on writers & readers must be idempotent without panic.
func TestChaos_C05_DoubleCloseIdempotency(t *testing.T) {
	ctx := context.Background()
	for _, id := range []string{"pck", "mar", "vpk", "wad", "warc", "romfs"} {
		drv, ok := vfs.DefaultRegistry.Driver(id)
		if !ok {
			t.Fatalf("driver %s missing", id)
		}
		var buf bytes.Buffer
		w, err := drv.Create(ctx, &buf, vfs.WriteOptions{})
		if err != nil {
			t.Fatalf("%s Create: %v", id, err)
		}
		ew, err := w.CreateEntry(ctx, vfs.EntryHeader{Path: "hello.txt", Mode: 0o644, UncompressedSize: 5})
		if err != nil {
			t.Fatalf("%s CreateEntry: %v", id, err)
		}
		_, _ = ew.Write([]byte("hello"))
		_ = ew.Close()
		_ = ew.Close() // double close entry writer
		if err := w.Close(); err != nil {
			t.Fatalf("%s first Close: %v", id, err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("%s second Close failed: %v", id, err)
		}
		rd, err := drv.Open(ctx, bytes.NewReader(buf.Bytes()), vfs.OpenOptions{Size: int64(buf.Len())})
		if err != nil {
			t.Fatalf("%s Open: %v", id, err)
		}
		_ = rd.Close()
		_ = rd.Close() // double close reader
	}
}

// C06: ConflictSkip must NEVER silently overwrite an existing destination file.
func TestChaos_C06_ConflictSkipNeverOverwrites(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "important.txt")
	if err := os.WriteFile(srcFile, []byte("NEW_ARCHIVE_CONTENT"), 0o644); err != nil {
		t.Fatal(err)
	}
	arcPath := filepath.Join(tmp, "test.pck")
	if _, err := ExecutePack(ctx, PackJob{OutputPath: arcPath, Inputs: []string{srcFile}}); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(tmp, "dest")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(dest, "important.txt")
	original := []byte("PRECIOUS_EXISTING_USER_DATA")
	if err := os.WriteFile(existing, original, 0o644); err != nil {
		t.Fatal(err)
	}

	f, _ := os.Open(arcPath)
	defer func() { _ = f.Close() }()
	fi, _ := f.Stat()
	drv, _ := vfs.DefaultRegistry.Driver("pck")
	rd, err := drv.Open(ctx, f, vfs.OpenOptions{Size: fi.Size()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rd.Close() }()

	if _, err := ExecuteExtract(ctx, rd, ExtractJob{
		ArchiveName: "test.pck",
		BaseDestDir: dest,
		WriterOpts:  security.RootWriterOptions{Policy: security.ConflictPolicySkipExisting},
	}); err != nil {
		t.Fatalf("Extract with ConflictSkip: %v", err)
	}

	got, err := os.ReadFile(existing)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("P0 DATA LOSS: ConflictSkip overwrote existing file! got=%q want=%q", got, original)
	}
}

// C07: Mid-flight ctx.Cancel with DeleteSources=true must NEVER delete source files, and subsequent pack must succeed.
func TestChaos_C07_MidFlightCancelPreservesSources(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "precious_src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		p := filepath.Join(srcDir, fmt.Sprintf("f_%02d.bin", i))
		if err := os.WriteFile(p, bytes.Repeat([]byte{byte(i)}, 16<<10), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel() // immediately canceled before pack completes

	out1 := filepath.Join(tmp, "canceled.pck")
	_, err := ExecutePack(cancelCtx, PackJob{
		OutputPath:    out1,
		Inputs:        []string{srcDir},
		DeleteSources: true,
	})
	if err == nil {
		t.Fatal("expected cancellation error, got nil")
	}

	// Verify ALL 20 source files are intact on disk.
	for i := range 20 {
		p := filepath.Join(srcDir, fmt.Sprintf("f_%02d.bin", i))
		if _, statErr := os.Stat(p); statErr != nil {
			t.Fatalf("P0 DATA LOSS: source file %s disappeared after canceled pack: %v", p, statErr)
		}
	}

	// Verify recovery: a fresh pack with active context succeeds cleanly.
	out2 := filepath.Join(tmp, "recovered.pck")
	res, err := ExecutePack(context.Background(), PackJob{
		OutputPath:    out2,
		Inputs:        []string{srcDir},
		TestAfterPack: true,
	})
	if err != nil || !res.Verified {
		t.Fatalf("recovery pack failed: res=%+v err=%v", res, err)
	}
}

// C08: Deleting a source file externally before/during pack must NOT silently succeed.
func TestChaos_C08_MissingSourceNoFalseSuccess(t *testing.T) {
	tmp := t.TempDir()
	ghost := filepath.Join(tmp, "vanished.txt")
	if err := os.WriteFile(ghost, []byte("gone"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(ghost)

	out := filepath.Join(tmp, "ghost.mar")
	if _, err := ExecutePack(context.Background(), PackJob{
		OutputPath: out,
		Inputs:     []string{ghost},
	}); err == nil {
		t.Fatal("P0 FALSE SUCCESS: ExecutePack succeeded on non-existent input file")
	}
}

// C09 & C10: Concurrent reads on shared ArchiveReader + concurrent cross-format pack/extract under -race.
func TestChaos_C09_C10_ConcurrentRaceStress(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "corpus")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range 16 {
		p := filepath.Join(srcDir, fmt.Sprintf("item_%02d.txt", i))
		if err := os.WriteFile(p, bytes.Repeat([]byte(fmt.Sprintf("payload-%d-", i)), 256), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	formats := []string{".pck", ".mar", ".vpk", ".warc", ".romfs", ".tar.bz2", ".wim"}
	var wg sync.WaitGroup
	errCh := make(chan error, len(formats)*8)

	for _, ext := range formats {
		wg.Add(1)
		go func(ext string) {
			defer wg.Done()
			out := filepath.Join(tmp, "conc_"+strings.ReplaceAll(ext, ".", "_")+ext)
			if _, err := ExecutePack(ctx, PackJob{OutputPath: out, Inputs: []string{srcDir}}); err != nil {
				errCh <- fmt.Errorf("pack %s: %w", ext, err)
				return
			}
			f, err := os.Open(out)
			if err != nil {
				errCh <- err
				return
			}
			defer func() { _ = f.Close() }()
			fi, _ := f.Stat()
			rd, err := vfs.DefaultRegistry.Open(ctx, f, vfs.OpenOptions{Name: out, Size: fi.Size(), Concurrency: 4})
			if err != nil {
				errCh <- fmt.Errorf("open %s: %w", ext, err)
				return
			}
			defer func() { _ = rd.Close() }()

			// 4 concurrent readers hitting the exact same ArchiveReader simultaneously.
			var rwg sync.WaitGroup
			for g := range 4 {
				rwg.Add(1)
				go func(gid int) {
					defer rwg.Done()
					for _, e := range rd.Entries() {
						if e.IsDir() {
							continue
						}
						rc, err := rd.OpenEntry(ctx, e.ID)
						if err != nil {
							errCh <- fmt.Errorf("%s g%d OpenEntry %s: %w", ext, gid, e.Path, err)
							return
						}
						b, rErr := io.ReadAll(rc)
						_ = rc.Close()
						if rErr != nil {
							errCh <- fmt.Errorf("%s g%d ReadAll %s: %w", ext, gid, e.Path, rErr)
							return
						}
						if int64(len(b)) != e.UncompressedSize {
							errCh <- fmt.Errorf("%s g%d size mismatch for %s: got %d want %d", ext, gid, e.Path, len(b), e.UncompressedSize)
							return
						}
					}
				}(g)
			}
			rwg.Wait()
		}(ext)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

// C11: Simulated disk-full mid-write must return error (no silent success), and subsequent pack must recover.
func TestChaos_C11_DiskFullInterruptionAndRecovery(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "big.bin")
	if err := os.WriteFile(srcFile, bytes.Repeat([]byte("ABCD1234"), 16<<10), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"pck", "mar", "vpk", "warc"} {
		fw := &failingWriter{limit: 512}
		_, err := ExecutePack(ctx, PackJob{
			OutputWriter: fw,
			FormatID:     id,
			Inputs:       []string{srcFile},
		})
		if err == nil {
			t.Fatalf("P0 FALSE SUCCESS: %s ExecutePack succeeded despite disk-full writer error", id)
		}
	}

	// Recovery on normal disk output must succeed.
	outOK := filepath.Join(tmp, "ok.pck")
	if _, err := ExecutePack(ctx, PackJob{OutputPath: outOK, Inputs: []string{srcFile}, TestAfterPack: true}); err != nil {
		t.Fatalf("recovery after disk-full failed: %v", err)
	}
}

// C12: Read-only destination directory must return permission error, then recover once writable.
func TestChaos_C12_ReadOnlyDestRecovery(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX non-root chmod test")
	}
	ctx := context.Background()
	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "a.txt")
	if err := os.WriteFile(srcFile, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	arc := filepath.Join(tmp, "a.mar")
	if _, err := ExecutePack(ctx, PackJob{OutputPath: arc, Inputs: []string{srcFile}}); err != nil {
		t.Fatal(err)
	}

	roDir := filepath.Join(tmp, "readonly_dest")
	if err := os.MkdirAll(roDir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(roDir, 0o755) }()

	f, _ := os.Open(arc)
	defer func() { _ = f.Close() }()
	fi, _ := f.Stat()
	drv, _ := vfs.DefaultRegistry.Driver("mar")
	rd, err := drv.Open(ctx, f, vfs.OpenOptions{Size: fi.Size()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rd.Close() }()

	if _, err := ExecuteExtract(ctx, rd, ExtractJob{
		ArchiveName: "a.mar",
		BaseDestDir: roDir,
		WriterOpts:  security.RootWriterOptions{Policy: security.ConflictPolicyOverwriteAll},
	}); err == nil {
		t.Fatal("P0 FALSE SUCCESS: extraction into 0555 read-only directory succeeded without error")
	}

	// Restore permissions and verify clean recovery.
	if err := os.Chmod(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ExecuteExtract(ctx, rd, ExtractJob{
		ArchiveName: "a.mar",
		BaseDestDir: roDir,
		WriterOpts:  security.RootWriterOptions{Policy: security.ConflictPolicyOverwriteAll},
	}); err != nil {
		t.Fatalf("recovery extract after chmod 0755 failed: %v", err)
	}
}

// C13: Path conflict (regular file exists where archive needs a directory) must error and preserve existing file.
func TestChaos_C13_FileVsDirectoryPathConflict(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "sub")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "inside.txt"), []byte("inside"), 0o644); err != nil {
		t.Fatal(err)
	}
	arc := filepath.Join(tmp, "nested.mar")
	if _, err := ExecutePack(ctx, PackJob{OutputPath: arc, Inputs: []string{srcDir}}); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(tmp, "conflict_dest")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	blockingFile := filepath.Join(dest, "sub")
	original := []byte("DO_NOT_DESTROY_ME")
	if err := os.WriteFile(blockingFile, original, 0o644); err != nil {
		t.Fatal(err)
	}

	f, _ := os.Open(arc)
	defer func() { _ = f.Close() }()
	fi, _ := f.Stat()
	drv, _ := vfs.DefaultRegistry.Driver("mar")
	rd, err := drv.Open(ctx, f, vfs.OpenOptions{Size: fi.Size()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rd.Close() }()

	_, extractErr := ExecuteExtract(ctx, rd, ExtractJob{
		ArchiveName: "nested.mar",
		BaseDestDir: dest,
		WriterOpts:  security.RootWriterOptions{Policy: security.ConflictPolicySkipExisting},
	})
	if extractErr == nil {
		t.Fatal("expected error when regular file blocks archive directory creation")
	}

	got, err := os.ReadFile(blockingFile)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("P0 DATA LOSS: blocking regular file was damaged! err=%v got=%q", err, got)
	}
}

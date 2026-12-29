// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"path"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/inspector"

	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// EntryPropertiesData holds metadata and asynchronously computed streaming digests for a single archive entry.
type EntryPropertiesData struct {
	EntryID          vfs.EntryID
	Path             string
	Name             string
	IsDir            bool
	IsSymlink        bool
	LinkTarget       string
	Encrypted        bool
	Method           string
	Mode             string
	ModTime          string
	CompressedSize   int64
	UncompressedSize int64
	PhysicalOffset   int64
	DeclaredCRC32    uint32
	ComputedCRC32    uint32
	HasDeclaredCRC   bool
	HasComputedCRC   bool
	CRCMatch         bool
	MD5              string
	SHA1             string
	SHA256           string
	Entropy          float64
	HasEntropy       bool
	Computing        bool
	Error            string
}

func shannonEntropyFromHistogram(counts *[256]uint64, total uint64) float64 {
	if total == 0 {
		return 0
	}
	invN := 1.0 / float64(total)
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) * invN
		h -= p * math.Log2(p)
	}
	return h
}

// OpenEntryPropertiesModal opens the Entry Properties & Cryptographic Hashes modal for entryKey (or the currently selected row).
func (wb *Workbench) OpenEntryPropertiesModal(entryKey string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	if strings.TrimSpace(entryKey) == "" {
		entryKey = wb.SelectedRow.Peek()
	}
	if entryKey == "" || entryKey == ParentNavRowKey {
		return
	}

	sFrame, _, _, ok := wb.Session.ActiveLayerSnapshot()
	if !ok || sFrame.Reader == nil {
		return
	}

	var (
		found vfs.Entry
		isDir bool
	)
	if strings.HasPrefix(entryKey, "id:") {
		rawID, err := strconv.ParseUint(strings.TrimPrefix(entryKey, "id:"), 10, 64)
		if err != nil {
			return
		}
		id := vfs.EntryID(rawID)
		matched := false
		for i := range sFrame.Entries {
			if sFrame.Entries[i].ID == id {
				found = sFrame.Entries[i]
				matched = true
				break
			}
		}
		if !matched {
			return
		}
		isDir = found.IsDir()
	} else if strings.HasPrefix(entryKey, "dir:") {
		dirPath := strings.Trim(strings.TrimPrefix(entryKey, "dir:"), "/")
		if e, has := wb.Session.FindEntryByPath(dirPath); has {
			found = e
			isDir = true
		} else {
			found = vfs.Entry{
				Path: dirPath,
				Mode: 0o040755,
			}
			isDir = true
		}
	} else {
		e, has := wb.Session.FindEntryByPath(entryKey)
		if !has {
			return
		}
		found = e
		isDir = found.IsDir()
	}

	name := path.Base(strings.Trim(found.Path, "/"))
	if name == "" || name == "." {
		name = found.Path
	}
	modStr := "-"
	if !found.ModTime.IsZero() {
		modStr = found.ModTime.Local().Format(time.DateTime)
	}
	methodStr := strings.TrimSpace(found.Method)
	if methodStr == "" {
		methodStr = "-"
	}
	data := EntryPropertiesData{
		EntryID:          found.ID,
		Path:             found.Path,
		Name:             name,
		IsDir:            isDir,
		IsSymlink:        found.IsSymlink(),
		LinkTarget:       found.LinkTarget,
		Encrypted:        found.Flags&vfs.EntryFlagEncrypted != 0,
		Method:           methodStr,
		Mode:             found.Mode.String(),
		ModTime:          modStr,
		CompressedSize:   found.CompressedSize,
		UncompressedSize: found.UncompressedSize,
		PhysicalOffset:   found.PhysicalOffset,
		DeclaredCRC32:    found.CRC32,
		HasDeclaredCRC:   found.Flags&vfs.EntryFlagHasCRC32 != 0 || found.CRC32 != 0,
		Computing:        !isDir && !found.IsSymlink(),
	}

	wb.cancelEntryPropHash()
	wb.EntryPropData.Set(data)
	wb.EntryPropModal.Set(true)

	if !data.Computing {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	wb.entryPropMu.Lock()
	wb.entryPropCancel = cancel
	wb.entryPropSeq++
	seq := wb.entryPropSeq
	wb.entryPropMu.Unlock()

	reader := sFrame.Reader
	entryID := found.ID

	run := func() {
		defer cancel()
		rc, err := reader.OpenEntry(ctx, entryID)
		if err != nil {
			wb.postUI(func() {
				if wb.entryPropSeqCurrent() != seq {
					return
				}
				d := wb.EntryPropData.Peek()
				d.Computing = false
				d.Error = err.Error()
				wb.EntryPropData.Set(d)
			})
			return
		}
		defer rc.Close()

		hCRC := crc32.NewIEEE()
		hMD5 := md5.New()
		hSHA1 := sha1.New()
		hSHA256 := sha256.New()
		var hist [256]uint64
		var totalBytes uint64

		buf := vfs.GetLargeBuf()
		defer vfs.PutLargeBuf(buf)

		var readErr error
		for {
			if ctx.Err() != nil {
				return
			}
			n, err := rc.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				_, _ = hCRC.Write(chunk)
				_, _ = hMD5.Write(chunk)
				_, _ = hSHA1.Write(chunk)
				_, _ = hSHA256.Write(chunk)
				simd.ByteHistogram256(chunk, &hist)
				totalBytes += uint64(n)
			}
			if err != nil {
				if err != io.EOF {
					readErr = err
				}
				break
			}
		}

		compCRC := hCRC.Sum32()
		md5Hex := hex.EncodeToString(hMD5.Sum(nil))
		sha1Hex := hex.EncodeToString(hSHA1.Sum(nil))
		sha256Hex := hex.EncodeToString(hSHA256.Sum(nil))
		entropy := shannonEntropyFromHistogram(&hist, totalBytes)

		wb.postUI(func() {
			if wb.entryPropSeqCurrent() != seq {
				return
			}
			d := wb.EntryPropData.Peek()
			d.Computing = false
			if readErr != nil {
				d.Error = readErr.Error()
			} else {
				d.ComputedCRC32 = compCRC
				d.HasComputedCRC = true
				d.CRCMatch = !d.HasDeclaredCRC || compCRC == d.DeclaredCRC32
				d.MD5 = md5Hex
				d.SHA1 = sha1Hex
				d.SHA256 = sha256Hex
				d.Entropy = entropy
				d.HasEntropy = true
			}
			wb.EntryPropData.Set(d)
		})
	}

	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

func (wb *Workbench) cancelEntryPropHash() {
	wb.entryPropMu.Lock()
	if wb.entryPropCancel != nil {
		wb.entryPropCancel()
		wb.entryPropCancel = nil
	}
	wb.entryPropSeq++
	wb.entryPropMu.Unlock()
}

func (wb *Workbench) entryPropSeqCurrent() uint64 {
	wb.entryPropMu.Lock()
	defer wb.entryPropMu.Unlock()
	return wb.entryPropSeq
}

// CloseEntryPropertiesModal closes the Entry Properties modal and cancels any in-flight hash stream.
func (wb *Workbench) CloseEntryPropertiesModal() {
	wb.cancelEntryPropHash()
	wb.EntryPropModal.Set(false)
}

func (wb *Workbench) renderEntryPropertiesModal() {
	ui.Show(wb.EntryPropModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.CloseEntryPropertiesModal() }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.58)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(620),
						s.MaxWidth(s.Percent(94)),
						s.MaxHeight(s.Percent(88)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.5)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							d := wb.EntryPropData.Get()

							// Header
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
								s.Shrink(0),
							).Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(8), s.MinWidth(0)).Children(func() {
									ic := icons.File
									if d.IsDir {
										ic = icons.Folder
									}
									ui.Icon(ic).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent), s.Shrink(0))
									ui.Column().Style(s.Gap(1), s.MinWidth(0)).Children(func() {
										ui.Text(wb.tPeek("entryprop.title")).
											Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.SingleLine(true))
										ui.Text(d.Path).
											Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									})
								})
								renderSquareHeaderBtn("", icons.Close, wb.tPeek("modal.close"), func() {
									wb.CloseEntryPropertiesModal()
								})
							})

							// Body
							ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(460)).Children(func() {
								ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(12)).Children(func() {
									ratioStr := "-"
									if d.UncompressedSize > 0 && d.CompressedSize >= 0 {
										saved := 100.0 * (1.0 - float64(d.CompressedSize)/float64(d.UncompressedSize))
										ratioStr = fmt.Sprintf("%s -> %s (%.1f%%)", explorer.FormatSize(d.UncompressedSize), explorer.FormatSize(d.CompressedSize), saved)
									} else if !d.IsDir {
										ratioStr = explorer.FormatSize(d.UncompressedSize)
									}
									encVal := wb.tPeek("info.enc_none")
									if d.Encrypted {
										encVal = "Encrypted"
									}
									metaRows := []inspector.PropertyRow{
										{Key: wb.tPeek("info.name"), Value: d.Name, Monospace: true},
										{Key: wb.tPeek("col.path"), Value: d.Path, Monospace: true},
										{Key: wb.tPeek("info.size_ratio"), Value: ratioStr, Monospace: true},
										{Key: wb.tPeek("col.method"), Value: d.Method, Monospace: true},
										{Key: wb.tPeek("info.encryption"), Value: encVal},
										{Key: wb.tPeek("col.modified"), Value: d.ModTime, Monospace: true},
										{Key: "Mode", Value: d.Mode, Monospace: true},
									}
									if d.IsSymlink && d.LinkTarget != "" {
										metaRows = append(metaRows, inspector.PropertyRow{Key: "Symlink Target", Value: d.LinkTarget, Monospace: true})
									}
									inspector.PropertyGrid([]inspector.PropertyGroup{
										{
											ID:    "entry-meta",
											Title: wb.tPeek("entryprop.sec_meta"),
											Rows:  metaRows,
										},
									})

									if !d.IsDir && !d.IsSymlink {
										ui.Column().Style(
											s.Width(s.Fill), s.Padding(10, 12), s.Gap(8),
											s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
										).Children(func() {
											ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
												ui.Text(wb.tPeek("entryprop.sec_hashes")).
													Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
												if d.Computing {
													badge.Pill(wb.tPeek("entryprop.computing"), badge.ToneAccent)
												} else if d.Error != "" {
													badge.Status(d.Error, badge.ToneDanger)
												} else if d.HasComputedCRC {
													if d.CRCMatch {
														badge.Status(wb.tPeek("entryprop.crc_ok"), badge.ToneSuccess)
													} else {
														badge.Status(wb.tPeek("entryprop.crc_mismatch"), badge.ToneDanger)
													}
												}
											})

											if d.HasComputedCRC {
												crcHex := fmt.Sprintf("%08X", d.ComputedCRC32)
												wb.renderCopyableHashRow("CRC-32", crcHex)
												wb.renderCopyableHashRow("MD5", d.MD5)
												wb.renderCopyableHashRow("SHA-1", d.SHA1)
												wb.renderCopyableHashRow("SHA-256", d.SHA256)
												if d.HasEntropy {
													entStr := fmt.Sprintf("%.4f bits/byte", d.Entropy)
													wb.renderCopyableHashRow(wb.tPeek("entryprop.entropy"), entStr)
												}
											}
										})
									}
								})
							})

							// Footer
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 16), s.Align(s.Center), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
								s.Shrink(0),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("modal.close"), wb.tPeek("modal.close"), nil, false, func() {
									wb.CloseEntryPropertiesModal()
								})
							})
						})
					})
			})
	})
}

func (wb *Workbench) renderCopyableHashRow(label, value string) {
	ui.Row().Style(
		s.Width(s.Fill), s.Align(s.Center), s.Gap(8), s.Padding(3, 0),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Text(label).Style(
			s.Width(96), s.Shrink(0), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted),
		)
		ui.Text(value).Style(
			s.Grow(1), s.MinWidth(0), s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text), s.SingleLine(true),
		)
		renderSquareHeaderBtn("", icons.Copy, wb.tPeek("ctx.copy_value"), func() {
			wb.CopyTextToClipboard(label, value)
		})
	})
}

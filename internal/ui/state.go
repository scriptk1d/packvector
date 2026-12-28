// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/form"
	"github.com/scriptk1d/nothing/hexview"
	"github.com/scriptk1d/nothing/keymap"
	"github.com/scriptk1d/nothing/layout"
	"github.com/scriptk1d/nothing/palette"
	"github.com/scriptk1d/nothing/table"
	"github.com/scriptk1d/nothing/theme"
	"github.com/scriptk1d/nothing/topology"
	"github.com/scriptk1d/nothing/transfer"
	"github.com/scriptk1d/nothing/tree"
	"github.com/scriptk1d/nothing/zoom"

	"github.com/scriptk1d/void/internal/charset"
	"github.com/scriptk1d/void/internal/engine"
	"github.com/scriptk1d/void/internal/security"
	"github.com/scriptk1d/void/pkg/vfs"
)

const (
	ViewBrowser   = "browser"
	ViewStructure = "structure"
	ViewAudit     = "audit"
)

// PreviewKind selects which zero-temp-file inspector renders in the right split pane.
type PreviewKind string

const (
	PreviewEmpty    PreviewKind = "empty"
	PreviewCode     PreviewKind = "code"
	PreviewMarkdown PreviewKind = "markdown"
	PreviewJSON     PreviewKind = "json"
	PreviewHex      PreviewKind = "hex"
)

// Workbench holds all isolated root Signals and decoupled nothing controllers for the main window.
type Workbench struct {
	Session *engine.Session
	MainWin *mygo.Window

	ThemeMgr   *theme.Manager
	ZoomCtrl   *zoom.Controller
	SplitTree  *layout.SplitTree
	CmdPalette *palette.Controller
	Keys       *keymap.Registry
	ToastMgr   *feedback.ToastManager
	XferQueue  *transfer.Queue
	HexState   *hexview.State
	TopoState  *topology.State
	PackForm   *form.State
	DblClick   *tree.DoubleClickTracker

	// Coarse structural signals (drive ui.DynamicOn transitions only)
	ActiveView   *ui.Signal[string]
	ArchiveEpoch *ui.Signal[uint64]
	WinMaximized *ui.Signal[bool]

	// Navigation and table signals (drive view-local Memos and leaf bindings)
	CurrentDir    *ui.Signal[string]
	FilterQuery   *ui.Signal[string]
	SortBy        *ui.Signal[string]
	SortDesc      *ui.Signal[bool]
	TablePage     *ui.Signal[int]
	SelectedRow   *ui.Signal[string]
	SelectedRows  *ui.Signal[map[string]bool]
	ColWidths     *ui.Signal[map[string]float32]
	FocusedID     *ui.Signal[int]
	CharsetChoice *ui.Signal[string]

	// Zero-temp-file inline preview signals
	ShowPreview  *ui.Signal[bool]
	PreviewKind  *ui.Signal[PreviewKind]
	PreviewTitle *ui.Signal[string]
	PreviewLang  *ui.Signal[string]
	PreviewText  *ui.Signal[string]

	// Audit and hash verification signals
	HashRows    *ui.Signal[[]security.HashAuditRow]
	AuditFilter *ui.Signal[string]

	// Modals, drawer, and 30Hz telemetry leaf signals
	OpenArchiveModal *ui.Signal[bool]
	OpenPathInput    *ui.Signal[string]
	OpenPwdInput     *ui.Signal[string]
	ExtractModal     *ui.Signal[bool]
	ExtractDestInput *ui.Signal[string]
	ExtractSmartRoot *ui.Signal[bool]
	PackModal        *ui.Signal[bool]
	PasswordModal    *ui.Signal[bool]
	PasswordPrompt   *ui.Signal[string]
	PasswordInput    *ui.Signal[string]
	DrawerOpen       *ui.Signal[bool]
	StatusText       *ui.Signal[string]
	ThroughputMB     *ui.Signal[float64]
	RateHistory      *ui.Signal[[]float64]
}

// NewWorkbench initializes the Workbench controllers, three-pane SplitTree, and built-in sample session.
func NewWorkbench(initialArchivePath, initialView string) *Workbench {
	splits := nothing.NewSplitTree("dir-tree")
	splits.Split("dir-tree", "entry-table", layout.SplitRight)
	splits.Split("entry-table", "inline-preview", layout.SplitRight)
	if root := splits.Root.Peek(); root != nil && root.Pct != nil {
		base := root.Pct.Peek()
		if base > 1.0 {
			root.Pct.Set(16.5)
			if root.Second != nil && root.Second.Pct != nil {
				root.Second.Pct.Set(53.0)
			}
		} else {
			root.Pct.Set(0.165)
			if root.Second != nil && root.Second.Pct != nil {
				root.Second.Pct.Set(0.53)
			}
		}
	}
	splits.ActivePaneID.Set("entry-table")

	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}

	startView := ViewBrowser
	if initialView == ViewStructure || initialView == ViewAudit {
		startView = initialView
	}

	wb := &Workbench{
		Session:    engine.NewSession(),
		ThemeMgr:   nothing.NewThemeManager("Catppuccin Mocha"),
		ZoomCtrl:   nothing.NewZoomController(100),
		SplitTree:  splits,
		CmdPalette: nothing.NewPaletteController(),
		ToastMgr:   nothing.NewToastManager(4),
		XferQueue:  transfer.NewQueue(),
		HexState:   hexview.NewState(nil),
		TopoState:  nothing.NewTopologyState(),
		PackForm:   form.NewState(buildPackFormSchema(cwd)),
		DblClick:   &tree.DoubleClickTracker{Window: 420 * time.Millisecond},

		Keys: nothing.NewKeymapRegistry([]keymap.ActionSpec{
			{ID: "command_palette", Label: "Command Palette", Description: "Search archive actions and 617 themes", DefaultBinding: "Ctrl+K"},
			{ID: "open_archive", Label: "Open Archive", Description: "Open a local archive file", DefaultBinding: "Ctrl+O"},
			{ID: "new_archive", Label: "Create Archive", Description: "Pack files into .tar.zst, .zip, or .tar.xz", DefaultBinding: "Ctrl+N"},
			{ID: "extract_archive", Label: "Extract Archive", Description: "Extract all or selected entries", DefaultBinding: "Ctrl+E"},
			{ID: "toggle_preview", Label: "Toggle Preview Pane", Description: "Show or hide right inline inspector", DefaultBinding: "Ctrl+P"},
			{ID: "toggle_transfers", Label: "Transfer Queue Drawer", Description: "Show or hide background transfer drawer", DefaultBinding: "Ctrl+J"},
			{ID: "view_browser", Label: "Browser View", Description: "Switch to VFS browser & preview", DefaultBinding: "Ctrl+1"},
			{ID: "view_structure", Label: "Structure & Topology View", Description: "Switch to space charts & nested DAG", DefaultBinding: "Ctrl+2"},
			{ID: "view_audit", Label: "Security & Charset Audit", Description: "Switch to pre-flight security & charset healer", DefaultBinding: "Ctrl+3"},
		}),

		ActiveView:       ui.NewSignal(startView),
		ArchiveEpoch:     ui.NewSignal[uint64](1),
		WinMaximized:     ui.NewSignal(false),
		CurrentDir:       ui.NewSignal(""),
		FilterQuery:      ui.NewSignal(""),
		SortBy:           ui.NewSignal("name"),
		SortDesc:         ui.NewSignal(false),
		TablePage:        ui.NewSignal(0),
		SelectedRow:      ui.NewSignal(""),
		SelectedRows:     table.NewSelectedKeys(),
		ColWidths:        table.NewColumnWidths(),
		FocusedID:        ui.NewSignal(-1),
		CharsetChoice:    ui.NewSignal(charset.EncodingAuto),
		ShowPreview:      ui.NewSignal(true),
		PreviewKind:      ui.NewSignal(PreviewEmpty),
		PreviewTitle:     ui.NewSignal("No entry selected"),
		PreviewLang:      ui.NewSignal("text"),
		PreviewText:      ui.NewSignal(""),
		HashRows:         ui.NewSignalFunc([]security.HashAuditRow(nil), nil),
		AuditFilter:      ui.NewSignal(""),
		OpenArchiveModal: ui.NewSignal(false),
		OpenPathInput:    ui.NewSignal(initialArchivePath),
		OpenPwdInput:     ui.NewSignal(""),
		ExtractModal:     ui.NewSignal(false),
		ExtractDestInput: ui.NewSignal(filepath.Join(cwd, "extracted")),
		ExtractSmartRoot: ui.NewSignal(true),
		PackModal:        ui.NewSignal(false),
		PasswordModal:    ui.NewSignal(false),
		PasswordPrompt:   ui.NewSignal(""),
		PasswordInput:    ui.NewSignal(""),
		DrawerOpen:       ui.NewSignal(false),
		StatusText:       ui.NewSignal("Ready - drop any archive or press Ctrl+K for commands"),
		ThroughputMB:     ui.NewSignal(0.0),
		RateHistory:      ui.NewSignalFunc([]float64{0, 0, 0, 0, 0, 0, 0, 0}, slices.Equal),
	}

	if initialArchivePath != "" {
		if err := wb.Session.OpenRootFile(context.Background(), initialArchivePath, nil); err != nil {
			wb.StatusText.Set(fmt.Sprintf("Open %s: %v", filepath.Base(initialArchivePath), err))
			wb.OpenArchiveModal.Set(true)
		} else {
			wb.afterLayerChanged()
		}
	} else {
		if sampleBytes, err := BuildSampleWorkspaceArchive(); err == nil {
			if err := wb.Session.OpenRootMemory(context.Background(), "void-release-bundle.zip", sampleBytes, nil); err == nil {
				wb.afterLayerChanged()
				wb.SelectEntryByPath("README.md")
			}
		}
	}
	return wb
}

func buildPackFormSchema(defaultDir string) form.Schema {
	return form.Schema{
		Title:       "Create New Archive",
		Subtitle:    "Pure-Go multi-core streaming compression with optional WinZip AE-2 AES-256 encryption",
		SubmitLabel: "Start Packing",
		ResetLabel:  "Reset",
		Sections: []form.Section{
			{
				ID:       "pack-main",
				Title:    "Archive Preset & Paths",
				Subtitle: "Choose scenario preset and source/output locations",
				Fields: []form.FieldSpec{
					{
						Key:      "source_path",
						Label:    "Source File or Directory",
						Default:  defaultDir,
						Kind:     form.FieldText,
						Required: true,
					},
					{
						Key:      "output_path",
						Label:    "Output Archive Path",
						Default:  filepath.Join(defaultDir, "bundle.tar.zst"),
						Kind:     form.FieldText,
						Required: true,
					},
					{
						Key:     "preset",
						Label:   "Compression Preset",
						Default: "tar.zst",
						Kind:    form.FieldSelect,
						Choices: []form.Choice{
							{Key: "tar.zst", Label: "Fast Multi-Core (.tar.zst - Zstandard)"},
							{Key: "zip", Label: "Cross-Platform Universal (.zip - Deflate)"},
							{Key: "zip.zst", Label: "Modern High-Speed ZIP (.zip - Zstd Method 93)"},
							{Key: "tar.xz", Label: "Maximum Ratio (.tar.xz - LZMA2)"},
							{Key: "tar.gz", Label: "Legacy Parallel Unix (.tar.gz - pgzip)"},
						},
					},
					{
						Key:     "level",
						Label:   "Compression Level (1-9)",
						Default: "5",
						Kind:    form.FieldSlider,
						Min:     1,
						Max:     9,
						Step:    1,
					},
					{
						Key:         "encrypt_aes",
						Label:       "Enable WinZip AE-2 (AES-256-CTR + HMAC-SHA1-80)",
						Description: "Available when creating .zip archives",
						Default:     "false",
						Kind:        form.FieldSwitch,
						VisibleWhen: func(values map[string]string) bool {
							return strings.HasPrefix(values["preset"], "zip")
						},
					},
					{
						Key:         "password",
						Label:       "Archive Password",
						Placeholder: "At least 4 characters",
						Kind:        form.FieldPassword,
						Required:    true,
						VisibleWhen: func(values map[string]string) bool {
							return strings.HasPrefix(values["preset"], "zip") && values["encrypt_aes"] == "true"
						},
						Validate: func(val string, _ map[string]string) string {
							if len(val) < 4 {
								return "Password must be at least 4 characters"
							}
							return ""
						},
					},
				},
			},
		},
	}
}

func (wb *Workbench) afterLayerChanged() {
	wb.CurrentDir.Set("")
	wb.FilterQuery.Set("")
	wb.TablePage.Set(0)
	wb.SelectedRow.Set("")
	wb.SelectedRows.Set(map[string]bool{})
	wb.FocusedID.Set(-1)
	wb.HashRows.Set(nil)

	frame, caps, stackNames, ok := wb.Session.ActiveLayerSnapshot()
	if !ok {
		return
	}
	wb.CharsetChoice.Set(frame.Charset)
	wb.rebuildTopologyGraph(frame, caps, stackNames)
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
	wb.StatusText.Set(fmt.Sprintf("Mounted %s (%s, %d entries, security=%s)",
		frame.Name, caps.FormatID, len(frame.Entries), frame.Audit.Level))
}

// SelectEntryByPath focuses and loads inline preview for a named entry in the active layer.
func (wb *Workbench) SelectEntryByPath(relPath string) {
	frame, _, _, ok := wb.Session.ActiveLayerSnapshot()
	if !ok {
		return
	}
	for _, e := range frame.Entries {
		if strings.TrimSuffix(e.Path, "/") == strings.TrimSuffix(relPath, "/") {
			wb.SelectedRow.Set(fmt.Sprintf("id:%d", e.ID))
			wb.LoadPreviewSync(e.ID)
			return
		}
	}
}

// LoadPreviewSync reads up to 64 KiB of entry id in memory and switches the active preview widget.
func (wb *Workbench) LoadPreviewSync(id vfs.EntryID) {
	data, entry, isBin, err := wb.Session.ReadEntryPreview(context.Background(), id)
	wb.FocusedID.Set(int(id))
	if err != nil {
		wb.PreviewTitle.Set(entry.Path)
		wb.PreviewKind.Set(PreviewCode)
		wb.PreviewLang.Set("text")
		wb.PreviewText.Set(fmt.Sprintf("Preview error: %v", err))
		return
	}
	wb.PreviewTitle.Set(fmt.Sprintf("%s (%s · %s)", entry.Path, explorer.FormatSize(max(entry.UncompressedSize, int64(len(data)))), entry.Method))

	ext := strings.ToLower(path.Ext(entry.Path))
	switch {
	case entry.IsSymlink():
		wb.PreviewKind.Set(PreviewCode)
		wb.PreviewLang.Set("sh")
		wb.PreviewText.Set(fmt.Sprintf("# Symbolic Link\n%s -> %s", entry.Path, entry.LinkTarget))
	case isBin || ext == ".bin" || ext == ".so" || ext == ".exe" || ext == ".o" || ext == ".zst" || ext == ".gz":
		wb.HexState.SetData(data)
		wb.PreviewKind.Set(PreviewHex)
	case ext == ".md" || ext == ".markdown":
		wb.PreviewText.Set(string(data))
		wb.PreviewKind.Set(PreviewMarkdown)
	case ext == ".json":
		wb.PreviewText.Set(string(data))
		wb.PreviewKind.Set(PreviewJSON)
	default:
		wb.PreviewLang.Set(detectCodeLanguage(ext))
		wb.PreviewText.Set(string(data))
		wb.PreviewKind.Set(PreviewCode)
	}
}

func detectCodeLanguage(ext string) string {
	switch ext {
	case ".go":
		return "go"
	case ".toml":
		return "toml"
	case ".yaml", ".yml":
		return "yaml"
	case ".sh", ".bash":
		return "shell"
	case ".sql":
		return "sql"
	case ".js", ".ts":
		return "js"
	default:
		return "text"
	}
}

func (wb *Workbench) rebuildTopologyGraph(frame engine.LayerFrame, caps vfs.ReaderCaps, stackNames []string) {
	var nodes []topology.Node
	var edges []topology.Edge

	var prevLayerID string
	for i, name := range stackNames {
		nid := fmt.Sprintf("layer:%d", i)
		sub := "Outer Root Container"
		tone := topology.ToneBlue
		variant := topology.VariantRoot
		if i == len(stackNames)-1 {
			sub = fmt.Sprintf("%s · %s", strings.ToUpper(caps.FormatID), caps.Topology.String())
			tone = topology.AccentTone("emerald")
		}
		nodes = append(nodes, topology.Node{
			ID:        nid,
			ParentID:  prevLayerID,
			Title:     name,
			Subtitle:  sub,
			MetaLine:  fmt.Sprintf("Layer #%d · %d entries", i, len(frame.Entries)),
			KindLabel: "ARCHIVE",
			Accent:    tone,
			Variant:   variant,
		})
		if prevLayerID != "" {
			edges = append(edges, topology.Edge{
				ID:     fmt.Sprintf("edge:layer:%d", i),
				FromID: prevLayerID,
				ToID:   nid,
				Label:  "in-memory VFS",
				Accent: topology.ToneBlue,
				Type:   topology.EdgeBezier,
			})
		}
		prevLayerID = nid
	}

	activeRootID := prevLayerID
	topDirs, _ := wb.Session.SpaceBreakdown(6)
	dirNodeMap := make(map[string]string)
	for i, ds := range topDirs {
		did := fmt.Sprintf("dir:%d", i)
		cleanKey := strings.TrimSuffix(ds.Label, "/")
		dirNodeMap[cleanKey] = did
		nodes = append(nodes, topology.Node{
			ID:        did,
			ParentID:  activeRootID,
			Title:     ds.Label,
			Subtitle:  "Directory Cluster",
			MetaLine:  explorer.FormatSize(ds.Bytes),
			KindLabel: "DIR",
			Accent:    topology.AccentTone("violet"),
			Variant:   topology.VariantStripe,
		})
	}

	leafCount := 0
	for _, e := range frame.Entries {
		if e.IsDir() || leafCount >= 6 {
			continue
		}
		p := strings.Trim(e.Path, "/")
		parentID := dirNodeMap["(root)"]
		if slash := strings.IndexByte(p, '/'); slash > 0 {
			if mapped, ok := dirNodeMap[p[:slash]]; ok {
				parentID = mapped
			}
		}
		if parentID == "" {
			parentID = activeRootID
		}

		switch {
		case e.Flags&vfs.EntryFlagNestedHint != 0:
			nid := fmt.Sprintf("nested:%d", e.ID)
			nodes = append(nodes, topology.Node{
				ID:        nid,
				ParentID:  parentID,
				Title:     path.Base(p),
				Subtitle:  e.Method,
				MetaLine:  explorer.FormatSize(max(e.UncompressedSize, 0)),
				KindLabel: "NESTED",
				Accent:    topology.AccentTone("amber"),
				Variant:   topology.VariantDashed,
			})
			edges = append(edges, topology.Edge{
				ID:     "edge:" + nid,
				FromID: parentID,
				ToID:   nid,
				Label:  "drillable",
				Accent: topology.AccentTone("amber"),
				Type:   topology.EdgeBezier,
				Dashed: true,
			})
			leafCount++
		case e.IsSymlink():
			nid := fmt.Sprintf("link:%d", e.ID)
			nodes = append(nodes, topology.Node{
				ID:        nid,
				ParentID:  parentID,
				Title:     path.Base(p),
				Subtitle:  "-> " + e.LinkTarget,
				MetaLine:  "Symbolic Link",
				KindLabel: "SYMLINK",
				Accent:    topology.AccentTone("cyan"),
				Variant:   topology.VariantDashed,
			})
			edges = append(edges, topology.Edge{
				ID:     "edge:" + nid,
				FromID: parentID,
				ToID:   nid,
				Label:  "symlink",
				Accent: topology.AccentTone("cyan"),
				Type:   topology.EdgeBezier,
				Dashed: true,
			})
			leafCount++
		default:
			nid := fmt.Sprintf("file:%d", e.ID)
			nodes = append(nodes, topology.Node{
				ID:        nid,
				ParentID:  parentID,
				Title:     path.Base(p),
				Subtitle:  e.Method,
				MetaLine:  explorer.FormatSize(max(e.UncompressedSize, 0)),
				KindLabel: "FILE",
				Accent:    topology.AccentTone("cyan"),
				Variant:   topology.VariantDefault,
			})
			leafCount++
		}
	}

	graph := topology.Graph{
		Title:      frame.Name + " Structure DAG",
		StatusText: fmt.Sprintf("%d entries · %s", len(frame.Entries), caps.Topology.String()),
		Nodes:      nodes,
		Edges:      edges,
	}
	wb.TopoState.SetLayoutDirection(topology.LayoutLR)
	wb.TopoState.SetGraph(&graph, true)
	wb.TopoState.SetViewport(1040, 460)
	lay := topology.BuildLayout(graph, wb.TopoState.FilterOptions())
	wb.TopoState.FitToLayout(lay, false)
}

// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/hexview"
	"github.com/scriptk1d/nothing/keymap"
	"github.com/scriptk1d/nothing/layout"
	"github.com/scriptk1d/nothing/palette"
	"github.com/scriptk1d/nothing/table"
	"github.com/scriptk1d/nothing/theme"
	"github.com/scriptk1d/nothing/transfer"
	"github.com/scriptk1d/nothing/tree"
	"github.com/scriptk1d/nothing/window"
	"github.com/scriptk1d/nothing/zoom"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	ViewBrowser   = "browser"
	ViewStructure = "structure"
	ViewAudit     = "audit"
)

// PreviewKind selects which zero-temp-file inspector renders inside the preview panel.
type PreviewKind string

const (
	PreviewEmpty    PreviewKind = "empty"
	PreviewCode     PreviewKind = "code"
	PreviewMarkdown PreviewKind = "markdown"
	PreviewJSON     PreviewKind = "json"
	PreviewHex      PreviewKind = "hex"
)

// PackSourceItem represents one user-picked or dropped local file/directory queued for packing.
type PackSourceItem struct {
	Path  string
	Name  string
	IsDir bool
	Bytes int64
}

type passwordReply struct {
	password string
	canceled bool
}

// Workbench holds all reactive signals, composable panel managers, and native dialog hooks.
type Workbench struct {
	Session *engine.Session
	MainWin *mygo.Window
	UICtx   *ui.Context

	ThemeMgr   *theme.Manager
	ZoomCtrl   *zoom.Controller
	SplitTree  *layout.SplitTree
	FloatMgr   *window.Manager
	CmdPalette *palette.Controller
	Keys       *keymap.Registry
	ToastMgr   *feedback.ToastManager
	XferQueue  *transfer.Queue
	HexState   *hexview.State
	DblClick   *tree.DoubleClickTracker

	// Coarse structural signals
	ActiveView         *ui.Signal[string]
	ArchiveEpoch       *ui.Signal[uint64]
	RulesEpoch         *ui.Signal[uint64]
	WinMaximized       *ui.Signal[bool]
	PreviewPreferFloat *ui.Signal[bool]

	// Navigation, lazy tree expansion, and virtualized table signals
	CurrentDir    *ui.Signal[string]
	ExpandedDirs  *ui.Signal[map[string]bool]
	FilterQuery   *ui.Signal[string]
	SortBy        *ui.Signal[string]
	SortDesc      *ui.Signal[bool]
	SelectedRow   *ui.Signal[string]
	SelectedRows  *ui.Signal[map[string]bool]
	ColWidths     *ui.Signal[map[string]float32]
	FocusedID     *ui.Signal[int]
	CharsetChoice *ui.Signal[string]

	// Zero-temp-file inline/floating preview signals
	PreviewLoading *ui.Signal[bool]
	PreviewKind    *ui.Signal[PreviewKind]
	PreviewTitle   *ui.Signal[string]
	PreviewLang    *ui.Signal[string]
	PreviewText    *ui.Signal[string]
	previewMu      sync.Mutex
	previewCancel  context.CancelFunc

	// Non-blocking archive loading / indexing progress bar signals
	LoadingActive  *ui.Signal[bool]
	LoadingTitle   *ui.Signal[string]
	LoadingStage   *ui.Signal[string]
	LoadingPercent *ui.Signal[float32]
	LoadingDetail  *ui.Signal[string]
	loadMu         sync.Mutex
	loadCancel     context.CancelFunc
	loadSeq        uint64
	initialPending string
	initialOnce    sync.Once

	// YAML malware & stream integrity audit signals
	HashRows          *ui.Signal[[]security.HashAuditRow]
	AuditRunning      *ui.Signal[bool]
	AuditProgressPct  *ui.Signal[float32]
	AuditProgressText *ui.Signal[string]
	ShowRuleCatalog   *ui.Signal[bool]

	// Zero-path-input Pack workflow signals
	PackModal      *ui.Signal[bool]
	PackSources    *ui.Signal[[]PackSourceItem]
	PackPreset     *ui.Signal[string]
	PackSpeed      *ui.Signal[string]
	PackEncryptAES *ui.Signal[bool]
	PackPassword   *ui.Signal[string]

	// SmartRoot preference & on-demand delayed Password Unlock signals
	ExtractSmartRoot *ui.Signal[bool]
	PasswordModal    *ui.Signal[bool]
	PasswordTarget   *ui.Signal[string]
	PasswordHint     *ui.Signal[string]
	PasswordInput    *ui.Signal[string]
	pwdMu            sync.Mutex
	pwdWaitCh        chan passwordReply

	// Status bar & telemetry signals
	DrawerOpen   *ui.Signal[bool]
	StatusText   *ui.Signal[string]
	ThroughputMB *ui.Signal[float64]
	RateHistory  *ui.Signal[[]float64]
	LastDir      string

	// Pluggable native OS dialog hooks (default to mygo.Dialog; overridable in headless tests)
	PickOpenArchive func() (string, error)
	PickExtractDir  func(defaultDir string) (string, error)
	PickPackFiles   func() ([]string, error)
	PickPackFolder  func() (string, error)
	PickSaveArchive func(defaultPath string) (string, error)
	PickYAMLFile    func() (string, error)
}

var archiveDialogFilters = []mygo.FileFilter{
	{
		Name: "Archives & Packages",
		Extensions: []string{
			"zip", "tar", "zst", "tzst", "gz", "tgz", "xz", "txz", "bz2", "tbz2",
			"lz4", "br", "s2", "sz", "7z", "rar", "deb", "udeb", "ipk", "rpm",
			"cpio", "ar", "a", "jar", "whl", "apk", "ipa", "xpi", "nupkg",
		},
	},
	{
		Name:       "All Files",
		Extensions: []string{"*"},
	},
}

// NewWorkbench initializes an unmounted, square-cornered, freely composable archive workbench.
// No sample archive is loaded by default unless initialArchivePath is explicitly passed on the CLI.
func NewWorkbench(initialArchivePath, initialView string) *Workbench {
	splits := nothing.NewSplitTree(PaneDirTree)
	splits.SnapCollapse = false
	splits.Root.Set(&layout.SplitNode{
		ID:     "sp-default-browser",
		Axis:   "horizontal",
		Pct:    ui.NewSignal[float32](18.5),
		First:  layout.NewLeaf(PaneDirTree),
		Second: layout.NewLeaf(PaneFiles),
	})
	splits.ActivePaneID.Set(PaneFiles)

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
		FloatMgr:   window.NewManager(),
		CmdPalette: nothing.NewPaletteController(),
		ToastMgr:   nothing.NewToastManager(4),
		XferQueue:  transfer.NewQueue(),
		HexState:   hexview.NewState(nil),
		DblClick:   &tree.DoubleClickTracker{Window: 420 * time.Millisecond},
		LastDir:    cwd,

		Keys: nothing.NewKeymapRegistry([]keymap.ActionSpec{
			{ID: "command_palette", Label: "Command Palette", Description: "Search archive actions, panel layouts, and themes", DefaultBinding: "Ctrl+K"},
			{ID: "open_archive", Label: "Open Archive", Description: "Choose an archive via native file picker", DefaultBinding: "Ctrl+O"},
			{ID: "new_archive", Label: "Create Archive", Description: "Pack selected files or folders", DefaultBinding: "Ctrl+N"},
			{ID: "extract_archive", Label: "Extract To Folder", Description: "Choose destination folder and extract", DefaultBinding: "Ctrl+E"},
			{ID: "toggle_preview", Label: "Toggle Preview Inspector", Description: "Collapse, dock, or float the inspector", DefaultBinding: "Ctrl+P"},
			{ID: "toggle_transfers", Label: "Toggle Transfer Queue", Description: "Show or hide background transfer panel", DefaultBinding: "Ctrl+J"},
			{ID: "view_browser", Label: "Browser Workspace", Description: "Switch to file tree & archive browser", DefaultBinding: "Ctrl+1"},
			{ID: "view_structure", Label: "Structure Analytics", Description: "Switch to space, extension & largest files analysis", DefaultBinding: "Ctrl+2"},
			{ID: "view_audit", Label: "YAML Malware & Security Audit", Description: "Switch to YAML threat engine & charset healer", DefaultBinding: "Ctrl+3"},
		}),

		ActiveView:         ui.NewSignal(startView),
		ArchiveEpoch:       ui.NewSignal[uint64](1),
		RulesEpoch:         ui.NewSignal[uint64](1),
		WinMaximized:       ui.NewSignal(false),
		PreviewPreferFloat: ui.NewSignal(false),

		CurrentDir:    ui.NewSignal(""),
		ExpandedDirs:  ui.NewSignalFunc(map[string]bool{"": true}, nil),
		FilterQuery:   ui.NewSignal(""),
		SortBy:        ui.NewSignal("name"),
		SortDesc:      ui.NewSignal(false),
		SelectedRow:   ui.NewSignal(""),
		SelectedRows:  table.NewSelectedKeys(),
		ColWidths:     table.NewColumnWidths(),
		FocusedID:     ui.NewSignal(-1),
		CharsetChoice: ui.NewSignal(charset.EncodingAuto),

		PreviewLoading: ui.NewSignal(false),
		PreviewKind:    ui.NewSignal(PreviewEmpty),
		PreviewTitle:   ui.NewSignal("No entry selected"),
		PreviewLang:    ui.NewSignal("text"),
		PreviewText:    ui.NewSignal(""),

		LoadingActive:  ui.NewSignal(false),
		LoadingTitle:   ui.NewSignal(""),
		LoadingStage:   ui.NewSignal(""),
		LoadingPercent: ui.NewSignal[float32](0),
		LoadingDetail:  ui.NewSignal(""),
		initialPending: strings.TrimSpace(initialArchivePath),

		HashRows:          ui.NewSignalFunc([]security.HashAuditRow(nil), nil),
		AuditRunning:      ui.NewSignal(false),
		AuditProgressPct:  ui.NewSignal[float32](0),
		AuditProgressText: ui.NewSignal(""),
		ShowRuleCatalog:   ui.NewSignal(false),

		PackModal:      ui.NewSignal(false),
		PackSources:    ui.NewSignalFunc([]PackSourceItem(nil), nil),
		PackPreset:     ui.NewSignal("tar.zst"),
		PackSpeed:      ui.NewSignal("balanced"),
		PackEncryptAES: ui.NewSignal(false),
		PackPassword:   ui.NewSignal(""),

		ExtractSmartRoot: ui.NewSignal(true),
		PasswordModal:    ui.NewSignal(false),
		PasswordTarget:   ui.NewSignal(""),
		PasswordHint:     ui.NewSignal(""),
		PasswordInput:    ui.NewSignal(""),

		DrawerOpen:   ui.NewSignal(false),
		StatusText:   ui.NewSignal("Ready - click Open (Ctrl+O) or drop any archive onto the window"),
		ThroughputMB: ui.NewSignal(0.0),
		RateHistory:  ui.NewSignalFunc([]float64{0, 0, 0, 0, 0, 0, 0, 0}, slices.Equal),
	}

	wb.configureFloatingManager()
	wb.installDefaultNativePickers()

	if startView != ViewBrowser {
		wb.ApplyWorkspacePreset(startView)
	}

	if wb.initialPending != "" {
		wb.LastDir = filepath.Dir(wb.initialPending)
	}
	return wb
}

// StartPendingInitialArchive launches asynchronous loading of any CLI-supplied archive path
// right after the main window mounts so startup never freezes before rendering.
func (wb *Workbench) StartPendingInitialArchive() {
	wb.initialOnce.Do(func() {
		if wb.initialPending != "" {
			wb.OpenArchivePathAsync(wb.initialPending)
		}
	})
}

func (wb *Workbench) beginLoadOperation(title, initialStage string) (context.Context, uint64) {
	wb.loadMu.Lock()
	if wb.loadCancel != nil {
		wb.loadCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	wb.loadCancel = cancel
	wb.loadSeq++
	seq := wb.loadSeq
	wb.loadMu.Unlock()

	wb.postUI(func() {
		wb.LoadingTitle.Set(title)
		wb.LoadingStage.Set(initialStage)
		wb.LoadingPercent.Set(2)
		wb.LoadingDetail.Set("Preparing worker pipeline...")
		wb.LoadingActive.Set(true)
		wb.StatusText.Set(title + " — " + initialStage)
	})
	return ctx, seq
}

func (wb *Workbench) updateLoadProgress(seq uint64, p engine.LoadProgress) {
	wb.loadMu.Lock()
	stillCurrent := wb.loadSeq == seq
	wb.loadMu.Unlock()
	if !stillCurrent {
		return
	}

	var detailParts []string
	if p.BytesTotal > 0 {
		detailParts = append(detailParts, fmt.Sprintf("%s / %s", explorer.FormatSize(p.BytesRead), explorer.FormatSize(p.BytesTotal)))
	} else if p.BytesRead > 0 {
		detailParts = append(detailParts, explorer.FormatSize(p.BytesRead))
	}
	if p.EntriesFound > 0 {
		detailParts = append(detailParts, fmt.Sprintf("%d entries indexed", p.EntriesFound))
	}
	detail := strings.Join(detailParts, " · ")
	if detail == "" {
		detail = "Streaming in background..."
	}

	wb.postUI(func() {
		wb.loadMu.Lock()
		active := wb.loadSeq == seq
		wb.loadMu.Unlock()
		if !active {
			return
		}
		wb.LoadingStage.Set(p.Stage)
		wb.LoadingPercent.Set(min(max(p.Percent, 1), 100))
		wb.LoadingDetail.Set(detail)
	})
}

func (wb *Workbench) finishLoadOperation(seq uint64) bool {
	wb.loadMu.Lock()
	stillCurrent := wb.loadSeq == seq
	if stillCurrent {
		wb.loadCancel = nil
	}
	wb.loadMu.Unlock()
	if !stillCurrent {
		return false
	}
	wb.postUI(func() {
		wb.LoadingActive.Set(false)
		wb.LoadingPercent.Set(0)
	})
	return true
}

// CancelActiveLoad aborts any in-flight archive open, nested mount, or charset re-indexing job immediately.
func (wb *Workbench) CancelActiveLoad() {
	wb.loadMu.Lock()
	cancel := wb.loadCancel
	wb.loadCancel = nil
	wb.loadSeq++
	wb.loadMu.Unlock()

	if cancel != nil {
		cancel()
	}
	wb.postUI(func() {
		wb.LoadingActive.Set(false)
		wb.LoadingPercent.Set(0)
		wb.StatusText.Set("Loading canceled")
	})
}

// MountSampleArchive mounts the synthetic multi-layer archive in memory (used exclusively by unit tests and -screenshots).
func (wb *Workbench) MountSampleArchive() error {
	sampleBytes, err := BuildSampleWorkspaceArchive()
	if err != nil {
		return err
	}
	if err := wb.Session.OpenRootMemory(context.Background(), "packvector-release-bundle.zip", sampleBytes, nil); err != nil {
		return err
	}
	wb.afterLayerChanged()
	return nil
}

func (wb *Workbench) installDefaultNativePickers() {
	wb.PickOpenArchive = func() (string, error) {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:          wb.MainWin,
			Title:           "Open Archive",
			DefaultPath:     wb.LastDir,
			ButtonLabel:     "Open",
			Filters:         archiveDialogFilters,
			ShowHiddenFiles: true,
		})
		if err != nil || len(paths) == 0 {
			return "", err
		}
		return paths[0], nil
	}

	wb.PickExtractDir = func(defaultDir string) (string, error) {
		if defaultDir == "" {
			defaultDir = wb.LastDir
		}
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:            wb.MainWin,
			Title:             "Choose Extraction Folder",
			DefaultPath:       defaultDir,
			ButtonLabel:       "Extract Here",
			Directory:         true,
			CreateDirectories: true,
		})
		if err != nil || len(paths) == 0 {
			return "", err
		}
		return paths[0], nil
	}

	wb.PickPackFiles = func() ([]string, error) {
		return mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:          wb.MainWin,
			Title:           "Select Files to Pack",
			DefaultPath:     wb.LastDir,
			ButtonLabel:     "Add Files",
			Multiple:        true,
			ShowHiddenFiles: true,
		})
	}

	wb.PickPackFolder = func() (string, error) {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:      wb.MainWin,
			Title:       "Select Folder to Pack",
			DefaultPath: wb.LastDir,
			ButtonLabel: "Add Folder",
			Directory:   true,
		})
		if err != nil || len(paths) == 0 {
			return "", err
		}
		return paths[0], nil
	}

	wb.PickSaveArchive = func(defaultPath string) (string, error) {
		return mygo.Dialog.Save(mygo.SaveDialogOptions{
			Parent:            wb.MainWin,
			Title:             "Save New Archive",
			DefaultPath:       defaultPath,
			ButtonLabel:       "Start Packing",
			CreateDirectories: true,
			Filters:           archiveDialogFilters,
		})
	}

	wb.PickYAMLFile = func() (string, error) {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:      wb.MainWin,
			Title:       "Import YAML Security / Malware Rules (PackVector, Sigma, Nuclei)",
			DefaultPath: wb.LastDir,
			ButtonLabel: "Import Rules",
			Filters: []mygo.FileFilter{
				{Name: "YAML Rule Files", Extensions: []string{"yaml", "yml"}},
				{Name: "All Files", Extensions: []string{"*"}},
			},
		})
		if err != nil || len(paths) == 0 {
			return "", err
		}
		return paths[0], nil
	}
}

func (wb *Workbench) postUI(fn func()) {
	if wb.UICtx != nil {
		wb.UICtx.Post(fn)
	} else {
		fn()
	}
}

// TriggerNativeOpenArchive immediately opens the native OS file picker and mounts the chosen archive.
func (wb *Workbench) TriggerNativeOpenArchive() {
	if wb.PickOpenArchive == nil {
		return
	}
	go func() {
		chosen, err := wb.PickOpenArchive()
		if err != nil || strings.TrimSpace(chosen) == "" {
			return
		}
		wb.OpenArchivePathAsync(chosen)
	}()
}

// OpenArchivePathAsync mounts filePath on a worker goroutine with live byte & entry progress,
// keeping the UI completely responsive and prompting for a password ONLY if required.
func (wb *Workbench) OpenArchivePathAsync(filePath string) {
	cleanPath := filepath.Clean(strings.TrimSpace(filePath))
	if cleanPath == "" {
		return
	}
	wb.LastDir = filepath.Dir(cleanPath)
	baseName := filepath.Base(cleanPath)
	ctx, seq := wb.beginLoadOperation("Loading "+baseName, "Probing archive container...")

	run := func() {
		err := wb.Session.OpenRootFileWithProgress(ctx, cleanPath, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if errors.Is(err, context.Canceled) {
					wb.StatusText.Set("Loading canceled")
					return
				}
				wb.ToastMgr.Push("Open Failed", err.Error(), feedback.ToneDanger)
				wb.StatusText.Set("Open failed: " + err.Error())
				return
			}
			wb.afterLayerChanged()
		})
	}

	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}

// HandleDroppedPaths routes files or directories dropped anywhere on the window off the UI thread
// so statting, format probing, or directory size estimation never blocks rendering:
//   - .yaml / .yml -> imports security rules immediately
//   - Single archive file (when Pack sheet is closed) -> mounts archive with live progress bar
//   - Otherwise -> adds files/folders to the visual Pack sheet
func (wb *Workbench) HandleDroppedPaths(paths []string) {
	var cleaned []string
	for _, p := range paths {
		if tp := strings.TrimSpace(p); tp != "" {
			cleaned = append(cleaned, filepath.Clean(tp))
		}
	}
	if len(cleaned) == 0 {
		return
	}

	packAlreadyOpen := wb.PackModal.Peek()
	process := func() {
		if !packAlreadyOpen && len(cleaned) == 1 {
			single := cleaned[0]
			lower := strings.ToLower(single)
			if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
				wb.ImportYAMLRulesFromPath(single)
				return
			}
			if info, err := os.Stat(single); err == nil && !info.IsDir() && looksOpenableArchive(single) {
				wb.OpenArchivePathAsync(single)
				return
			}
		}

		newItems := statPackSourceItems(cleaned)
		wb.postUI(func() {
			wb.mergePackSourceItems(newItems)
			wb.PackModal.Set(true)
		})
	}

	if wb.MainWin == nil {
		process()
		return
	}
	go process()
}

func looksOpenableArchive(filePath string) bool {
	if vfs.LooksLikeNestedArchive(filePath) {
		return true
	}
	f, err := os.Open(filePath)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() || st.Size() < 4 {
		return false
	}
	probe := vfs.BuildProbeContext(filepath.Base(filePath), st.Size(), f)
	for _, drv := range vfs.DefaultRegistry.Drivers() {
		if drv.Probe(context.Background(), probe) > 0 {
			return true
		}
	}
	return false
}

// AddPackSourcePaths stats local file/directory paths on a background worker and merges them into wb.PackSources.
func (wb *Workbench) AddPackSourcePaths(paths []string) {
	if wb.MainWin == nil {
		wb.mergePackSourceItems(statPackSourceItems(paths))
		return
	}
	go func() {
		items := statPackSourceItems(paths)
		wb.postUI(func() {
			wb.mergePackSourceItems(items)
		})
	}()
}

func statPackSourceItems(paths []string) []PackSourceItem {
	var out []PackSourceItem
	for _, raw := range paths {
		p := filepath.Clean(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		sz := info.Size()
		if info.IsDir() {
			sz = quickDirSizeEstimate(p, 512)
		}
		out = append(out, PackSourceItem{
			Path:  p,
			Name:  filepath.Base(p),
			IsDir: info.IsDir(),
			Bytes: sz,
		})
	}
	return out
}

func (wb *Workbench) mergePackSourceItems(incoming []PackSourceItem) {
	if len(incoming) == 0 {
		return
	}
	cur := slices.Clone(wb.PackSources.Peek())
	seen := make(map[string]bool, len(cur))
	for _, item := range cur {
		seen[item.Path] = true
	}
	added := 0
	for _, it := range incoming {
		if seen[it.Path] {
			continue
		}
		seen[it.Path] = true
		wb.LastDir = filepath.Dir(it.Path)
		cur = append(cur, it)
		added++
	}
	if added > 0 {
		wb.PackSources.Set(cur)
	}
}

func quickDirSizeEstimate(root string, maxFiles int) int64 {
	var total int64
	count := 0
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			if info, iErr := d.Info(); iErr == nil {
				total += info.Size()
			}
			count++
			if count >= maxFiles {
				return filepath.SkipAll
			}
		}
		return nil
	})
	return total
}

// ImportYAMLRulesFromPath loads a PackVector, Sigma, or Nuclei YAML rule file and rescans the active archive.
func (wb *Workbench) ImportYAMLRulesFromPath(filePath string) {
	count, err := wb.Session.RuleEngine().LoadYAMLFile(filePath)
	if err != nil {
		wb.postUI(func() {
			wb.ToastMgr.Push("YAML Rule Import Failed", err.Error(), feedback.ToneDanger)
		})
		return
	}
	rep := wb.Session.RescanMetadataRules()
	wb.postUI(func() {
		wb.RulesEpoch.Update(func(v uint64) uint64 { return v + 1 })
		wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
		wb.ToastMgr.Push(
			"YAML Security Rules Loaded",
			fmt.Sprintf("Imported %d rule(s) from %s (posture=%s)", count, filepath.Base(filePath), rep.Level),
			feedback.ToneSuccess,
		)
	})
}

// TriggerNativeImportYAMLRules launches the native OS file picker to load custom YAML detection rules.
func (wb *Workbench) TriggerNativeImportYAMLRules() {
	if wb.PickYAMLFile == nil {
		return
	}
	go func() {
		chosen, err := wb.PickYAMLFile()
		if err != nil || strings.TrimSpace(chosen) == "" {
			return
		}
		wb.ImportYAMLRulesFromPath(chosen)
	}()
}

// InteractivePasswordProvider returns a PasswordProvider that prompts the user on demand
// ONLY when an archive header or individual encrypted entry actually requires decryption.
func (wb *Workbench) InteractivePasswordProvider() vfs.PasswordProvider {
	return func(ctx context.Context, req vfs.PasswordRequest) ([]byte, error) {
		wb.pwdMu.Lock()
		ch := make(chan passwordReply, 1)
		wb.pwdWaitCh = ch
		wb.pwdMu.Unlock()

		target := req.ArchiveName
		if req.EntryPath != "" {
			target = fmt.Sprintf("%s -> %s", req.ArchiveName, req.EntryPath)
		}
		hint := "This archive is encrypted. Enter password to unlock:"
		if req.Attempt > 1 {
			hint = fmt.Sprintf("Incorrect password (attempt %d/3). Please try again:", req.Attempt)
		}

		wb.postUI(func() {
			wb.PasswordTarget.Set(target)
			wb.PasswordHint.Set(hint)
			wb.PasswordInput.Set("")
			wb.PasswordModal.Set(true)
		})

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case rep := <-ch:
			if rep.canceled {
				return nil, context.Canceled
			}
			return []byte(rep.password), nil
		}
	}
}

// SubmitPasswordModal resolves a pending on-demand password request.
func (wb *Workbench) SubmitPasswordModal(canceled bool) {
	pwd := wb.PasswordInput.Peek()
	wb.PasswordInput.Set("")
	wb.PasswordModal.Set(false)

	wb.pwdMu.Lock()
	ch := wb.pwdWaitCh
	wb.pwdWaitCh = nil
	wb.pwdMu.Unlock()

	if ch != nil {
		select {
		case ch <- passwordReply{password: pwd, canceled: canceled}:
		default:
		}
	}
}

// ToggleDirExpanded flips expansion of dirPath in the lazy virtualized directory tree.
func (wb *Workbench) ToggleDirExpanded(dirPath string) {
	cur := wb.ExpandedDirs.Peek()
	next := make(map[string]bool, len(cur)+1)
	for k, v := range cur {
		if v {
			next[k] = true
		}
	}
	if next[dirPath] {
		delete(next, dirPath)
	} else {
		next[dirPath] = true
	}
	wb.ExpandedDirs.Set(next)
}

// ExpandAncestorsOf expands only the direct ancestor chain of dirPath so deep folders stay collapsed.
func (wb *Workbench) ExpandAncestorsOf(dirPath string) {
	clean := strings.Trim(dirPath, "/")
	cur := wb.ExpandedDirs.Peek()
	next := make(map[string]bool, len(cur)+4)
	for k, v := range cur {
		if v {
			next[k] = true
		}
	}
	next[""] = true
	for p := clean; p != "" && p != "."; p = path.Dir(p) {
		parent := path.Dir(p)
		if parent == "." {
			parent = ""
		}
		next[parent] = true
		if parent == "" {
			break
		}
	}
	wb.ExpandedDirs.Set(next)
}

// CollapseAllDirs resets the directory tree back to top-level folders only.
func (wb *Workbench) CollapseAllDirs() {
	wb.ExpandedDirs.Set(map[string]bool{"": true})
}

func (wb *Workbench) afterLayerChanged() {
	wb.CurrentDir.Set("")
	// Critical performance invariant: NEVER auto-expand subdirectories on mount!
	wb.ExpandedDirs.Set(map[string]bool{"": true})
	wb.FilterQuery.Set("")
	wb.SelectedRow.Set("")
	wb.SelectedRows.Set(map[string]bool{})
	wb.FocusedID.Set(-1)
	wb.HashRows.Set(nil)
	wb.AuditProgressPct.Set(0)
	wb.AuditProgressText.Set("")
	wb.PreviewLoading.Set(false)
	wb.PreviewKind.Set(PreviewEmpty)
	wb.PreviewTitle.Set("No entry selected")
	wb.PreviewText.Set("")

	meta, caps, _, ok := wb.Session.ActiveLayerMeta()
	if !ok {
		return
	}
	wb.CharsetChoice.Set(meta.Charset)
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
	wb.StatusText.Set(fmt.Sprintf("Mounted %s (%s, %d entries across %d dirs, security=%s)",
		meta.Name, caps.FormatID, meta.TotalEntries, meta.TotalDirs, meta.Audit.Level))
}

// SelectEntryByPath focuses a named entry in the active layer and loads preview if Preview is open.
func (wb *Workbench) SelectEntryByPath(relPath string) {
	e, ok := wb.Session.FindEntryByPath(relPath)
	if !ok {
		return
	}
	cleanTarget := strings.TrimSuffix(e.Path, "/")
	parent := path.Dir(cleanTarget)
	if parent == "." {
		parent = ""
	}
	wb.CurrentDir.Set(parent)
	wb.ExpandAncestorsOf(parent)
	wb.SelectedRow.Set(fmt.Sprintf("id:%d", e.ID))
	wb.FocusedID.Set(int(e.ID))
	wb.EnsurePreviewOpen()
	wb.LoadPreviewAsync(e.ID)
}

func (wb *Workbench) loadFocusedPreviewIfNeeded() {
	id := wb.FocusedID.Peek()
	if id >= 0 {
		wb.LoadPreviewAsync(vfs.EntryID(id))
	}
}

// LoadPreviewSync loads up to 64 KiB of entry id synchronously (useful for deterministic screenshot tests).
func (wb *Workbench) LoadPreviewSync(id vfs.EntryID) {
	data, entry, isBin, err := wb.Session.ReadEntryPreview(context.Background(), id)
	wb.PreviewLoading.Set(false)
	wb.applyPreviewResult(id, data, entry, isBin, err)
}

// LoadPreviewAsync streams up to 64 KiB of entry id on a background goroutine with cancellation and loading feedback.
func (wb *Workbench) LoadPreviewAsync(id vfs.EntryID) {
	wb.FocusedID.Set(int(id))
	if wb.MainWin == nil {
		wb.LoadPreviewSync(id)
		return
	}

	wb.previewMu.Lock()
	if wb.previewCancel != nil {
		wb.previewCancel()
	}
	pCtx, cancel := context.WithCancel(context.Background())
	wb.previewCancel = cancel
	wb.previewMu.Unlock()

	if e, ok := wb.Session.EntryAt(id); ok {
		wb.PreviewTitle.Set("Loading " + e.Path + " ...")
	}
	wb.PreviewLoading.Set(true)

	go func() {
		defer cancel()
		data, entry, isBin, err := wb.Session.ReadEntryPreview(pCtx, id)
		wb.postUI(func() {
			if pCtx.Err() != nil || wb.FocusedID.Peek() != int(id) {
				return
			}
			wb.PreviewLoading.Set(false)
			wb.applyPreviewResult(id, data, entry, isBin, err)
		})
	}()
}

func (wb *Workbench) applyPreviewResult(id vfs.EntryID, data []byte, entry vfs.Entry, isBin bool, err error) {
	wb.FocusedID.Set(int(id))
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		wb.PreviewTitle.Set(entry.Path)
		wb.PreviewKind.Set(PreviewCode)
		wb.PreviewLang.Set("text")
		wb.PreviewText.Set(fmt.Sprintf("Preview unavailable: %v", err))
		return
	}
	wb.PreviewTitle.Set(fmt.Sprintf("%s (%s · %s)",
		entry.Path,
		explorer.FormatSize(max(entry.UncompressedSize, int64(len(data)))),
		entry.Method,
	))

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

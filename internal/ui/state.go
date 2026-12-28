// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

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
	ViewSettings  = "settings"

	maxTextPreviewRenderBytes = 24 << 10
	ParentNavRowKey           = "nav:parent"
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

type navLocation struct {
	layerDepth int
	dir        string
}

// Workbench holds all reactive signals, composable panel managers, navigation history, and native dialog hooks.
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
	NavEpoch           *ui.Signal[uint64]
	WinMaximized       *ui.Signal[bool]
	PreviewPreferFloat *ui.Signal[bool]

	// Back / Forward / Up navigation history
	navMu      sync.Mutex
	navHistory []navLocation
	navIndex   int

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
	previewSeq     uint64

	// Non-blocking archive loading / mutation progress bar signals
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

	// Scoped YAML malware & stream integrity audit signals
	AuditTab            *ui.Signal[string]
	AuditScope          *ui.Signal[string]
	AuditSeverityFilter *ui.Signal[string]
	AuditSearchQuery    *ui.Signal[string]
	RuleSearchQuery     *ui.Signal[string]
	RuleCategoryFilter  *ui.Signal[string]
	HashRows            *ui.Signal[[]security.HashAuditRow]
	AuditRunning        *ui.Signal[bool]
	AuditProgressPct    *ui.Signal[float32]
	AuditProgressText   *ui.Signal[string]
	ShowRuleCatalog     *ui.Signal[bool]
	auditMu             sync.Mutex
	auditCancel         context.CancelFunc

	// Async Charset Healer preview signals (never blocks UI frame or Float/Dock)
	CharsetDiffBefore   *ui.Signal[string]
	CharsetDiffAfter    *ui.Signal[string]
	CharsetDiffResolved *ui.Signal[string]
	charsetMu           sync.Mutex
	charsetSeq          uint64

	// Visual YAML Rule Builder CRUD modal signals
	RuleEditorModal         *ui.Signal[bool]
	RuleEditorIsNew         *ui.Signal[bool]
	RuleEditID              *ui.Signal[string]
	RuleEditName            *ui.Signal[string]
	RuleEditCategory        *ui.Signal[string]
	RuleEditSeverity        *ui.Signal[string]
	RuleEditCondition       *ui.Signal[string]
	RuleEditDesc            *ui.Signal[string]
	RuleEditEnabled         *ui.Signal[bool]
	RuleEditCaseInsensitive *ui.Signal[bool]
	RuleEditExts            *ui.Signal[string]
	RuleEditTargetExts      *ui.Signal[string]
	RuleEditPathContains    *ui.Signal[string]
	RuleEditPathRegex       *ui.Signal[string]
	RuleEditWords           *ui.Signal[string]
	RuleEditContentRegex    *ui.Signal[string]
	RuleEditHexMagic        *ui.Signal[string]
	RuleEditMinEntropy      *ui.Signal[string]

	// WinRAR-parity mutation, encryption, rename, delete, and comment modal signals
	EncryptModal     *ui.Signal[bool]
	EncryptInPlace   *ui.Signal[bool]
	EncryptFormat    *ui.Signal[string]
	EncryptSpeed     *ui.Signal[string]
	EncryptEnablePwd *ui.Signal[bool]
	EncryptPassword  *ui.Signal[string]
	EncryptSplitSize *ui.Signal[string]

	NamePromptModal  *ui.Signal[bool]
	NamePromptMode   *ui.Signal[string]
	NamePromptTarget *ui.Signal[string]
	NamePromptInput  *ui.Signal[string]

	DeleteConfirmModal *ui.Signal[bool]
	DeleteTargetPaths  *ui.Signal[[]string]

	InfoModal        *ui.Signal[bool]
	InfoData         *ui.Signal[engine.ArchivePhysicalInfo]
	InfoCommentInput *ui.Signal[string]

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

	// Persistent Settings panel signals
	SettingsPath          string
	SettingDefaultPreview *ui.Signal[string]
	SettingShowParentRow  *ui.Signal[bool]
	SettingConfirmDelete  *ui.Signal[bool]
	SettingConflictPolicy *ui.Signal[string]
	SettingWorkerThreads  *ui.Signal[string]
	SettingBombRatio      *ui.Signal[string]
	SettingDefaultFormat  *ui.Signal[string]
	SettingDefaultSpeed   *ui.Signal[string]
	SettingDefaultSplit   *ui.Signal[string]
	SettingDefaultCharset *ui.Signal[string]
	SettingAutoScanYAML   *ui.Signal[bool]
	SettingStrictThreats  *ui.Signal[bool]
	SettingDeepAuditLimit *ui.Signal[string]

	// Status bar & telemetry signals
	DrawerOpen   *ui.Signal[bool]
	StatusText   *ui.Signal[string]
	ThroughputMB *ui.Signal[float64]
	RateHistory  *ui.Signal[[]float64]
	LastDir      string

	// Pluggable native OS dialog hooks (default to mygo.Dialog; overridable in headless tests)
	PickOpenArchive  func() (string, error)
	PickExtractDir   func(defaultDir string) (string, error)
	PickPackFiles    func() ([]string, error)
	PickPackFolder   func() (string, error)
	PickSaveArchive  func(defaultPath string) (string, error)
	PickYAMLFile     func() (string, error)
	PickSaveYAMLFile func(defaultPath string) (string, error)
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
func NewWorkbench(initialArchivePath, initialView string) *Workbench {
	splits := nothing.NewSplitTree(PaneDirTree)
	splits.SnapCollapse = false
	splits.Root.Set(&layout.SplitNode{
		ID:     "sp-default-browser",
		Axis:   "horizontal",
		Pct:    ui.NewSignal[float32](20.5),
		First:  layout.NewLeaf(PaneDirTree),
		Second: layout.NewLeaf(PaneFiles),
	})
	splits.ActivePaneID.Set(PaneFiles)

	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}

	startView := ViewBrowser
	if initialView == ViewStructure || initialView == ViewAudit || initialView == ViewSettings {
		startView = initialView
	}

	defCfg := DefaultUserSettings()

	wb := &Workbench{
		Session:    engine.NewSession(),
		ThemeMgr:   nothing.NewThemeManager(defCfg.ThemeName),
		ZoomCtrl:   nothing.NewZoomController(defCfg.ZoomPercent),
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
			{ID: "encrypt_archive", Label: "Set Password / Convert Archive", Description: "Encrypt with AES-256 or convert archive format", DefaultBinding: "Ctrl+L"},
			{ID: "test_integrity", Label: "Test Archive Integrity", Description: "Multi-core CRC-32 & stream verification", DefaultBinding: "Ctrl+T"},
			{ID: "toggle_preview", Label: "Toggle Preview Inspector", Description: "Collapse, dock, or float the inspector", DefaultBinding: "Ctrl+P"},
			{ID: "toggle_transfers", Label: "Toggle Transfer Queue", Description: "Show or hide background transfer panel", DefaultBinding: "Ctrl+J"},
			{ID: "open_settings", Label: "Settings & Preferences", Description: "Open PackVector Settings panel", DefaultBinding: "Ctrl+,"},
			{ID: "view_browser", Label: "Browser Workspace", Description: "Switch to file tree & archive browser", DefaultBinding: "Ctrl+1"},
			{ID: "view_structure", Label: "Structure Analytics", Description: "Switch to space, extension & largest files analysis", DefaultBinding: "Ctrl+2"},
			{ID: "view_audit", Label: "YAML Malware & Security Audit", Description: "Switch to YAML threat engine & charset healer", DefaultBinding: "Ctrl+3"},
			{ID: "view_settings", Label: "Settings Workspace", Description: "Switch to Settings & Preferences panel", DefaultBinding: "Ctrl+4"},
		}),

		ActiveView:         ui.NewSignal(startView),
		ArchiveEpoch:       ui.NewSignal[uint64](1),
		RulesEpoch:         ui.NewSignal[uint64](1),
		NavEpoch:           ui.NewSignal[uint64](1),
		WinMaximized:       ui.NewSignal(false),
		PreviewPreferFloat: ui.NewSignal(false),

		navHistory: []navLocation{{layerDepth: 0, dir: ""}},
		navIndex:   0,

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

		AuditTab:            ui.NewSignal("findings"),
		AuditScope:          ui.NewSignal(""),
		AuditSeverityFilter: ui.NewSignal("ALL"),
		AuditSearchQuery:    ui.NewSignal(""),
		RuleSearchQuery:     ui.NewSignal(""),
		RuleCategoryFilter:  ui.NewSignal(""),
		HashRows:            ui.NewSignalFunc([]security.HashAuditRow(nil), nil),
		AuditRunning:        ui.NewSignal(false),
		AuditProgressPct:    ui.NewSignal[float32](0),
		AuditProgressText:   ui.NewSignal(""),
		ShowRuleCatalog:     ui.NewSignal(false),

		CharsetDiffBefore:   ui.NewSignal(""),
		CharsetDiffAfter:    ui.NewSignal(""),
		CharsetDiffResolved: ui.NewSignal(charset.EncodingUTF8),

		RuleEditorModal:         ui.NewSignal(false),
		RuleEditorIsNew:         ui.NewSignal(true),
		RuleEditID:              ui.NewSignal(""),
		RuleEditName:            ui.NewSignal(""),
		RuleEditCategory:        ui.NewSignal("custom"),
		RuleEditSeverity:        ui.NewSignal(string(security.RiskBlocked)),
		RuleEditCondition:       ui.NewSignal("any"),
		RuleEditDesc:            ui.NewSignal(""),
		RuleEditEnabled:         ui.NewSignal(true),
		RuleEditCaseInsensitive: ui.NewSignal(true),
		RuleEditExts:            ui.NewSignal(""),
		RuleEditTargetExts:      ui.NewSignal(""),
		RuleEditPathContains:    ui.NewSignal(""),
		RuleEditPathRegex:       ui.NewSignal(""),
		RuleEditWords:           ui.NewSignal(""),
		RuleEditContentRegex:    ui.NewSignal(""),
		RuleEditHexMagic:        ui.NewSignal(""),
		RuleEditMinEntropy:      ui.NewSignal(""),

		EncryptModal:     ui.NewSignal(false),
		EncryptInPlace:   ui.NewSignal(false),
		EncryptFormat:    ui.NewSignal("zip"),
		EncryptSpeed:     ui.NewSignal("balanced"),
		EncryptEnablePwd: ui.NewSignal(true),
		EncryptPassword:  ui.NewSignal(""),
		EncryptSplitSize: ui.NewSignal("0"),

		NamePromptModal:  ui.NewSignal(false),
		NamePromptMode:   ui.NewSignal("rename"),
		NamePromptTarget: ui.NewSignal(""),
		NamePromptInput:  ui.NewSignal(""),

		DeleteConfirmModal: ui.NewSignal(false),
		DeleteTargetPaths:  ui.NewSignalFunc([]string(nil), slices.Equal),

		InfoModal:        ui.NewSignal(false),
		InfoData:         ui.NewSignal(engine.ArchivePhysicalInfo{}),
		InfoCommentInput: ui.NewSignal(""),

		PackModal:      ui.NewSignal(false),
		PackSources:    ui.NewSignalFunc([]PackSourceItem(nil), nil),
		PackPreset:     ui.NewSignal(defCfg.DefaultFormat),
		PackSpeed:      ui.NewSignal(defCfg.DefaultSpeed),
		PackEncryptAES: ui.NewSignal(false),
		PackPassword:   ui.NewSignal(""),

		ExtractSmartRoot: ui.NewSignal(defCfg.SmartRoot),
		PasswordModal:    ui.NewSignal(false),
		PasswordTarget:   ui.NewSignal(""),
		PasswordHint:     ui.NewSignal(""),
		PasswordInput:    ui.NewSignal(""),

		SettingDefaultPreview: ui.NewSignal(defCfg.DefaultPreview),
		SettingShowParentRow:  ui.NewSignal(defCfg.ShowParentRow),
		SettingConfirmDelete:  ui.NewSignal(defCfg.ConfirmDelete),
		SettingConflictPolicy: ui.NewSignal(defCfg.ConflictPolicy),
		SettingWorkerThreads:  ui.NewSignal(strconv.Itoa(defCfg.WorkerThreads)),
		SettingBombRatio:      ui.NewSignal(strconv.Itoa(defCfg.MaxBombRatio)),
		SettingDefaultFormat:  ui.NewSignal(defCfg.DefaultFormat),
		SettingDefaultSpeed:   ui.NewSignal(defCfg.DefaultSpeed),
		SettingDefaultSplit:   ui.NewSignal(defCfg.DefaultSplit),
		SettingDefaultCharset: ui.NewSignal(defCfg.DefaultCharset),
		SettingAutoScanYAML:   ui.NewSignal(defCfg.AutoScanYAML),
		SettingStrictThreats:  ui.NewSignal(defCfg.StrictThreats),
		SettingDeepAuditLimit: ui.NewSignal(strconv.Itoa(defCfg.DeepAuditLimit)),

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

// EnableDiskSettingsPersistence loads user settings from diskPath (or DefaultSettingsFilePath() when empty)
// and enables automatic persistence when settings change in the live desktop app.
func (wb *Workbench) EnableDiskSettingsPersistence(diskPath string) {
	if strings.TrimSpace(diskPath) == "" {
		diskPath = DefaultSettingsFilePath()
	}
	wb.SettingsPath = diskPath
	if diskPath != "" {
		wb.ApplyLoadedSettings(LoadSettingsFromFile(diskPath))
	}
}

// AnyModalOpen reports whether any modal overlay is currently active.
func (wb *Workbench) AnyModalOpen() bool {
	return wb.PackModal.Peek() ||
		wb.PasswordModal.Peek() ||
		wb.EncryptModal.Peek() ||
		wb.NamePromptModal.Peek() ||
		wb.DeleteConfirmModal.Peek() ||
		wb.InfoModal.Peek() ||
		wb.RuleEditorModal.Peek() ||
		wb.LoadingActive.Peek()
}

// --- Navigation History (Back / Forward / Up + Mouse Side Buttons) ---

func (wb *Workbench) activeStackDepth() int {
	_, _, names, ok := wb.Session.ActiveLayerMeta()
	if !ok || len(names) == 0 {
		return 0
	}
	return len(names) - 1
}

func (wb *Workbench) resetNavHistory(depth int, dir string) {
	wb.navMu.Lock()
	wb.navHistory = []navLocation{{layerDepth: depth, dir: dir}}
	wb.navIndex = 0
	wb.navMu.Unlock()
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
}

func (wb *Workbench) pushNavHistory(depth int, dir string) {
	cleanDir := strings.Trim(dir, "/")
	wb.navMu.Lock()
	if wb.navIndex >= 0 && wb.navIndex < len(wb.navHistory) {
		cur := wb.navHistory[wb.navIndex]
		if cur.layerDepth == depth && cur.dir == cleanDir {
			wb.navMu.Unlock()
			return
		}
		wb.navHistory = wb.navHistory[:wb.navIndex+1]
	}
	wb.navHistory = append(wb.navHistory, navLocation{layerDepth: depth, dir: cleanDir})
	if len(wb.navHistory) > 128 {
		wb.navHistory = wb.navHistory[len(wb.navHistory)-128:]
	}
	wb.navIndex = len(wb.navHistory) - 1
	wb.navMu.Unlock()
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
}

// NavigateToDir moves into targetDir within the active archive layer and records navigation history.
func (wb *Workbench) NavigateToDir(targetDir string) {
	clean := strings.Trim(targetDir, "/")
	if clean == "." {
		clean = ""
	}
	wb.CurrentDir.Set(clean)
	wb.SelectedRow.Set("")
	if clean != "" {
		wb.ExpandAncestorsOf(clean)
	}
	wb.pushNavHistory(wb.activeStackDepth(), clean)
}

// NavigateToLayer pops nested archive layers back to targetDepth and records navigation history.
func (wb *Workbench) NavigateToLayer(targetDepth int) {
	curDepth := wb.activeStackDepth()
	if targetDepth < 0 {
		targetDepth = 0
	}
	if targetDepth < curDepth {
		wb.Session.PopToLayer(targetDepth)
		wb.afterLayerChangedKeepHistory("")
		wb.pushNavHistory(targetDepth, "")
		return
	}
	wb.NavigateToDir("")
}

// CanNavigateUp reports whether the user is inside a subfolder or nested inner archive.
func (wb *Workbench) CanNavigateUp() bool {
	if !wb.Session.HasActive() {
		return false
	}
	return wb.CurrentDir.Peek() != "" || wb.activeStackDepth() > 0
}

// CanNavigateBack reports whether back history (or parent fallback) is available.
func (wb *Workbench) CanNavigateBack() bool {
	wb.navMu.Lock()
	hasBack := wb.navIndex > 0
	wb.navMu.Unlock()
	return hasBack || wb.CanNavigateUp()
}

// CanNavigateForward reports whether forward history is available within mounted layers.
func (wb *Workbench) CanNavigateForward() bool {
	curDepth := wb.activeStackDepth()
	wb.navMu.Lock()
	defer wb.navMu.Unlock()
	if wb.navIndex+1 >= len(wb.navHistory) {
		return false
	}
	next := wb.navHistory[wb.navIndex+1]
	return next.layerDepth <= curDepth
}

// NavigateUp ascends one directory level, or unwinds out of a nested inner archive to its parent folder.
func (wb *Workbench) NavigateUp() bool {
	if !wb.Session.HasActive() {
		return false
	}
	curDir := strings.Trim(wb.CurrentDir.Peek(), "/")
	if curDir != "" {
		parent := path.Dir(curDir)
		if parent == "." {
			parent = ""
		}
		wb.NavigateToDir(parent)
		return true
	}
	curDepth := wb.activeStackDepth()
	if curDepth > 0 {
		targetDepth := curDepth - 1
		// Find last known directory in parent layer from history if available.
		parentDir := ""
		wb.navMu.Lock()
		for i := wb.navIndex - 1; i >= 0; i-- {
			if wb.navHistory[i].layerDepth == targetDepth {
				parentDir = wb.navHistory[i].dir
				break
			}
		}
		wb.navMu.Unlock()

		wb.Session.PopToLayer(targetDepth)
		wb.afterLayerChangedKeepHistory(parentDir)
		wb.pushNavHistory(targetDepth, parentDir)
		return true
	}
	return false
}

// NavigateBack steps backward in folder/layer history (invoked by Mouse Back side button, Alt+Left, or toolbar Back).
// If history is at index 0 while inside a subfolder/nested layer, it gracefully ascends via NavigateUp.
func (wb *Workbench) NavigateBack() bool {
	curDepth := wb.activeStackDepth()
	wb.navMu.Lock()
	if wb.navIndex <= 0 {
		wb.navMu.Unlock()
		return wb.NavigateUp()
	}
	wb.navIndex--
	target := wb.navHistory[wb.navIndex]
	wb.navMu.Unlock()

	if target.layerDepth < curDepth {
		wb.Session.PopToLayer(target.layerDepth)
		wb.afterLayerChangedKeepHistory(target.dir)
	} else {
		wb.CurrentDir.Set(target.dir)
		wb.SelectedRow.Set("")
		if target.dir != "" {
			wb.ExpandAncestorsOf(target.dir)
		}
	}
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
	return true
}

// NavigateForward steps forward in folder history (invoked by Mouse Forward side button, Alt+Right, or toolbar Forward).
func (wb *Workbench) NavigateForward() bool {
	curDepth := wb.activeStackDepth()
	wb.navMu.Lock()
	if wb.navIndex+1 >= len(wb.navHistory) {
		wb.navMu.Unlock()
		return false
	}
	next := wb.navHistory[wb.navIndex+1]
	if next.layerDepth > curDepth {
		wb.navMu.Unlock()
		return false
	}
	wb.navIndex++
	wb.navMu.Unlock()

	if next.layerDepth < curDepth {
		wb.Session.PopToLayer(next.layerDepth)
		wb.afterLayerChangedKeepHistory(next.dir)
	} else {
		wb.CurrentDir.Set(next.dir)
		wb.SelectedRow.Set("")
		if next.dir != "" {
			wb.ExpandAncestorsOf(next.dir)
		}
	}
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
	return true
}

// StartPendingInitialArchive launches asynchronous loading of any CLI-supplied archive path.
func (wb *Workbench) StartPendingInitialArchive() {
	wb.initialOnce.Do(func() {
		if wb.initialPending != "" {
			wb.openArchivePathAsync(wb.initialPending, wb.ActiveView.Peek() == ViewBrowser)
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
		detailParts = append(detailParts, fmt.Sprintf("%d entries processed", p.EntriesFound))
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

// CancelActiveLoad aborts any in-flight archive open, nested mount, mutation, or charset re-indexing job immediately.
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
		wb.StatusText.Set("Operation canceled")
	})
}

// CancelActiveAudit aborts an in-flight multi-core stream security audit immediately.
func (wb *Workbench) CancelActiveAudit() {
	wb.auditMu.Lock()
	cancel := wb.auditCancel
	wb.auditCancel = nil
	wb.auditMu.Unlock()
	if cancel != nil {
		cancel()
	}
	wb.postUI(func() {
		wb.AuditRunning.Set(false)
		wb.AuditProgressText.Set("Audit canceled")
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
			Title:           "Select Files",
			DefaultPath:     wb.LastDir,
			ButtonLabel:     "Select Files",
			Multiple:        true,
			ShowHiddenFiles: true,
		})
	}

	wb.PickPackFolder = func() (string, error) {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:      wb.MainWin,
			Title:       "Select Folder",
			DefaultPath: wb.LastDir,
			ButtonLabel: "Select Folder",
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
			Title:             "Save Archive",
			DefaultPath:       defaultPath,
			ButtonLabel:       "Save Archive",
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

	wb.PickSaveYAMLFile = func(defaultPath string) (string, error) {
		return mygo.Dialog.Save(mygo.SaveDialogOptions{
			Parent:            wb.MainWin,
			Title:             "Export YAML Security Rules",
			DefaultPath:       defaultPath,
			ButtonLabel:       "Export YAML",
			CreateDirectories: true,
			Filters: []mygo.FileFilter{
				{Name: "YAML Rule Files", Extensions: []string{"yaml", "yml"}},
			},
		})
	}
}

func (wb *Workbench) postUI(fn func()) {
	if wb.UICtx != nil {
		wb.UICtx.Post(fn)
	} else {
		fn()
	}
}

// CopyTextToClipboard copies value to the OS/test clipboard and notifies the user via toast.
func (wb *Workbench) CopyTextToClipboard(label, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	if wb.UICtx != nil {
		wb.UICtx.WriteClipboard(value)
	} else {
		mygo.Clipboard.WriteText(value)
	}
	preview := value
	if len(preview) > 48 {
		preview = preview[:48] + "..."
	}
	wb.ToastMgr.Push("Copied "+label, preview, feedback.ToneSuccess)
}

// CopyEntrySHA256Async computes an archive entry's SHA-256 on a worker goroutine and copies it to the clipboard.
func (wb *Workbench) CopyEntrySHA256Async(id vfs.EntryID, entryPath string) {
	run := func() {
		sFrame, _, _, ok := wb.Session.ActiveLayerSnapshot()
		if !ok || sFrame.Reader == nil {
			return
		}
		rc, err := sFrame.Reader.OpenEntry(context.Background(), id)
		if err != nil {
			wb.postUI(func() {
				wb.ToastMgr.Push("SHA-256 Failed", err.Error(), feedback.ToneDanger)
			})
			return
		}
		h := sha256.New()
		buf := vfs.GetLargeBuf()
		_, cpErr := io.CopyBuffer(h, rc, buf)
		vfs.PutLargeBuf(buf)
		_ = rc.Close()
		if cpErr != nil {
			wb.postUI(func() {
				wb.ToastMgr.Push("SHA-256 Failed", cpErr.Error(), feedback.ToneDanger)
			})
			return
		}
		sum := hex.EncodeToString(h.Sum(nil))
		wb.postUI(func() {
			wb.CopyTextToClipboard("SHA-256 ("+path.Base(entryPath)+")", sum)
		})
	}
	if wb.MainWin == nil {
		run()
		return
	}
	wb.StatusText.Set("Computing SHA-256 for " + entryPath + " ...")
	go run()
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

func (wb *Workbench) returnToBrowserMainView() {
	wb.PackModal.Set(false)
	wb.EncryptModal.Set(false)
	wb.NamePromptModal.Set(false)
	wb.DeleteConfirmModal.Set(false)
	wb.InfoModal.Set(false)
	wb.RuleEditorModal.Set(false)
	if wb.ActiveView.Peek() != ViewBrowser || !wb.IsPaneDocked(PaneFiles) {
		wb.ApplyWorkspacePreset(ViewBrowser)
	}
}

// OpenArchivePathAsync mounts filePath on a worker goroutine with live byte & entry progress
// and always returns the workspace to the main Browser view.
func (wb *Workbench) OpenArchivePathAsync(filePath string) {
	wb.openArchivePathAsync(filePath, true)
}

func (wb *Workbench) openArchivePathAsync(filePath string, returnToBrowser bool) {
	cleanPath := filepath.Clean(strings.TrimSpace(filePath))
	if cleanPath == "" {
		return
	}
	if returnToBrowser {
		wb.postUI(wb.returnToBrowserMainView)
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
			if returnToBrowser {
				wb.returnToBrowserMainView()
			}
		})
	}

	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}

// --- WinRAR-Parity Archive Mutation & Management Actions (100% Off Main Thread) ---

// TriggerAddFilesToArchive picks files via native OS dialog and adds them into targetArchiveDir of the active archive.
func (wb *Workbench) TriggerAddFilesToArchive(targetArchiveDir string) {
	if !wb.Session.HasActive() {
		wb.PackModal.Set(true)
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push("Read-Only Container", reason, feedback.ToneWarning)
		wb.OpenEncryptConvertModal(false)
		return
	}
	if wb.PickPackFiles == nil {
		return
	}
	go func() {
		files, err := wb.PickPackFiles()
		if err != nil || len(files) == 0 {
			return
		}
		wb.runAddPathsToActiveAsync(targetArchiveDir, files)
	}()
}

// TriggerAddFolderToArchive picks a folder via native OS dialog and adds it into targetArchiveDir of the active archive.
func (wb *Workbench) TriggerAddFolderToArchive(targetArchiveDir string) {
	if !wb.Session.HasActive() {
		wb.PackModal.Set(true)
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push("Read-Only Container", reason, feedback.ToneWarning)
		wb.OpenEncryptConvertModal(false)
		return
	}
	if wb.PickPackFolder == nil {
		return
	}
	go func() {
		dir, err := wb.PickPackFolder()
		if err != nil || strings.TrimSpace(dir) == "" {
			return
		}
		wb.runAddPathsToActiveAsync(targetArchiveDir, []string{dir})
	}()
}

// AddQueuedPackSourcesToActiveArchive inserts items queued in PackModal directly into the open writable archive.
func (wb *Workbench) AddQueuedPackSourcesToActiveArchive() {
	sources := slices.Clone(wb.PackSources.Peek())
	if len(sources) == 0 {
		wb.ToastMgr.Push("No Items Selected", "Add or drop files first", feedback.ToneWarning)
		return
	}
	paths := make([]string, len(sources))
	for i, s := range sources {
		paths[i] = s.Path
	}
	wb.PackModal.Set(false)
	wb.PackSources.Set(nil)
	wb.runAddPathsToActiveAsync(wb.CurrentDir.Peek(), paths)
}

func (wb *Workbench) runAddPathsToActiveAsync(targetArchiveDir string, diskPaths []string) {
	prevDir := wb.CurrentDir.Peek()
	ctx, seq := wb.beginLoadOperation("Adding Files to Archive", "Preparing atomic archive rewrite...")

	run := func() {
		added, err := wb.Session.AddPathsToActive(ctx, targetArchiveDir, diskPaths, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					wb.ToastMgr.Push("Add Files Failed", err.Error(), feedback.ToneDanger)
				}
				return
			}
			wb.afterLayerChangedKeepHistory(prevDir)
			wb.ToastMgr.Push("Archive Updated", fmt.Sprintf("Added %d item(s) into archive", added), feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}

// OpenRenameModal opens the single-name Rename modal for oldRelPath.
func (wb *Workbench) OpenRenameModal(oldRelPath string) {
	clean := strings.Trim(oldRelPath, "/")
	if clean == "" {
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push("Cannot Rename In-Place", reason, feedback.ToneWarning)
		return
	}
	wb.NamePromptMode.Set("rename")
	wb.NamePromptTarget.Set(clean)
	wb.NamePromptInput.Set(path.Base(clean))
	wb.NamePromptModal.Set(true)
}

// OpenNewFolderModal opens the single-name Create Folder modal inside parentRelDir.
func (wb *Workbench) OpenNewFolderModal(parentRelDir string) {
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push("Cannot Create Folder In-Place", reason, feedback.ToneWarning)
		return
	}
	wb.NamePromptMode.Set("new_folder")
	wb.NamePromptTarget.Set(strings.Trim(parentRelDir, "/"))
	wb.NamePromptInput.Set("new-folder")
	wb.NamePromptModal.Set(true)
}

// SubmitNamePromptModal executes Rename Entry or Create New Folder asynchronously with atomic disk rewrite.
func (wb *Workbench) SubmitNamePromptModal() {
	mode := wb.NamePromptMode.Peek()
	target := wb.NamePromptTarget.Peek()
	newName := strings.TrimSpace(wb.NamePromptInput.Peek())
	if newName == "" || strings.ContainsAny(newName, `/\`) || newName == "." || newName == ".." {
		wb.ToastMgr.Push("Invalid Name", "Enter a single filename or folder name without path slashes", feedback.ToneWarning)
		return
	}
	wb.NamePromptModal.Set(false)
	prevDir := wb.CurrentDir.Peek()

	if mode == "new_folder" {
		fullFolder := newName
		if target != "" {
			fullFolder = target + "/" + newName
		}
		ctx, seq := wb.beginLoadOperation("Creating Folder "+newName, "Updating archive directory table...")
		run := func() {
			err := wb.Session.CreateFolderInActive(ctx, fullFolder, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
				wb.updateLoadProgress(seq, p)
			})
			if !wb.finishLoadOperation(seq) {
				return
			}
			wb.postUI(func() {
				if err != nil {
					wb.ToastMgr.Push("Create Folder Failed", err.Error(), feedback.ToneDanger)
					return
				}
				wb.afterLayerChangedKeepHistory(prevDir)
				wb.ToastMgr.Push("Folder Created", "Created "+fullFolder+"/", feedback.ToneSuccess)
			})
		}
		if wb.MainWin == nil {
			run()
		} else {
			go run()
		}
		return
	}

	ctx, seq := wb.beginLoadOperation("Renaming "+path.Base(target), "Rewriting archive headers atomically...")
	run := func() {
		count, err := wb.Session.RenamePathInActive(ctx, target, newName, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				wb.ToastMgr.Push("Rename Failed", err.Error(), feedback.ToneDanger)
				return
			}
			wb.afterLayerChangedKeepHistory(prevDir)
			wb.ToastMgr.Push("Renamed in Archive", fmt.Sprintf("Updated %d entry path(s) -> %s", count, newName), feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// RequestDeletePaths prompts (if ConfirmDelete is enabled) or deletes relPaths from the active writable archive.
func (wb *Workbench) RequestDeletePaths(relPaths []string) {
	var cleaned []string
	for _, p := range relPaths {
		if c := strings.Trim(p, "/"); c != "" {
			cleaned = append(cleaned, c)
		}
	}
	if len(cleaned) == 0 {
		wb.ToastMgr.Push("Nothing Selected", "Select one or more files or folders to delete", feedback.ToneWarning)
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push("Cannot Delete In-Place", reason, feedback.ToneWarning)
		return
	}
	wb.DeleteTargetPaths.Set(cleaned)
	if wb.SettingConfirmDelete.Peek() {
		wb.DeleteConfirmModal.Set(true)
		return
	}
	wb.ConfirmDeletePaths()
}

// ConfirmDeletePaths executes atomic archive entry deletion in the background.
func (wb *Workbench) ConfirmDeletePaths() {
	targets := slices.Clone(wb.DeleteTargetPaths.Peek())
	wb.DeleteConfirmModal.Set(false)
	if len(targets) == 0 {
		return
	}
	prevDir := wb.CurrentDir.Peek()
	ctx, seq := wb.beginLoadOperation("Deleting Entries", "Atomically repacking remaining entries...")

	run := func() {
		removed, err := wb.Session.DeletePathsFromActive(ctx, targets, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				wb.ToastMgr.Push("Delete Failed", err.Error(), feedback.ToneDanger)
				return
			}
			wb.afterLayerChangedKeepHistory(prevDir)
			wb.ToastMgr.Push("Deleted from Archive", fmt.Sprintf("Removed %d entry item(s)", removed), feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// OpenEncryptConvertModal opens the WinRAR-style Password Encryption (AES-256) & Format Conversion dialog.
func (wb *Workbench) OpenEncryptConvertModal(preferPassword bool) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push("No Archive Mounted", "Open an archive first, or use Pack to create an encrypted archive", feedback.ToneWarning)
		return
	}
	writable, fid, _ := wb.Session.CanMutateInPlace()
	if preferPassword {
		wb.EncryptFormat.Set("zip")
		wb.EncryptEnablePwd.Set(true)
		wb.EncryptInPlace.Set(writable && fid == "zip")
	} else {
		wb.EncryptFormat.Set(wb.SettingDefaultFormat.Peek())
		if !strings.HasPrefix(wb.EncryptFormat.Peek(), "zip") {
			wb.EncryptEnablePwd.Set(false)
		}
		wb.EncryptInPlace.Set(false)
	}
	wb.EncryptSpeed.Set(wb.SettingDefaultSpeed.Peek())
	wb.EncryptSplitSize.Set(wb.SettingDefaultSplit.Peek())
	if wb.EncryptSplitSize.Peek() != "0" {
		wb.EncryptInPlace.Set(false)
	}
	wb.EncryptPassword.Set("")
	wb.EncryptModal.Set(true)
}

// ExecuteEncryptConvertModal runs background AES-256 encryption and/or format conversion.
func (wb *Workbench) ExecuteEncryptConvertModal() {
	fmtKey := wb.EncryptFormat.Peek()
	enablePwd := strings.HasPrefix(fmtKey, "zip") && wb.EncryptEnablePwd.Peek()
	pwd := wb.EncryptPassword.Peek()
	if enablePwd && len(pwd) < 4 {
		wb.ToastMgr.Push("Password Too Short", "AES-256 password must be at least 4 characters", feedback.ToneWarning)
		return
	}
	inPlace := wb.EncryptInPlace.Peek()
	splitBytes := parseSplitVolumeBytes(wb.EncryptSplitSize.Peek())
	if splitBytes > 0 {
		inPlace = false
	}

	var lvl int
	switch wb.EncryptSpeed.Peek() {
	case "fast":
		lvl = 2
	case "ultra":
		lvl = 9
	default:
		lvl = 5
	}
	var formatID, codecID, outExt string
	switch fmtKey {
	case "zip.zst":
		formatID, codecID, outExt = "zip", "zstd", ".zip"
	case "tar.zst":
		formatID, codecID, outExt = "tar", "zstd", ".tar.zst"
	case "tar.xz":
		formatID, codecID, outExt = "tar", "xz", ".tar.xz"
	case "tar.gz":
		formatID, codecID, outExt = "tar", "gzip", ".tar.gz"
	default:
		formatID, codecID, outExt = "zip", "deflate", ".zip"
	}

	wOpts := vfs.WriteOptions{
		CodecID:    codecID,
		Level:      lvl,
		SplitBytes: splitBytes,
	}
	if enablePwd {
		wOpts.Encryption = vfs.EncryptAES256
		wOpts.Password = []byte(pwd)
	}

	wb.EncryptPassword.Set("")
	wb.EncryptModal.Set(false)

	if inPlace {
		prevDir := wb.CurrentDir.Peek()
		ctx, seq := wb.beginLoadOperation("Encrypting Archive (AES-256)", "Re-compressing & encrypting entries...")
		run := func() {
			_, err := wb.Session.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
				InPlace:   true,
				FormatID:  formatID,
				WriteOpts: wOpts,
			}, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
				wb.updateLoadProgress(seq, p)
			})
			if !wb.finishLoadOperation(seq) {
				return
			}
			wb.postUI(func() {
				if err != nil {
					wb.ToastMgr.Push("Encryption Failed", err.Error(), feedback.ToneDanger)
					return
				}
				wb.afterLayerChangedKeepHistory(prevDir)
				msg := "Updated archive encryption settings in-place"
				if enablePwd {
					msg = "Protected archive with WinZip AE-2 AES-256 encryption"
				}
				wb.ToastMgr.Push("Archive Updated", msg, feedback.ToneSuccess)
			})
		}
		if wb.MainWin == nil {
			run()
		} else {
			go run()
		}
		return
	}

	if wb.PickSaveArchive == nil {
		return
	}
	meta, _, _, ok := wb.Session.ActiveLayerMeta()
	if !ok {
		return
	}
	stem := security.StripArchiveExtensions(meta.Name)
	if enablePwd {
		stem += "-encrypted"
	} else {
		stem += "-converted"
	}
	baseDir := wb.LastDir
	if meta.DiskPath != "" {
		baseDir = filepath.Dir(meta.DiskPath)
	}
	defaultOut := filepath.Join(baseDir, stem+outExt)

	go func() {
		chosenOut, err := wb.PickSaveArchive(defaultOut)
		if err != nil || strings.TrimSpace(chosenOut) == "" {
			return
		}
		wb.LastDir = filepath.Dir(chosenOut)
		ctx, seq := wb.beginLoadOperation("Converting -> "+filepath.Base(chosenOut), "Streaming & compressing archive...")
		res, cErr := wb.Session.ConvertOrEncryptActive(ctx, engine.ConvertArchiveJob{
			OutputPath: chosenOut,
			InPlace:    false,
			FormatID:   formatID,
			WriteOpts:  wOpts,
		}, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if cErr != nil {
				wb.ToastMgr.Push("Convert / Encrypt Failed", cErr.Error(), feedback.ToneDanger)
				return
			}
			wb.ToastMgr.Push(
				"Archive Saved",
				fmt.Sprintf("Wrote %d entries -> %s (%d volume(s))", res.EntriesCount, filepath.Base(chosenOut), max(len(res.OutputFiles), 1)),
				feedback.ToneSuccess,
			)
		})
	}()
}

// TriggerTestIntegrity verifies CRC-32 and stream decompression integrity across all or selected entries.
func (wb *Workbench) TriggerTestIntegrity(targets []vfs.EntryID) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push("No Archive Mounted", "Open an archive first", feedback.ToneWarning)
		return
	}
	ctx, seq := wb.beginLoadOperation("Testing Archive Integrity", "Verifying multi-core stream decompression & CRC-32...")
	run := func() {
		res, err := wb.Session.TestActiveIntegrity(ctx, targets, func(done, total int, bytesVerified int64) {
			pct := float32(done) / float32(max(total, 1)) * 96.0
			wb.updateLoadProgress(seq, engine.LoadProgress{
				Stage:        fmt.Sprintf("Testing CRC-32 & stream integrity (%d / %d files)...", done, total),
				Percent:      pct,
				BytesRead:    bytesVerified,
				EntriesFound: done,
			})
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					wb.ToastMgr.Push("Integrity Test Aborted", err.Error(), feedback.ToneDanger)
				}
				return
			}
			if len(res.FailedEntries) > 0 {
				wb.ToastMgr.Push(
					"Integrity Errors Detected!",
					fmt.Sprintf("%d corrupted file(s): %s", len(res.FailedEntries), res.FailedEntries[0]),
					feedback.ToneDanger,
				)
				wb.StatusText.Set(fmt.Sprintf("Integrity test FAILED: %d error(s) across %d files", len(res.FailedEntries), res.TestedFiles))
				return
			}
			msg := fmt.Sprintf("All %d files (%s, %d CRC-32s) verified OK in %s",
				res.TestedFiles, explorer.FormatSize(res.VerifiedBytes), res.CRCChecked, res.Elapsed.Round(time.Millisecond))
			wb.ToastMgr.Push("Archive Integrity OK", msg, feedback.ToneSuccess)
			wb.StatusText.Set("Integrity OK — " + msg)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// OpenArchiveInfoModal computes physical archive properties + SHA-256 off-thread and opens the properties/comment modal.
func (wb *Workbench) OpenArchiveInfoModal() {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push("No Archive Mounted", "Open an archive first", feedback.ToneWarning)
		return
	}
	run := func() {
		info, ok := wb.Session.InspectPhysicalInfo(true)
		if !ok {
			return
		}
		wb.postUI(func() {
			wb.InfoData.Set(info)
			wb.InfoCommentInput.Set(info.Comment)
			wb.InfoModal.Set(true)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// SaveArchiveComment updates the archive comment on disk atomically.
func (wb *Workbench) SaveArchiveComment() {
	comment := wb.InfoCommentInput.Peek()
	wb.InfoModal.Set(false)
	prevDir := wb.CurrentDir.Peek()
	ctx, seq := wb.beginLoadOperation("Saving Archive Comment", "Rewriting ZIP central directory comment...")

	run := func() {
		err := wb.Session.SetActiveComment(ctx, comment, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				wb.ToastMgr.Push("Save Comment Failed", err.Error(), feedback.ToneDanger)
				return
			}
			wb.afterLayerChangedKeepHistory(prevDir)
			wb.ToastMgr.Push("Comment Saved", "Updated archive comment", feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// --- Scoped Security Audit & YAML Rule CRUD Methods ---

// TriggerAuditScope switches to (or focuses) the Audit panel scoped to scopePath ("" = entire archive,
// or a specific file / folder path) and optionally starts the multi-core deep stream scan immediately.
func (wb *Workbench) TriggerAuditScope(scopePath string, runDeepNow bool) {
	clean := strings.Trim(strings.ReplaceAll(strings.TrimSpace(scopePath), "\\", "/"), "/")
	wb.AuditScope.Set(clean)
	wb.AuditTab.Set("findings")
	if !wb.IsPaneVisible(PaneAudit) {
		wb.ApplyWorkspacePreset(ViewAudit)
	}
	if runDeepNow {
		wb.AuditTab.Set("streams")
		wb.startScopedSecurityAuditAsync(clean)
	}
}

// OpenNewRuleModal opens the Visual YAML Rule Builder initialized for creating a new custom rule.
func (wb *Workbench) OpenNewRuleModal() {
	wb.RuleEditorIsNew.Set(true)
	wb.RuleEditID.Set(wb.Session.RuleEngine().NextCustomRuleID())
	wb.RuleEditName.Set("")
	wb.RuleEditCategory.Set("custom")
	wb.RuleEditSeverity.Set(string(security.RiskBlocked))
	wb.RuleEditCondition.Set("any")
	wb.RuleEditDesc.Set("")
	wb.RuleEditEnabled.Set(true)
	wb.RuleEditCaseInsensitive.Set(true)
	wb.RuleEditExts.Set("")
	wb.RuleEditTargetExts.Set("")
	wb.RuleEditPathContains.Set("")
	wb.RuleEditPathRegex.Set("")
	wb.RuleEditWords.Set("")
	wb.RuleEditContentRegex.Set("")
	wb.RuleEditHexMagic.Set("")
	wb.RuleEditMinEntropy.Set("")
	wb.RuleEditorModal.Set(true)
}

// OpenEditRuleModal opens the Visual YAML Rule Builder populated from an existing rule (or cloned with a fresh ID).
func (wb *Workbench) OpenEditRuleModal(ruleID string, clone bool) {
	r, ok := wb.Session.RuleEngine().GetRule(ruleID)
	if !ok {
		return
	}
	spec := r.ToEditableSpec()
	wb.RuleEditorIsNew.Set(clone)
	if clone {
		wb.RuleEditID.Set(wb.Session.RuleEngine().NextCustomRuleID())
		wb.RuleEditName.Set(spec.Name + " (Copy)")
	} else {
		wb.RuleEditID.Set(spec.ID)
		wb.RuleEditName.Set(spec.Name)
	}
	wb.RuleEditCategory.Set(spec.Category)
	wb.RuleEditSeverity.Set(string(spec.Severity))
	cond := "any"
	if spec.RequireAll {
		cond = "all"
	}
	wb.RuleEditCondition.Set(cond)
	wb.RuleEditDesc.Set(spec.Description)
	wb.RuleEditEnabled.Set(spec.Enabled)
	wb.RuleEditCaseInsensitive.Set(spec.CaseInsensitive)
	wb.RuleEditExts.Set(strings.Join(spec.Extensions, ", "))
	wb.RuleEditTargetExts.Set(strings.Join(spec.TargetExtensions, ", "))
	wb.RuleEditPathContains.Set(strings.Join(spec.PathContains, ", "))
	wb.RuleEditPathRegex.Set(spec.PathRegex)
	wb.RuleEditWords.Set(strings.Join(spec.Words, ", "))
	wb.RuleEditContentRegex.Set(strings.Join(spec.ContentRegex, ", "))
	wb.RuleEditHexMagic.Set(strings.Join(spec.HexMagic, ", "))
	if spec.MinEntropy > 0 {
		wb.RuleEditMinEntropy.Set(fmt.Sprintf("%.2f", spec.MinEntropy))
	} else {
		wb.RuleEditMinEntropy.Set("")
	}
	wb.RuleEditorModal.Set(true)
}

// SaveRuleEditorModal compiles the form into a YAML detection rule, upserts it, and rescans metadata off-thread.
func (wb *Workbench) SaveRuleEditorModal() {
	sev := security.RiskWarning
	if wb.RuleEditSeverity.Peek() == string(security.RiskBlocked) {
		sev = security.RiskBlocked
	}
	var cRegex []string
	if cr := strings.TrimSpace(wb.RuleEditContentRegex.Peek()); cr != "" {
		cRegex = []string{cr}
	}
	spec := security.EditableRuleSpec{
		ID:               wb.RuleEditID.Peek(),
		Name:             wb.RuleEditName.Peek(),
		Category:         wb.RuleEditCategory.Peek(),
		Severity:         sev,
		Description:      wb.RuleEditDesc.Peek(),
		Enabled:          wb.RuleEditEnabled.Peek(),
		CaseInsensitive:  wb.RuleEditCaseInsensitive.Peek(),
		RequireAll:       wb.RuleEditCondition.Peek() == "all",
		Extensions:       splitCommaList(wb.RuleEditExts.Peek()),
		TargetExtensions: splitCommaList(wb.RuleEditTargetExts.Peek()),
		PathContains:     splitCommaList(wb.RuleEditPathContains.Peek()),
		PathRegex:        wb.RuleEditPathRegex.Peek(),
		Words:            splitCommaList(wb.RuleEditWords.Peek()),
		ContentRegex:     cRegex,
		HexMagic:         splitCommaList(wb.RuleEditHexMagic.Peek()),
		MinEntropy:       parseOptionalFloat(wb.RuleEditMinEntropy.Peek()),
	}

	compiled, err := wb.Session.RuleEngine().UpsertRule(spec)
	if err != nil {
		wb.ToastMgr.Push("Rule Validation Failed", err.Error(), feedback.ToneDanger)
		return
	}
	wb.RuleEditorModal.Set(false)
	wb.rescanMetadataRulesAsync(fmt.Sprintf("Saved rule %s (%s)", compiled.ID, compiled.Name))
}

// DeleteRuleByID removes ruleID from the YAML RuleEngine and triggers an asynchronous metadata rescan.
func (wb *Workbench) DeleteRuleByID(ruleID string) {
	if !wb.Session.RuleEngine().DeleteRule(ruleID) {
		return
	}
	wb.rescanMetadataRulesAsync("Deleted rule " + ruleID)
}

func (wb *Workbench) rescanMetadataRulesAsync(toastTitle string) {
	wb.RulesEpoch.Update(func(v uint64) uint64 { return v + 1 })
	run := func() {
		rep := wb.Session.RescanMetadataRules()
		wb.postUI(func() {
			wb.RulesEpoch.Update(func(v uint64) uint64 { return v + 1 })
			wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
			if toastTitle != "" {
				wb.ToastMgr.Push(toastTitle, fmt.Sprintf("Active archive posture: %s", rep.Level), feedback.ToneSuccess)
			}
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// TriggerExportYAMLRules exports all active YAML rules to a user-chosen .yaml file via native Save dialog.
func (wb *Workbench) TriggerExportYAMLRules() {
	if wb.PickSaveYAMLFile == nil {
		return
	}
	defaultOut := filepath.Join(wb.LastDir, "packvector-security-rules.yaml")
	go func() {
		chosen, err := wb.PickSaveYAMLFile(defaultOut)
		if err != nil || strings.TrimSpace(chosen) == "" {
			return
		}
		if sErr := wb.Session.RuleEngine().SaveYAMLFile(chosen); sErr != nil {
			wb.postUI(func() {
				wb.ToastMgr.Push("YAML Export Failed", sErr.Error(), feedback.ToneDanger)
			})
			return
		}
		wb.postUI(func() {
			wb.ToastMgr.Push("YAML Rules Exported", "Saved rule pack to "+filepath.Base(chosen), feedback.ToneSuccess)
		})
	}()
}

// RefreshCharsetPreviewAsync computes the 16-line filename encoding preview off the UI thread.
func (wb *Workbench) RefreshCharsetPreviewAsync() {
	targetEnc := wb.CharsetChoice.Peek()
	wb.charsetMu.Lock()
	wb.charsetSeq++
	seq := wb.charsetSeq
	wb.charsetMu.Unlock()

	run := func() {
		b, a, r, ok := wb.Session.PreviewCharsetDiff(targetEnc, 16)
		if !ok {
			return
		}
		wb.postUI(func() {
			wb.charsetMu.Lock()
			cur := wb.charsetSeq == seq
			wb.charsetMu.Unlock()
			if !cur {
				return
			}
			wb.CharsetDiffBefore.Set(b)
			wb.CharsetDiffAfter.Set(a)
			wb.CharsetDiffResolved.Set(r)
		})
	}
	if wb.MainWin == nil {
		run()
	} else {
		go run()
	}
}

// HandleDroppedPaths routes files or directories dropped anywhere on the window off the UI thread.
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

// InteractivePasswordProvider returns a PasswordProvider that prompts the user on demand.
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
	wb.afterLayerChangedKeepHistory("")
	wb.resetNavHistory(wb.activeStackDepth(), "")
}

func (wb *Workbench) afterLayerChangedKeepHistory(restoreDir string) {
	cleanRestore := strings.Trim(restoreDir, "/")
	wb.CurrentDir.Set(cleanRestore)
	// Critical performance invariant: NEVER auto-expand all subdirectories on mount!
	wb.ExpandedDirs.Set(map[string]bool{"": true})
	if cleanRestore != "" {
		wb.ExpandAncestorsOf(cleanRestore)
	}
	wb.FilterQuery.Set("")
	wb.SelectedRow.Set("")
	wb.SelectedRows.Set(map[string]bool{})
	wb.FocusedID.Set(-1)
	wb.AuditScope.Set("")
	wb.HashRows.Set(nil)
	wb.AuditProgressPct.Set(0)
	wb.AuditProgressText.Set("")
	wb.cancelActivePreview()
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
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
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
	wb.NavigateToDir(parent)
	wb.SelectedRow.Set(fmt.Sprintf("id:%d", e.ID))
	wb.OpenPreviewForEntry(e.ID, false)
}

func (wb *Workbench) cancelActivePreview() {
	wb.previewMu.Lock()
	wb.previewSeq++
	if wb.previewCancel != nil {
		wb.previewCancel()
		wb.previewCancel = nil
	}
	wb.previewMu.Unlock()
}

func (wb *Workbench) loadFocusedPreviewIfNeeded() {
	id := wb.FocusedID.Peek()
	if id >= 0 {
		wb.LoadPreviewAsync(vfs.EntryID(id))
	}
}

// OpenPreviewForEntry opens the Preview Inspector (floating or docked per preference)
// and streams entry id once without triggering a duplicate background load.
func (wb *Workbench) OpenPreviewForEntry(id vfs.EntryID, forceHex bool) {
	wb.FocusedID.Set(int(id))
	wb.ensurePreviewVisibleWithoutLoad()
	wb.loadPreview(id, forceHex, wb.MainWin != nil)
}

// LoadPreviewSync loads up to 64 KiB of entry id synchronously (useful for deterministic screenshot tests).
func (wb *Workbench) LoadPreviewSync(id vfs.EntryID) {
	wb.loadPreview(id, false, false)
}

// LoadPreviewAsync streams up to 64 KiB of entry id on a background goroutine with cancellation and loading feedback.
func (wb *Workbench) LoadPreviewAsync(id vfs.EntryID) {
	wb.loadPreview(id, false, wb.MainWin != nil)
}

// LoadPreviewHexAsync streams up to 64 KiB of entry id in raw 16-byte HexView mode off the UI thread.
func (wb *Workbench) LoadPreviewHexAsync(id vfs.EntryID) {
	wb.loadPreview(id, true, wb.MainWin != nil)
}

// LoadPreviewForceAsync forces the asynchronous background worker + postUI delivery path (used by regression tests).
func (wb *Workbench) LoadPreviewForceAsync(id vfs.EntryID, forceHex bool) <-chan struct{} {
	return wb.loadPreview(id, forceHex, true)
}

func (wb *Workbench) loadPreview(id vfs.EntryID, forceHex bool, async bool) <-chan struct{} {
	wb.FocusedID.Set(int(id))

	wb.previewMu.Lock()
	if wb.previewCancel != nil {
		wb.previewCancel()
		wb.previewCancel = nil
	}
	wb.previewSeq++
	seq := wb.previewSeq
	pCtx, cancel := context.WithCancel(context.Background())
	wb.previewCancel = cancel
	wb.previewMu.Unlock()

	doneCh := make(chan struct{})
	if !async {
		data, entry, isBin, err := wb.Session.ReadEntryPreview(pCtx, id)
		cancel()
		wb.previewMu.Lock()
		if wb.previewSeq == seq {
			wb.previewCancel = nil
		}
		wb.previewMu.Unlock()
		wb.PreviewLoading.Set(false)
		wb.applyPreviewResult(id, data, entry, isBin, forceHex, err)
		close(doneCh)
		return doneCh
	}

	if e, ok := wb.Session.EntryAt(id); ok {
		wb.PreviewTitle.Set("Loading " + e.Path + " ...")
	}
	wb.PreviewLoading.Set(true)

	go func() {
		defer close(doneCh)
		data, entry, isBin, err := wb.Session.ReadEntryPreview(pCtx, id)
		canceled := pCtx.Err() != nil
		cancel()
		if canceled {
			return
		}
		// Never check pCtx.Err() inside postUI after cancel() has already released the context;
		// sequence matching guarantees freshness without dropping completed previews!
		wb.postUI(func() {
			wb.previewMu.Lock()
			stale := wb.previewSeq != seq
			if !stale {
				wb.previewCancel = nil
			}
			wb.previewMu.Unlock()
			if stale || wb.FocusedID.Peek() != int(id) {
				return
			}
			wb.PreviewLoading.Set(false)
			wb.applyPreviewResult(id, data, entry, isBin, forceHex, err)
		})
	}()
	return doneCh
}

func capPreviewTextForInstantUI(data []byte) string {
	if len(data) <= maxTextPreviewRenderBytes {
		return string(data)
	}
	cut := maxTextPreviewRenderBytes
	for cut > 0 && !utf8.RuneStart(data[cut]) {
		cut--
	}
	return string(data[:cut]) + "\n\n--- [Preview truncated at 24 KB to keep UI & Float/Restore instant; switch to Hex or Extract for full file] ---"
}

func (wb *Workbench) applyPreviewResult(id vfs.EntryID, data []byte, entry vfs.Entry, isBin bool, forceHex bool, err error) {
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

	if forceHex {
		wb.HexState.SetData(data)
		wb.PreviewKind.Set(PreviewHex)
		return
	}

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
		wb.PreviewText.Set(capPreviewTextForInstantUI(data))
		wb.PreviewKind.Set(PreviewMarkdown)
	case ext == ".json":
		if len(data) > maxTextPreviewRenderBytes {
			wb.PreviewLang.Set("js")
			wb.PreviewText.Set(capPreviewTextForInstantUI(data))
			wb.PreviewKind.Set(PreviewCode)
		} else {
			wb.PreviewText.Set(string(data))
			wb.PreviewKind.Set(PreviewJSON)
		}
	default:
		wb.PreviewLang.Set(detectCodeLanguage(ext))
		wb.PreviewText.Set(capPreviewTextForInstantUI(data))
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

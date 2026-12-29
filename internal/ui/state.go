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
	"github.com/egoist/mygo/ui/editor"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/code"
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
	"github.com/scriptk1d/packvector/internal/i18n"
	"github.com/scriptk1d/packvector/internal/platform"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

const (
	ViewBrowser   = "browser"
	ViewStructure = "structure"
	ViewAudit     = "audit"
	ViewSettings  = "settings"

	maxTextPreviewRenderBytes = 64 << 10
	maxEditableEntryBytes     = 4 << 20
	maxImagePreviewBytes      = 32 << 20
	ParentNavRowKey           = "nav:parent"
)

// PreviewKind selects which zero-temp-file inspector renders inside the preview panel.
type PreviewKind string

const (
	PreviewEmpty    PreviewKind = "empty"
	PreviewCode     PreviewKind = "code"
	PreviewMarkdown PreviewKind = "markdown"
	PreviewJSON     PreviewKind = "json"
	PreviewEdit     PreviewKind = "edit"
	PreviewHex      PreviewKind = "hex"
	PreviewImage    PreviewKind = "image"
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
	viewID     string
	layerDepth int
	dir        string
}

type hexEditSnapshot struct {
	data      []byte
	cursor    int
	selectEnd int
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
	Language           *ui.Signal[string]
	ToolbarTier        *ui.Signal[string]
	ArchiveEpoch       *ui.Signal[uint64]
	RulesEpoch         *ui.Signal[uint64]
	NavEpoch           *ui.Signal[uint64]
	WinMaximized       *ui.Signal[bool]
	PreviewPreferFloat *ui.Signal[bool]

	// Responsive toolbar width tier tracking (updated cleanly via UICtx.Post from Draw)
	toolbarTierMu   sync.Mutex
	lastToolbarTier string

	// 3-second toast auto-dismiss timer tracking
	ToastTTL       time.Duration
	toastTimerMu   sync.Mutex
	toastScheduled map[string]*time.Timer
	toastClosed    bool

	// Multi-tab archive sessions, Dual-Pane workspace, and Grid thumbnail cache
	tabsMu            sync.Mutex
	tabList           []*workspaceTabState
	activeTabIdx      int
	nextTabSeq        int
	TabInfos          *ui.Signal[[]TabInfo]
	ActiveTabIndex    *ui.Signal[int]
	DualPaneEnabled   *ui.Signal[bool]
	DualSplitPct      *ui.Signal[float32]
	SecondaryTabIndex *ui.Signal[int]
	SecondaryDir      *ui.Signal[string]
	SecondaryFilter   *ui.Signal[string]
	BrowserViewMode   *ui.Signal[string]
	ThumbEpoch        *ui.Signal[uint64]
	thumbMu           sync.Mutex
	thumbCache        map[string]thumbCacheEntry

	// System file manager context-menu integration status
	IntegrationStatus *ui.Signal[platform.IntegrationReport]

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
	ColHidden     *ui.Signal[map[string]bool]
	FocusedID     *ui.Signal[int]
	CharsetChoice *ui.Signal[string]

	// Zero-temp-file inline/floating preview signals
	PreviewLoading        *ui.Signal[bool]
	PreviewKind           *ui.Signal[PreviewKind]
	PreviewTitle          *ui.Signal[string]
	PreviewLang           *ui.Signal[string]
	PreviewText           *ui.Signal[string]
	PreviewImageSrc       *ui.Signal[ui.ImageSource]
	PreviewImageInfo      *ui.Signal[string]
	PreviewSearchQuery    *ui.Signal[string]
	PreviewSearchMatchIdx *ui.Signal[int]
	PreviewJSONFilter     *ui.Signal[string]
	PreviewImageBackdrop  *ui.Signal[string]
	PreviewShowDetails    *ui.Signal[bool]
	PreviewEditText       *ui.Signal[string]
	PreviewEditOrig       *ui.Signal[string]
	PreviewEditWrap       *ui.Signal[bool]
	PreviewHexEditMode    *ui.Signal[bool]
	PreviewHexDirty       *ui.Signal[map[int]bool]
	PreviewHexNibble      *ui.Signal[int]
	previewHexOrig        []byte
	hexUndoStack          []hexEditSnapshot
	hexRedoStack          []hexEditSnapshot
	activeEditorState     *code.EditorState
	previewMu             sync.Mutex
	previewCancel         context.CancelFunc
	previewSeq            uint64
	previewLastID         int

	// Non-blocking archive loading / mutation progress bar signals
	LoadingActive    *ui.Signal[bool]
	LoadingTitle     *ui.Signal[string]
	LoadingStage     *ui.Signal[string]
	LoadingPercent   *ui.Signal[float32]
	LoadingDetail    *ui.Signal[string]
	loadMu           sync.Mutex
	loadCancel       context.CancelFunc
	loadSeq          uint64
	initialPending   string
	initialPackPaths []string
	initialExtractTo string
	initialOnce      sync.Once

	// Visual live extract / compress progress bar & throughput speed HUD signals
	TransferActive     *ui.Signal[bool]
	TransferMinimized  *ui.Signal[bool]
	TransferMode       *ui.Signal[string] // "extract" or "pack"
	TransferTitle      *ui.Signal[string]
	TransferSubtitle   *ui.Signal[string]
	TransferPercent    *ui.Signal[float32]
	TransferBytesDone  *ui.Signal[int64]
	TransferBytesTotal *ui.Signal[int64]
	TransferFilesDone  *ui.Signal[int64]
	TransferFilesTotal *ui.Signal[int64]
	TransferSpeedMB    *ui.Signal[float64]
	TransferPeakMB     *ui.Signal[float64]
	TransferETAText    *ui.Signal[string]
	transferMu         sync.Mutex
	transferCancel     context.CancelFunc
	transferSeq        uint64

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
	EncryptSolid     *ui.Signal[bool]
	EncryptEnablePwd *ui.Signal[bool]
	EncryptHeaders   *ui.Signal[bool]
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

	// Global recursive archive search modal (Ctrl+F) signals
	SearchModal       *ui.Signal[bool]
	SearchQuery       *ui.Signal[string]
	SearchScope       *ui.Signal[string]
	SearchRegex       *ui.Signal[bool]
	SearchEncrypted   *ui.Signal[bool]
	SearchNested      *ui.Signal[bool]
	SearchSelectedKey *ui.Signal[string]

	// In-memory Archive Diff modal (Ctrl+D) signals
	DiffModal        *ui.Signal[bool]
	DiffLoading      *ui.Signal[bool]
	DiffError        *ui.Signal[string]
	DiffReport       *ui.Signal[engine.ArchiveDiffReport]
	DiffFilter       *ui.Signal[string]
	DiffSearch       *ui.Signal[string]
	DiffSelectedPath *ui.Signal[string]
	DiffLineLoading  *ui.Signal[bool]
	DiffLines        *ui.Signal[[]engine.UnifiedDiffLine]
	DiffLineNote     *ui.Signal[string]
	diffMu           sync.Mutex
	diffSessionB     *engine.Session
	diffSeq          uint64

	// SIMD Reed-Solomon Recovery Record (.pvrec) modal signals
	RecoveryModal      *ui.Signal[bool]
	RecoveryRedundancy *ui.Signal[string]
	RecoveryBusy       *ui.Signal[bool]
	RecoveryStatus     *ui.Signal[string]
	RecoverySummary    *ui.Signal[string]
	RecoveryCanRepair  *ui.Signal[bool]

	// Built-in Benchmark & SIMD Diagnostics modal signals
	BenchModal   *ui.Signal[bool]
	BenchRunning *ui.Signal[bool]
	BenchRows    *ui.Signal[[]BenchRow]

	// About & Online Updater modal signals
	AboutModal *ui.Signal[bool]
	Updater    *UpdaterUIState

	// Storage view sub-tab & Duplicate File Analyzer signals
	StorageSubTab *ui.Signal[string]
	DedupRunning  *ui.Signal[bool]
	DedupEpoch    *ui.Signal[uint64]
	DedupReport   *ui.Signal[engine.DedupReport]

	// Zero-path-input Pack workflow signals
	PackModal           *ui.Signal[bool]
	PackSources         *ui.Signal[[]PackSourceItem]
	PackPreset          *ui.Signal[string]
	PackSpeed           *ui.Signal[string]
	PackSolid           *ui.Signal[bool]
	PackEncryptAES      *ui.Signal[bool]
	PackEncryptHeaders  *ui.Signal[bool]
	PackPassword        *ui.Signal[string]
	PackPasswordConfirm *ui.Signal[string]
	PackSplitSize       *ui.Signal[string]
	PackComment         *ui.Signal[string]
	PackCreateRecovery  *ui.Signal[bool]

	// SmartRoot preference & on-demand delayed Password Unlock signals
	ExtractSmartRoot *ui.Signal[bool]
	PasswordModal    *ui.Signal[bool]
	PasswordTarget   *ui.Signal[string]
	PasswordHint     *ui.Signal[string]
	PasswordInput    *ui.Signal[string]
	pwdMu            sync.Mutex
	pwdWaitCh        chan passwordReply

	// Persistent Settings panel signals
	lastClipboardText       string
	SettingsPath            string
	SettingDefaultPreview   *ui.Signal[string]
	SettingShowParentRow    *ui.Signal[bool]
	SettingConfirmDelete    *ui.Signal[bool]
	SettingConflictPolicy   *ui.Signal[string]
	SettingWorkerThreads    *ui.Signal[string]
	SettingBombRatio        *ui.Signal[string]
	SettingDefaultFormat    *ui.Signal[string]
	SettingDefaultSpeed     *ui.Signal[string]
	SettingDefaultSplit     *ui.Signal[string]
	SettingDefaultCharset   *ui.Signal[string]
	SettingAutoScanYAML     *ui.Signal[bool]
	SettingStrictThreats    *ui.Signal[bool]
	SettingDeepAuditLimit   *ui.Signal[string]
	SettingUpdateChannel    *ui.Signal[string]
	SettingAutoCheckUpdates *ui.Signal[bool]

	// Commercial parity modals, password book, recent history, extraction & content search
	BatchModal             *ui.Signal[bool]
	BatchArchivePaths      *ui.Signal[[]string]
	EntryPropModal         *ui.Signal[bool]
	EntryPropData          *ui.Signal[EntryPropertiesData]
	entryPropMu            sync.Mutex
	entryPropCancel        context.CancelFunc
	entryPropSeq           uint64
	PwdBookModal           *ui.Signal[bool]
	PasswordBook           *ui.Signal[[]PasswordBookEntry]
	PasswordBookPath       string
	PwdBookLabelInput      *ui.Signal[string]
	PwdBookPwdInput        *ui.Signal[string]
	PwdBookAutoTryInput    *ui.Signal[bool]
	RecentArchives         *ui.Signal[[]RecentArchiveItem]
	CustomRulesPath        string
	ExtractModal           *ui.Signal[bool]
	ExtractDestDir         *ui.Signal[string]
	ExtractPolicy          *ui.Signal[string]
	ExtractPathMode        *ui.Signal[string]
	ExtractStripText       *ui.Signal[string]
	ExtractKeepBroken      *ui.Signal[bool]
	ExtractDeleteSource    *ui.Signal[bool]
	extractExplicitKeys    []string
	ConflictModal          *ui.Signal[bool]
	ConflictPromptPath     *ui.Signal[string]
	ConflictApplyAll       *ui.Signal[bool]
	conflictMu             sync.Mutex
	conflictRespCh         chan conflictPromptReply
	SearchContentMode      *ui.Signal[bool]
	SearchContentCase      *ui.Signal[bool]
	SearchContentRegex     *ui.Signal[bool]
	SearchContentResults   *ui.Signal[engine.SearchContentResult]
	EncryptPasswordConfirm *ui.Signal[string]
	PreviewImageActual     *ui.Signal[bool]
	PackCreateSFX          *ui.Signal[bool]
	PackSFXTarget          *ui.Signal[string]
	PackSFXBanner          *ui.Signal[string]
	RecoveryUsePAR2        *ui.Signal[bool]
	SalvageModal           *ui.Signal[bool]
	SalvagePath            *ui.Signal[string]
	SalvageBusy            *ui.Signal[bool]
	SalvageStatus          *ui.Signal[string]
	SalvageEntries         *ui.Signal[[]vfs.Entry]
	SalvageSelected        *ui.Signal[map[vfs.EntryID]bool]
	salvageMu              sync.Mutex
	salvageCancel          context.CancelFunc
	recoveryMu             sync.Mutex
	recoveryCancel         context.CancelFunc

	// Status bar & telemetry signals
	DrawerOpen   *ui.Signal[bool]
	StatusText   *ui.Signal[string]
	ThroughputMB *ui.Signal[float64]
	RateHistory  *ui.Signal[[]float64]
	lastDirMu    sync.Mutex
	LastDir      string
	dragMu       sync.Mutex
	dragTempDirs []string

	// Pluggable native OS dialog hooks (default to mygo.Dialog; overridable in headless tests)
	PickOpenArchive      func() (string, error)
	PickExtractDir       func(defaultDir string) (string, error)
	PickPackFiles        func() ([]string, error)
	PickPackFolder       func() (string, error)
	PickSaveArchive      func(defaultPath string) (string, error)
	PickYAMLFile         func() (string, error)
	PickSaveYAMLFile     func(defaultPath string) (string, error)
	PickExportSHA256Path func(defaultPath string) (string, error)
}

var archiveDialogFilters = []mygo.FileFilter{
	{
		Name: "Archives, Split Volumes & SFX",
		Extensions: []string{
			"zip", "tar", "zst", "tzst", "gz", "tgz", "xz", "txz", "bz2", "tbz2",
			"lz4", "br", "s2", "sz", "7z", "rar", "deb", "udeb", "ipk", "rpm",
			"cpio", "ar", "a", "jar", "whl", "apk", "ipa", "xpi", "nupkg",
			"iso", "squashfs", "sqfs", "sfs", "appimage", "cab", "xar", "pkg", "img", "simg", "vhd", "qcow2", "dmg", "fat", "vfat", "ima", "exfat", "ntfs", "ext4", "ext3", "ext2", "erofs", "msi", "msp", "doc", "xls", "ppt", "msg", "z",
			"001", "z01", "exe", "sfx",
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
			{ID: "global_search", Label: "Find in Archive", Description: "Search entries recursively across all folders", DefaultBinding: "Ctrl+F"},
			{ID: "compare_archives", Label: "Compare With Archive", Description: "Compare active archive with another archive in memory", DefaultBinding: "Ctrl+D"},
			{ID: "open_archive", Label: "Open Archive", Description: "Choose an archive via native file picker", DefaultBinding: "Ctrl+O"},
			{ID: "close_archive", Label: "Close Archive", Description: "Close the currently open archive and free handles", DefaultBinding: "Ctrl+W"},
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
		Language:           ui.NewSignal(defCfg.Language),
		ToolbarTier:        ui.NewSignal("wide"),
		lastToolbarTier:    "wide",
		ArchiveEpoch:       ui.NewSignal[uint64](1),
		RulesEpoch:         ui.NewSignal[uint64](1),
		NavEpoch:           ui.NewSignal[uint64](1),
		WinMaximized:       ui.NewSignal(false),
		PreviewPreferFloat: ui.NewSignal(false),

		ToastTTL:          3 * time.Second,
		toastScheduled:    make(map[string]*time.Timer),
		TabInfos:          ui.NewSignalFunc([]TabInfo(nil), nil),
		ActiveTabIndex:    ui.NewSignal(0),
		DualPaneEnabled:   ui.NewSignal(false),
		DualSplitPct:      ui.NewSignal[float32](50),
		SecondaryTabIndex: ui.NewSignal(0),
		SecondaryDir:      ui.NewSignal(""),
		SecondaryFilter:   ui.NewSignal(""),
		BrowserViewMode:   ui.NewSignal("list"),
		ThumbEpoch:        ui.NewSignal[uint64](1),
		IntegrationStatus: ui.NewSignalFunc(platform.ContextMenuStatus(), nil),

		navHistory: []navLocation{{viewID: startView, layerDepth: 0, dir: ""}},
		navIndex:   0,

		CurrentDir:    ui.NewSignal(""),
		ExpandedDirs:  ui.NewSignalFunc(map[string]bool{"": true}, nil),
		FilterQuery:   ui.NewSignal(""),
		SortBy:        ui.NewSignal("name"),
		SortDesc:      ui.NewSignal(false),
		SelectedRow:   ui.NewSignal(""),
		SelectedRows:  table.NewSelectedKeys(),
		ColWidths:     table.NewColumnWidths(),
		ColHidden:     ui.NewSignalFunc(map[string]bool{}, nil),
		FocusedID:     ui.NewSignal(-1),
		CharsetChoice: ui.NewSignal(charset.EncodingAuto),

		PreviewLoading:        ui.NewSignal(false),
		PreviewKind:           ui.NewSignal(PreviewEmpty),
		PreviewTitle:          ui.NewSignal("No entry selected"),
		PreviewLang:           ui.NewSignal("text"),
		PreviewText:           ui.NewSignal(""),
		PreviewImageSrc:       ui.NewSignalFunc[ui.ImageSource](nil, nil),
		PreviewImageInfo:      ui.NewSignal(""),
		PreviewSearchQuery:    ui.NewSignal(""),
		PreviewSearchMatchIdx: ui.NewSignal(0),
		PreviewJSONFilter:     ui.NewSignal(""),
		PreviewImageBackdrop:  ui.NewSignal("dark"),
		PreviewShowDetails:    ui.NewSignal(false),
		PreviewEditText:       ui.NewSignal(""),
		PreviewEditOrig:       ui.NewSignal(""),
		PreviewEditWrap:       ui.NewSignal(false),
		PreviewHexEditMode:    ui.NewSignal(false),
		PreviewHexDirty:       ui.NewSignalFunc(map[int]bool{}, nil),
		PreviewHexNibble:      ui.NewSignal(0),
		previewLastID:         -1,

		LoadingActive:  ui.NewSignal(false),
		LoadingTitle:   ui.NewSignal(""),
		LoadingStage:   ui.NewSignal(""),
		LoadingPercent: ui.NewSignal[float32](0),
		LoadingDetail:  ui.NewSignal(""),
		initialPending: strings.TrimSpace(initialArchivePath),

		TransferActive:     ui.NewSignal(false),
		TransferMinimized:  ui.NewSignal(false),
		TransferMode:       ui.NewSignal("extract"),
		TransferTitle:      ui.NewSignal(""),
		TransferSubtitle:   ui.NewSignal(""),
		TransferPercent:    ui.NewSignal[float32](0),
		TransferBytesDone:  ui.NewSignal[int64](0),
		TransferBytesTotal: ui.NewSignal[int64](0),
		TransferFilesDone:  ui.NewSignal[int64](0),
		TransferFilesTotal: ui.NewSignal[int64](0),
		TransferSpeedMB:    ui.NewSignal(0.0),
		TransferPeakMB:     ui.NewSignal(0.0),
		TransferETAText:    ui.NewSignal(""),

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
		EncryptSolid:     ui.NewSignal(true),
		EncryptEnablePwd: ui.NewSignal(true),
		EncryptHeaders:   ui.NewSignal(true),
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

		SearchModal:       ui.NewSignal(false),
		SearchQuery:       ui.NewSignal(""),
		SearchScope:       ui.NewSignal(string(engine.SearchScopeAll)),
		SearchRegex:       ui.NewSignal(false),
		SearchEncrypted:   ui.NewSignal(false),
		SearchNested:      ui.NewSignal(false),
		SearchSelectedKey: ui.NewSignal(""),

		DiffModal:        ui.NewSignal(false),
		DiffLoading:      ui.NewSignal(false),
		DiffError:        ui.NewSignal(""),
		DiffReport:       ui.NewSignalFunc(engine.ArchiveDiffReport{}, nil),
		DiffFilter:       ui.NewSignal("changes"),
		DiffSearch:       ui.NewSignal(""),
		DiffSelectedPath: ui.NewSignal(""),
		DiffLineLoading:  ui.NewSignal(false),
		DiffLines:        ui.NewSignalFunc([]engine.UnifiedDiffLine(nil), nil),
		DiffLineNote:     ui.NewSignal(""),

		RecoveryModal:      ui.NewSignal(false),
		RecoveryRedundancy: ui.NewSignal("10"),
		RecoveryBusy:       ui.NewSignal(false),
		RecoveryStatus:     ui.NewSignal("none"),
		RecoverySummary:    ui.NewSignal(""),
		RecoveryCanRepair:  ui.NewSignal(false),

		BenchModal:   ui.NewSignal(false),
		BenchRunning: ui.NewSignal(false),
		BenchRows:    ui.NewSignalFunc([]BenchRow(nil), nil),

		AboutModal: ui.NewSignal(false),
		Updater:    newUpdaterUIState(),

		StorageSubTab: ui.NewSignal("largest"),
		DedupRunning:  ui.NewSignal(false),
		DedupEpoch:    ui.NewSignal[uint64](0),
		DedupReport:   ui.NewSignalFunc(engine.DedupReport{}, nil),

		PackModal:              ui.NewSignal(false),
		PackSources:            ui.NewSignalFunc([]PackSourceItem(nil), nil),
		PackPreset:             ui.NewSignal(defCfg.DefaultFormat),
		PackSpeed:              ui.NewSignal(defCfg.DefaultSpeed),
		PackSolid:              ui.NewSignal(true),
		PackEncryptAES:         ui.NewSignal(false),
		PackEncryptHeaders:     ui.NewSignal(true),
		PackPassword:           ui.NewSignal(""),
		PackPasswordConfirm:    ui.NewSignal(""),
		PackSplitSize:          ui.NewSignal(defCfg.DefaultSplit),
		PackComment:            ui.NewSignal(""),
		PackCreateRecovery:     ui.NewSignal(false),
		BatchModal:             ui.NewSignal(false),
		BatchArchivePaths:      ui.NewSignalFunc([]string(nil), nil),
		EntryPropModal:         ui.NewSignal(false),
		EntryPropData:          ui.NewSignal(EntryPropertiesData{}),
		PwdBookModal:           ui.NewSignal(false),
		PasswordBook:           ui.NewSignalFunc([]PasswordBookEntry(nil), nil),
		PwdBookLabelInput:      ui.NewSignal(""),
		PwdBookPwdInput:        ui.NewSignal(""),
		PwdBookAutoTryInput:    ui.NewSignal(true),
		RecentArchives:         ui.NewSignalFunc(slices.Clone(defCfg.RecentArchives), nil),
		ExtractModal:           ui.NewSignal(false),
		ExtractDestDir:         ui.NewSignal(""),
		ExtractPolicy:          ui.NewSignal(defCfg.ConflictPolicy),
		ExtractPathMode:        ui.NewSignal("full"),
		ExtractStripText:       ui.NewSignal("0"),
		ExtractKeepBroken:      ui.NewSignal(false),
		ExtractDeleteSource:    ui.NewSignal(false),
		ConflictModal:          ui.NewSignal(false),
		ConflictPromptPath:     ui.NewSignal(""),
		ConflictApplyAll:       ui.NewSignal(false),
		SearchContentMode:      ui.NewSignal(false),
		SearchContentCase:      ui.NewSignal(false),
		SearchContentRegex:     ui.NewSignal(false),
		SearchContentResults:   ui.NewSignalFunc(engine.SearchContentResult{}, nil),
		EncryptPasswordConfirm: ui.NewSignal(""),
		PreviewImageActual:     ui.NewSignal(false),

		ExtractSmartRoot: ui.NewSignal(defCfg.SmartRoot),
		PasswordModal:    ui.NewSignal(false),
		PasswordTarget:   ui.NewSignal(""),
		PasswordHint:     ui.NewSignal(""),
		PasswordInput:    ui.NewSignal(""),

		SettingDefaultPreview:   ui.NewSignal(defCfg.DefaultPreview),
		SettingShowParentRow:    ui.NewSignal(defCfg.ShowParentRow),
		SettingConfirmDelete:    ui.NewSignal(defCfg.ConfirmDelete),
		SettingConflictPolicy:   ui.NewSignal(defCfg.ConflictPolicy),
		SettingWorkerThreads:    ui.NewSignal(strconv.Itoa(defCfg.WorkerThreads)),
		SettingBombRatio:        ui.NewSignal(strconv.Itoa(defCfg.MaxBombRatio)),
		SettingDefaultFormat:    ui.NewSignal(defCfg.DefaultFormat),
		SettingDefaultSpeed:     ui.NewSignal(defCfg.DefaultSpeed),
		SettingDefaultSplit:     ui.NewSignal(defCfg.DefaultSplit),
		SettingDefaultCharset:   ui.NewSignal(defCfg.DefaultCharset),
		SettingAutoScanYAML:     ui.NewSignal(defCfg.AutoScanYAML),
		SettingStrictThreats:    ui.NewSignal(defCfg.StrictThreats),
		SettingDeepAuditLimit:   ui.NewSignal(strconv.Itoa(defCfg.DeepAuditLimit)),
		SettingUpdateChannel:    ui.NewSignal(defCfg.UpdateChannel),
		SettingAutoCheckUpdates: ui.NewSignal(defCfg.AutoCheckUpdates),
		PackCreateSFX:           ui.NewSignal(false),
		PackSFXTarget:           ui.NewSignal("auto"),
		PackSFXBanner:           ui.NewSignal(""),
		RecoveryUsePAR2:         ui.NewSignal(false),
		SalvageModal:            ui.NewSignal(false),
		SalvagePath:             ui.NewSignal(""),
		SalvageBusy:             ui.NewSignal(false),
		SalvageStatus:           ui.NewSignal(""),
		SalvageEntries:          ui.NewSignalFunc([]vfs.Entry(nil), nil),
		SalvageSelected:         ui.NewSignalFunc(map[vfs.EntryID]bool{}, nil),

		DrawerOpen:   ui.NewSignal(false),
		StatusText:   ui.NewSignal(i18n.T(defCfg.Language, "status.ready")),
		ThroughputMB: ui.NewSignal(0.0),
		RateHistory:  ui.NewSignalFunc([]float64{0, 0, 0, 0, 0, 0, 0, 0}, slices.Equal),
	}

	wb.ThemeMgr.SetRadius(theme.RadiusSharp)
	wb.configureFloatingManager()
	wb.installDefaultNativePickers()

	if startView != ViewBrowser {
		wb.ApplyWorkspacePreset(startView)
	}
	if wb.initialPending != "" {
		wb.setLastDir(filepath.Dir(wb.initialPending))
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
		cfgDir := filepath.Dir(diskPath)
		wb.ApplyLoadedSettings(LoadSettingsFromFile(diskPath))
		rulesPath := filepath.Join(cfgDir, "custom-rules.yaml")
		wb.CustomRulesPath = rulesPath
		wb.loadCustomRulesFromDisk(rulesPath)
		pwdPath := filepath.Join(cfgDir, "passwords.json")
		wb.PasswordBookPath = pwdPath
		if wb.PasswordBook != nil {
			wb.PasswordBook.Set(LoadPasswordBookFromFile(pwdPath))
		}
	}
}

// AnyModalOpen reports whether any modal overlay is currently active.
func (wb *Workbench) AnyModalOpen() bool {
	return wb.PackModal.Peek() ||
		wb.ExtractModal.Peek() ||
		wb.ConflictModal.Peek() ||
		wb.BatchModal.Peek() ||
		wb.EntryPropModal.Peek() ||
		wb.PwdBookModal.Peek() ||
		wb.PasswordModal.Peek() ||
		wb.EncryptModal.Peek() ||
		wb.NamePromptModal.Peek() ||
		wb.DeleteConfirmModal.Peek() ||
		wb.InfoModal.Peek() ||
		wb.RuleEditorModal.Peek() ||
		wb.SearchModal.Peek() ||
		wb.DiffModal.Peek() ||
		wb.RecoveryModal.Peek() ||
		wb.BenchModal.Peek() ||
		wb.AboutModal.Peek() ||
		wb.Updater.PackagePickerOpen.Peek() ||
		wb.Updater.RestartModalOpen.Peek() ||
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
	viewID := wb.ActiveView.Peek()
	if viewID == "" {
		viewID = ViewBrowser
	}
	wb.navMu.Lock()
	wb.navHistory = []navLocation{{viewID: viewID, layerDepth: depth, dir: dir}}
	wb.navIndex = 0
	wb.navMu.Unlock()
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
}

func (wb *Workbench) pushNavHistory(depth int, dir string) {
	wb.pushViewNavHistory(wb.ActiveView.Peek(), depth, dir)
}

func (wb *Workbench) pushViewNavHistory(viewID string, depth int, dir string) {
	if viewID == "" {
		viewID = ViewBrowser
	}
	cleanDir := strings.Trim(dir, "/")
	wb.navMu.Lock()
	if wb.navIndex >= 0 && wb.navIndex < len(wb.navHistory) {
		cur := wb.navHistory[wb.navIndex]
		if cur.viewID == viewID && cur.layerDepth == depth && cur.dir == cleanDir {
			wb.navMu.Unlock()
			return
		}
		wb.navHistory = wb.navHistory[:wb.navIndex+1]
	}
	wb.navHistory = append(wb.navHistory, navLocation{viewID: viewID, layerDepth: depth, dir: cleanDir})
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

// NavigateBack steps backward in view/folder/layer history (invoked by Mouse Back side button, Alt+Left, Cmd+[, or toolbar Back).
// If history is at index 0 while in a secondary view, returns to Browser; while in a subfolder/nested layer, ascends via NavigateUp.
func (wb *Workbench) NavigateBack() bool {
	curDepth := wb.activeStackDepth()
	wb.navMu.Lock()
	if wb.navIndex <= 0 {
		wb.navMu.Unlock()
		if wb.ActiveView.Peek() != ViewBrowser {
			wb.applyWorkspacePresetInternal(ViewBrowser, false)
			return true
		}
		return wb.NavigateUp()
	}
	wb.navIndex--
	target := wb.navHistory[wb.navIndex]
	wb.navMu.Unlock()

	targetView := target.viewID
	if targetView == "" {
		targetView = ViewBrowser
	}
	if wb.ActiveView.Peek() != targetView {
		wb.applyWorkspacePresetInternal(targetView, false)
	}
	if wb.Session.HasActive() {
		if target.layerDepth < curDepth {
			wb.Session.PopToLayer(target.layerDepth)
			wb.afterLayerChangedKeepHistory(target.dir)
		} else if targetView == ViewBrowser {
			wb.CurrentDir.Set(target.dir)
			wb.SelectedRow.Set("")
			if target.dir != "" {
				wb.ExpandAncestorsOf(target.dir)
			}
		}
	}
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
	return true
}

// NavigateForward steps forward in view/folder history (invoked by Mouse Forward side button, Alt+Right, Cmd+], or toolbar Forward).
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

	nextView := next.viewID
	if nextView == "" {
		nextView = ViewBrowser
	}
	if wb.ActiveView.Peek() != nextView {
		wb.applyWorkspacePresetInternal(nextView, false)
	}
	if wb.Session.HasActive() {
		if next.layerDepth < curDepth {
			wb.Session.PopToLayer(next.layerDepth)
			wb.afterLayerChangedKeepHistory(next.dir)
		} else if nextView == ViewBrowser {
			wb.CurrentDir.Set(next.dir)
			wb.SelectedRow.Set("")
			if next.dir != "" {
				wb.ExpandAncestorsOf(next.dir)
			}
		}
	}
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
	return true
}

// StartPendingInitialArchive launches asynchronous loading of any CLI-supplied archive path.
// StartPendingInitialArchive launches any archive, pack-dialog, or extract-to target supplied on startup.
func (wb *Workbench) StartPendingInitialArchive() {
	wb.initialOnce.Do(func() {
		if len(wb.initialPackPaths) > 0 {
			paths := slices.Clone(wb.initialPackPaths)
			wb.initialPackPaths = nil
			wb.AddPackSourcePaths(paths)
			wb.PackModal.Set(true)
			return
		}
		if wb.initialExtractTo != "" {
			target := wb.initialExtractTo
			wb.initialExtractTo = ""
			wb.openArchiveAndTriggerExtractTo(target)
			return
		}
		if wb.initialPending != "" {
			wb.openArchivePathAsync(wb.initialPending, wb.ActiveView.Peek() == ViewBrowser)
		}
	})
}

// QueueInitialPackPaths queues local file/folder paths to open directly in the Create Archive modal on startup.
func (wb *Workbench) QueueInitialPackPaths(paths []string) {
	wb.initialPackPaths = slices.Clone(paths)
}

// QueueInitialExtractTo queues an archive file to mount and immediately prompt for an extraction destination folder.
func (wb *Workbench) QueueInitialExtractTo(archivePath string) {
	wb.initialExtractTo = strings.TrimSpace(archivePath)
}

func (wb *Workbench) openArchiveAndTriggerExtractTo(filePath string) {
	cleanPath := filepath.Clean(strings.TrimSpace(filePath))
	if cleanPath == "" {
		return
	}
	wb.LastDir = filepath.Dir(cleanPath)
	baseName := filepath.Base(cleanPath)
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.opening", baseName), wb.tPeek("load.probing"))
	run := func() {
		err := wb.Session.OpenRootFileWithProgress(ctx, cleanPath, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					wb.ToastMgr.Push("Open Failed", err.Error(), feedback.ToneDanger)
				}
				return
			}
			wb.afterLayerChanged()
			wb.TriggerExtractToFolder()
		})
	}
	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}

// ResetFileColumns restores default Archive Files column widths and visibility.
func (wb *Workbench) ResetFileColumns() {
	wb.ColWidths.Set(map[string]float32{})
	wb.ColHidden.Set(map[string]bool{})
}

// SetFileColWidth updates the width of an Archive Files table column (clamped to safe bounds).
func (wb *Workbench) SetFileColWidth(colID string, w float32) {
	if w < 44 {
		w = 44
	}
	if w > 640 {
		w = 640
	}
	cur := wb.ColWidths.Peek()
	next := make(map[string]float32, len(cur)+1)
	for k, v := range cur {
		next[k] = v
	}
	next[colID] = w
	wb.ColWidths.Set(next)
}

// ClearFileColWidth resets one column back to its default/flex width.
func (wb *Workbench) ClearFileColWidth(colID string) {
	cur := wb.ColWidths.Peek()
	if _, ok := cur[colID]; !ok {
		return
	}
	next := make(map[string]float32, len(cur))
	for k, v := range cur {
		if k != colID {
			next[k] = v
		}
	}
	wb.ColWidths.Set(next)
}

// ToggleFileColVisible shows or hides an optional Archive Files table column.
func (wb *Workbench) ToggleFileColVisible(colID string) {
	if colID == "name" {
		return
	}
	cur := wb.ColHidden.Peek()
	next := make(map[string]bool, len(cur)+1)
	for k, v := range cur {
		if v {
			next[k] = true
		}
	}
	if next[colID] {
		delete(next, colID)
	} else {
		next[colID] = true
	}
	wb.ColHidden.Set(next)
}

// fileColWidth returns the active reactive width for colID, falling back to defW.
func (wb *Workbench) fileColWidth(colID string, defW float32) float32 {
	if w, ok := wb.ColWidths.Get()[colID]; ok && w > 0 {
		return w
	}
	return defW
}

// fileColWidthPeek returns the non-reactive width for colID, falling back to defW.
func (wb *Workbench) fileColWidthPeek(colID string, defW float32) float32 {
	if w, ok := wb.ColWidths.Peek()[colID]; ok && w > 0 {
		return w
	}
	return defW
}

// Close releases background timers, comparison sessions, and mounted archive file handles cleanly.
func (wb *Workbench) Close() {
	wb.cancelActivePreview()
	wb.CancelActiveLoad()
	wb.CancelActiveTransfer()
	wb.CancelActiveAudit()
	wb.CloseDiffModal()

	wb.toastTimerMu.Lock()
	wb.toastClosed = true
	for id, tm := range wb.toastScheduled {
		if tm != nil {
			tm.Stop()
		}
		delete(wb.toastScheduled, id)
	}
	wb.toastTimerMu.Unlock()

	if wb.Session != nil {
		_ = wb.Session.Close()
	}
	wb.cleanupDragTempDirs()
}

// bindToastAutoDismiss subscribes to ToastMgr.Items and automatically dismisses every toast after ToastTTL (default 3s).
func (wb *Workbench) bindToastAutoDismiss() {
	ui.Effect(func() {
		items := wb.ToastMgr.Items.Get()
		ttl := wb.ToastTTL
		if ttl <= 0 {
			return
		}
		active := make(map[string]struct{}, len(items))
		wb.toastTimerMu.Lock()
		if wb.toastClosed {
			wb.toastTimerMu.Unlock()
			return
		}
		for _, item := range items {
			active[item.ID] = struct{}{}
			if _, exists := wb.toastScheduled[item.ID]; exists {
				continue
			}
			toastID := item.ID
			wb.toastScheduled[toastID] = time.AfterFunc(ttl, func() {
				wb.toastTimerMu.Lock()
				closed := wb.toastClosed
				delete(wb.toastScheduled, toastID)
				wb.toastTimerMu.Unlock()
				if closed {
					return
				}
				wb.postUI(func() {
					wb.ToastMgr.Dismiss(toastID)
				})
			})
		}
		for id, tm := range wb.toastScheduled {
			if _, stillActive := active[id]; !stillActive {
				if tm != nil {
					tm.Stop()
				}
				delete(wb.toastScheduled, id)
			}
		}
		wb.toastTimerMu.Unlock()
	})
}

// BeginTransfer starts a cancellable extract or compress progress HUD session.
func (wb *Workbench) BeginTransfer(mode, title, subtitle string, bytesTotal, filesTotal int64) (context.Context, uint64) {
	ctx, cancel := context.WithCancel(context.Background())
	wb.transferMu.Lock()
	if wb.transferCancel != nil {
		wb.transferCancel()
	}
	wb.transferSeq++
	seq := wb.transferSeq
	wb.transferCancel = cancel
	wb.transferMu.Unlock()

	wb.postUI(func() {
		wb.transferMu.Lock()
		cur := wb.transferSeq == seq
		wb.transferMu.Unlock()
		if !cur {
			return
		}
		wb.TransferMode.Set(mode)
		wb.TransferTitle.Set(title)
		wb.TransferSubtitle.Set(subtitle)
		wb.TransferPercent.Set(0)
		wb.TransferBytesDone.Set(0)
		wb.TransferBytesTotal.Set(max(bytesTotal, 0))
		wb.TransferFilesDone.Set(0)
		wb.TransferFilesTotal.Set(max(filesTotal, 0))
		wb.TransferSpeedMB.Set(0)
		wb.TransferPeakMB.Set(0)
		wb.TransferETAText.Set(wb.tPeek("transfer.calculating"))
		wb.TransferMinimized.Set(false)
		wb.RateHistory.Set([]float64{0, 0, 0, 0, 0, 0, 0, 0})
		wb.TransferActive.Set(true)
	})
	return ctx, seq
}

// UpdateTransferProgress pushes live byte/file progress, speed (MB/s), peak speed, ETA, and sparkline samples.
func (wb *Workbench) UpdateTransferProgress(seq uint64, snap engine.TelemetrySnapshot) {
	wb.postUI(func() {
		wb.transferMu.Lock()
		cur := wb.transferSeq == seq
		wb.transferMu.Unlock()
		if !cur || !wb.TransferActive.Peek() {
			return
		}
		pct := float32(snap.ProgressRatio * 100.0)
		if pct < 0 {
			pct = 0
		}
		if pct > 100 {
			pct = 100
		}
		wb.TransferPercent.Set(pct)
		wb.TransferBytesDone.Set(snap.BytesDone)
		if snap.BytesTotal > 0 {
			wb.TransferBytesTotal.Set(snap.BytesTotal)
		}
		wb.TransferFilesDone.Set(snap.FilesDone)
		if snap.FilesTotal > 0 {
			wb.TransferFilesTotal.Set(snap.FilesTotal)
		}
		wb.TransferSpeedMB.Set(snap.MBPerSec)
		if snap.MBPerSec > wb.TransferPeakMB.Peek() {
			wb.TransferPeakMB.Set(snap.MBPerSec)
		}
		wb.TransferETAText.Set(formatTransferETA(snap.ETASeconds, wb.tPeek("transfer.calculating")))
		wb.ThroughputMB.Set(snap.MBPerSec)
		wb.RateHistory.Update(func(prev []float64) []float64 {
			next := slices.Clone(prev)
			if len(next) >= 24 {
				next = next[1:]
			}
			return append(next, max(snap.MBPerSec, 0.1))
		})
	})
}

// FinishTransfer closes the live transfer progress HUD if seq is still the active transfer.
func (wb *Workbench) FinishTransfer(seq uint64) {
	wb.transferMu.Lock()
	cur := wb.transferSeq == seq
	if cur && wb.transferCancel != nil {
		wb.transferCancel()
		wb.transferCancel = nil
	}
	wb.transferMu.Unlock()
	if !cur {
		return
	}
	wb.postUI(func() {
		wb.transferMu.Lock()
		stillCur := wb.transferSeq == seq
		wb.transferMu.Unlock()
		if !stillCur {
			return
		}
		wb.TransferActive.Set(false)
		wb.TransferMinimized.Set(false)
		wb.TransferPercent.Set(100)
	})
}

// CancelActiveTransfer cancels the active extract or compress operation and hides the transfer progress HUD.
func (wb *Workbench) CancelActiveTransfer() {
	wb.transferMu.Lock()
	cancel := wb.transferCancel
	wb.transferCancel = nil
	wb.transferSeq++
	wb.transferMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if wb.TransferActive != nil {
		wb.TransferActive.Set(false)
		wb.TransferMinimized.Set(false)
	}
}

func formatTransferETA(sec int64, fallback string) string {
	if sec <= 0 {
		return fallback
	}
	if sec < 60 {
		return fmt.Sprintf("00:%02d", sec)
	}
	mins := sec / 60
	rem := sec % 60
	if mins < 60 {
		return fmt.Sprintf("%02d:%02d", mins, rem)
	}
	hrs := mins / 60
	mins = mins % 60
	return fmt.Sprintf("%d:%02d:%02d", hrs, mins, rem)
}

// updateToolbarWidth adjusts the responsive toolbar width tier without writing signals during Draw.
func (wb *Workbench) updateToolbarWidth(width float32) {
	if width <= 0 {
		return
	}
	next := "wide"
	if width < 760 {
		next = "compact"
	} else if width < 960 {
		next = "medium"
	}
	wb.toolbarTierMu.Lock()
	if wb.lastToolbarTier == next {
		wb.toolbarTierMu.Unlock()
		return
	}
	wb.lastToolbarTier = next
	wb.toolbarTierMu.Unlock()

	if wb.UICtx != nil {
		wb.UICtx.Post(func() {
			wb.ToolbarTier.Set(next)
		})
	}
}

// t translates key reactively using the current Language signal (subscribes UI components to live language switches).
func (wb *Workbench) t(key string, args ...any) string {
	return i18n.T(wb.Language.Get(), key, args...)
}

// tPeek translates key non-reactively for event handlers and toast notifications.
func (wb *Workbench) tPeek(key string, args ...any) string {
	return i18n.T(wb.Language.Peek(), key, args...)
}

// SetLanguage updates the active UI language immediately, persists settings, and shows a 3s confirmation toast.
func (wb *Workbench) SetLanguage(pref string) {
	norm := i18n.Normalize(pref)
	wb.Language.Set(norm)
	wb.ApplyAndSaveSettings()

	// Immediately refresh reactive text signals (status bar, empty preview title, floating window headers)
	// so switching language never leaves stale strings in the previous language.
	if wb.Session != nil && wb.Session.HasActive() {
		if meta, caps, _, ok := wb.Session.ActiveLayerMeta(); ok {
			wb.StatusText.Set(wb.tPeek("status.mounted", meta.Name, caps.FormatID, meta.TotalEntries, meta.TotalDirs))
		}
	} else {
		wb.StatusText.Set(wb.tPeek("status.ready"))
	}
	if wb.PreviewKind.Peek() == PreviewEmpty {
		wb.PreviewTitle.Set(wb.tPeek("preview.no_selection"))
	}
	if wb.FloatMgr != nil {
		for _, sw := range wb.FloatMgr.Windows.Peek() {
			if sw != nil && sw.ID != PanePreview {
				sw.Title.Set(wb.localizedPaneTitle(sw.ID))
			}
		}
	}

	label := i18n.T(norm, "_meta.native_name")
	if norm == i18n.LangAuto {
		label = i18n.T(norm, "menu.lang.auto") + " (" + label + ")"
	}
	wb.ToastMgr.Push(
		wb.tPeek("toast.lang_changed.title"),
		wb.tPeek("toast.lang_changed.msg", label),
		feedback.ToneSuccess,
	)
}

// CloseActiveArchive closes the currently mounted archive, frees all OS file descriptors, resets preview/selection,
// and returns the workbench to the clean Welcome Drop Canvas.
func (wb *Workbench) CloseActiveArchive() {
	meta, _, _, ok := wb.Session.ActiveLayerMeta()
	if !ok {
		return
	}
	closedName := meta.Name

	wb.cancelActivePreview()
	wb.CancelActiveLoad()
	wb.CancelActiveAudit()
	wb.CloseDiffModal()
	_ = wb.Session.Close()
	wb.SyncTabMetadata()

	wb.SearchModal.Set(false)
	wb.EncryptModal.Set(false)
	wb.NamePromptModal.Set(false)
	wb.DeleteConfirmModal.Set(false)
	wb.InfoModal.Set(false)
	wb.RuleEditorModal.Set(false)

	wb.CurrentDir.Set("")
	wb.ExpandedDirs.Set(map[string]bool{"": true})
	wb.FilterQuery.Set("")
	wb.SelectedRow.Set("")
	wb.SelectedRows.Set(map[string]bool{})
	wb.FocusedID.Set(-1)
	wb.previewLastID = -1

	wb.PreviewLoading.Set(false)
	wb.PreviewKind.Set(PreviewEmpty)
	wb.PreviewTitle.Set(wb.tPeek("preview.no_selection"))
	wb.PreviewLang.Set("text")
	wb.PreviewText.Set("")
	wb.PreviewImageSrc.Set(nil)
	wb.PreviewImageInfo.Set("")
	wb.PreviewSearchQuery.Set("")
	wb.PreviewJSONFilter.Set("")
	wb.PreviewShowDetails.Set(false)
	wb.PreviewEditText.Set("")
	wb.PreviewEditOrig.Set("")
	wb.PreviewHexEditMode.Set(false)
	wb.PreviewHexDirty.Set(map[int]bool{})
	wb.PreviewHexNibble.Set(0)
	wb.previewHexOrig = nil
	wb.clearHexHistory()
	if wb.HexState != nil {
		wb.HexState.SetData(nil)
	}

	wb.HashRows.Set(nil)
	wb.AuditScope.Set("")

	wb.navMu.Lock()
	wb.navHistory = []navLocation{{layerDepth: 0, dir: ""}}
	wb.navIndex = 0
	wb.navMu.Unlock()

	wb.CollapsePanel(PanePreview)
	wb.ApplyWorkspacePreset(ViewBrowser)
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })

	wb.StatusText.Set(wb.tPeek("status.closed"))
	wb.ToastMgr.Push(
		wb.tPeek("toast.archive_closed.title"),
		wb.tPeek("toast.archive_closed.msg", closedName),
		feedback.ToneSuccess,
	)
}

// RefreshIntegrationStatus queries the current OS's file manager context menu registration state.
func (wb *Workbench) RefreshIntegrationStatus() {
	wb.IntegrationStatus.Set(platform.ContextMenuStatus())
}

// InstallSystemIntegration registers PackVector right-click menus across the current OS's file managers.
func (wb *Workbench) InstallSystemIntegration() {
	rep, err := platform.InstallContextMenus("")
	if err != nil {
		wb.ToastMgr.Push(wb.tPeek("toast.integrate_fail.title"), err.Error(), feedback.ToneDanger)
		return
	}
	wb.IntegrationStatus.Set(rep)
	wb.ToastMgr.Push(
		wb.tPeek("toast.integrate_ok.title"),
		fmt.Sprintf("%d/%d targets registered (%s)", rep.InstalledCount(), len(rep.Targets), rep.Platform),
		feedback.ToneSuccess,
	)
}

// UninstallSystemIntegration removes all PackVector file-manager context menu registrations cleanly.
func (wb *Workbench) UninstallSystemIntegration() {
	rep, err := platform.UninstallContextMenus()
	if err != nil {
		wb.ToastMgr.Push(wb.tPeek("toast.integrate_fail.title"), err.Error(), feedback.ToneDanger)
		return
	}
	wb.IntegrationStatus.Set(rep)
	wb.ToastMgr.Push(
		wb.tPeek("toast.unintegrate_ok.title"),
		fmt.Sprintf("%d/%d remaining (%s)", rep.InstalledCount(), len(rep.Targets), rep.Platform),
		feedback.ToneSuccess,
	)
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
	wb.lastClipboardText = value
	if wb.UICtx != nil {
		wb.UICtx.WriteClipboard(value)
	} else {
		mygo.Clipboard.WriteText(value)
	}
	preview := value
	if len(preview) > 48 {
		preview = preview[:48] + "..."
	}
	wb.ToastMgr.Push(wb.tPeek("toast.copied", label), preview, feedback.ToneSuccess)
}

// ReadClipboardText reads text from the OS clipboard (or internal fallback in headless tests).
func (wb *Workbench) ReadClipboardText() string {
	if wb.MainWin != nil {
		if txt := mygo.Clipboard.ReadText(); txt != "" {
			return txt
		}
	}
	return wb.lastClipboardText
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
				wb.ToastMgr.Push(wb.tPeek("toast.sha_failed"), err.Error(), feedback.ToneDanger)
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
				wb.ToastMgr.Push(wb.tPeek("toast.sha_failed"), cpErr.Error(), feedback.ToneDanger)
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
	wb.StatusText.Set(wb.tPeek("status.computing_sha", entryPath))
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
	wb.setLastDir(filepath.Dir(cleanPath))
	baseName := filepath.Base(cleanPath)
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.opening", baseName), wb.tPeek("load.probing"))

	run := func() {
		err := wb.Session.OpenRootFileWithProgress(ctx, cleanPath, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		var diskSize int64
		if st, sErr := os.Stat(cleanPath); sErr == nil {
			diskSize = st.Size()
		}
		wb.postUI(func() {
			if err != nil {
				if errors.Is(err, context.Canceled) {
					wb.StatusText.Set("Loading canceled")
					return
				}
				wb.ToastMgr.Push(wb.tPeek("toast.open_failed"), err.Error(), feedback.ToneDanger)
				wb.StatusText.Set("Open failed: " + err.Error())
				return
			}
			wb.afterLayerChanged()
			wb.clearGridThumbCache()
			wb.SyncTabMetadata()
			if _, caps, _, ok := wb.Session.ActiveLayerMeta(); ok {
				wb.RecordRecentArchive(cleanPath, caps.FormatID, diskSize)
			}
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
		wb.ToastMgr.Push(wb.tPeek("toast.readonly.title"), reason, feedback.ToneWarning)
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
		wb.ToastMgr.Push(wb.tPeek("toast.readonly.title"), reason, feedback.ToneWarning)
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
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.adding_files"), wb.tPeek("load.preparing_rewrite"))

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
			wb.ToastMgr.Push(wb.tPeek("toast.archive_updated.title"), wb.tPeek("toast.added_items.msg", added), feedback.ToneSuccess)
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
		ctx, seq := wb.beginLoadOperation(wb.tPeek("load.creating_folder", newName), wb.tPeek("load.updating_dir"))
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
				wb.ToastMgr.Push(wb.tPeek("toast.folder_created.title"), wb.tPeek("toast.folder_created.msg", fullFolder), feedback.ToneSuccess)
			})
		}
		if wb.MainWin == nil {
			run()
		} else {
			go run()
		}
		return
	}

	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.renaming", path.Base(target)), wb.tPeek("load.rewriting_headers"))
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
			wb.ToastMgr.Push(wb.tPeek("toast.renamed.title"), wb.tPeek("toast.renamed.msg", count, newName), feedback.ToneSuccess)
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
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.deleting"), wb.tPeek("load.repacking"))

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
			wb.ToastMgr.Push(wb.tPeek("toast.deleted.title"), wb.tPeek("toast.deleted.msg", removed), feedback.ToneSuccess)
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
		encFmt := "zip"
		if fid == "7z" {
			encFmt = "7z"
		}
		wb.EncryptFormat.Set(encFmt)
		wb.EncryptEnablePwd.Set(true)
		wb.EncryptInPlace.Set(writable && (fid == "zip" || fid == "7z"))
	} else {
		defFmt := wb.SettingDefaultFormat.Peek()
		wb.EncryptFormat.Set(defFmt)
		if !strings.HasPrefix(defFmt, "zip") && defFmt != "7z" {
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
	if wb.EncryptPasswordConfirm != nil {
		wb.EncryptPasswordConfirm.Set("")
	}
	wb.EncryptModal.Set(true)
}

// ExecuteEncryptConvertModal runs background AES-256 encryption and/or format conversion.
func (wb *Workbench) ExecuteEncryptConvertModal() {
	fmtKey := wb.EncryptFormat.Peek()
	is7z := fmtKey == "7z"
	enablePwd := (strings.HasPrefix(fmtKey, "zip") || is7z) && wb.EncryptEnablePwd.Peek()
	pwd := wb.EncryptPassword.Peek()
	if enablePwd {
		if len(pwd) < 4 {
			wb.ToastMgr.Push(wb.tPeek("toast.pwd_short.title"), wb.tPeek("toast.pwd_short.msg"), feedback.ToneWarning)
			return
		}
		if wb.EncryptPasswordConfirm != nil && pwd != wb.EncryptPasswordConfirm.Peek() {
			wb.ToastMgr.Push(wb.tPeek("toast.pwd_short.title"), wb.tPeek("pack.pwd_mismatch"), feedback.ToneWarning)
			return
		}
	}
	inPlace := wb.EncryptInPlace.Peek()
	splitBytes := parseSplitVolumeBytes(wb.EncryptSplitSize.Peek())
	if splitBytes > 0 || (!strings.HasPrefix(fmtKey, "zip") && !is7z) {
		inPlace = false
	}

	lvl := speedPresetToLevel(wb.EncryptSpeed.Peek())
	workers, _ := strconv.Atoi(wb.SettingWorkerThreads.Peek())
	var formatID, codecID, outExt string
	switch fmtKey {
	case "zip.zst":
		formatID, codecID, outExt = "zip", "zstd", ".zip"
	case "7z":
		formatID, codecID, outExt = "7z", "lzma2", ".7z"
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
		CodecID:        codecID,
		Level:          lvl,
		Concurrency:    max(workers, 0),
		Solid:          is7z && (wb.EncryptSolid == nil || wb.EncryptSolid.Peek()),
		EncryptHeaders: is7z && enablePwd && (wb.EncryptHeaders == nil || wb.EncryptHeaders.Peek()),
		SplitBytes:     splitBytes,
	}
	if enablePwd {
		wOpts.Encryption = vfs.EncryptAES256
		wOpts.Password = []byte(pwd)
	}

	wb.EncryptPassword.Set("")
	if wb.EncryptPasswordConfirm != nil {
		wb.EncryptPasswordConfirm.Set("")
	}
	wb.EncryptModal.Set(false)

	if inPlace {
		prevDir := wb.CurrentDir.Peek()
		ctx, seq := wb.beginLoadOperation(wb.tPeek("load.encrypting"), wb.tPeek("load.recompressing"))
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
	baseDir := wb.getLastDir()
	if meta.DiskPath != "" {
		baseDir = filepath.Dir(meta.DiskPath)
	}
	defaultOut := filepath.Join(baseDir, stem+outExt)

	go func() {
		chosenOut, err := wb.PickSaveArchive(defaultOut)
		if err != nil || strings.TrimSpace(chosenOut) == "" {
			return
		}
		wb.setLastDir(filepath.Dir(chosenOut))
		ctx, seq := wb.beginLoadOperation(wb.tPeek("load.converting", filepath.Base(chosenOut)), wb.tPeek("load.streaming_compress"))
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
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.testing"), wb.tPeek("load.verifying_crc"))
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
				wb.StatusText.Set(wb.tPeek("status.integrity_fail", len(res.FailedEntries), res.TestedFiles))
				return
			}
			msg := fmt.Sprintf("All %d files (%s, %d CRC-32s) verified OK in %s",
				res.TestedFiles, explorer.FormatSize(res.VerifiedBytes), res.CRCChecked, res.Elapsed.Round(time.Millisecond))
			wb.ToastMgr.Push(wb.tPeek("toast.integrity_ok.title"), msg, feedback.ToneSuccess)
			wb.StatusText.Set(wb.tPeek("status.integrity_ok", msg))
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
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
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
	ctx, seq := wb.beginLoadOperation(wb.tPeek("load.saving_comment"), wb.tPeek("load.rewriting_comment"))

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
	wb.persistCustomRulesToDisk()
	wb.rescanMetadataRulesAsync(fmt.Sprintf("Saved rule %s (%s)", compiled.ID, compiled.Name))
}

// DeleteRuleByID removes ruleID from the YAML RuleEngine and triggers an asynchronous metadata rescan.
func (wb *Workbench) DeleteRuleByID(ruleID string) {
	if !wb.Session.RuleEngine().DeleteRule(ruleID) {
		return
	}
	wb.persistCustomRulesToDisk()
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
		} else if !packAlreadyOpen && len(cleaned) > 1 {
			allArchives := true
			for _, candidate := range cleaned {
				info, err := os.Stat(candidate)
				if err != nil || info.IsDir() || !looksOpenableArchive(candidate) {
					allArchives = false
					break
				}
			}
			if allArchives {
				batchCopy := slices.Clone(cleaned)
				wb.postUI(func() {
					wb.OpenBatchArchiveModal(batchCopy)
				})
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
	promptFn := func(ctx context.Context, req vfs.PasswordRequest) ([]byte, error) {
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
			hint = fmt.Sprintf("Incorrect password (attempt %d). Please try again:", req.Attempt)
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
	return wb.buildPasswordBookProvider(promptFn)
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
	wb.SyncTabMetadata()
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
	wb.PreviewTitle.Set(wb.tPeek("preview.no_selection"))
	wb.PreviewText.Set("")
	wb.PreviewImageSrc.Set(nil)
	wb.PreviewImageInfo.Set("")

	meta, caps, _, ok := wb.Session.ActiveLayerMeta()
	if !ok {
		return
	}
	wb.CharsetChoice.Set(meta.Charset)
	wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
	wb.NavEpoch.Update(func(v uint64) uint64 { return v + 1 })
	wb.StatusText.Set(wb.tPeek("status.mounted", meta.Name, caps.FormatID, meta.TotalEntries, meta.TotalDirs))
}

type conflictPromptReply struct {
	Action   security.ConflictAction
	ApplyAll bool
}

func (wb *Workbench) getLastDir() string {
	wb.lastDirMu.Lock()
	defer wb.lastDirMu.Unlock()
	return wb.LastDir
}

func (wb *Workbench) setLastDir(dirPath string) {
	clean := filepath.Clean(strings.TrimSpace(dirPath))
	if clean == "" || clean == "." {
		return
	}
	wb.lastDirMu.Lock()
	wb.LastDir = clean
	wb.lastDirMu.Unlock()
}

func (wb *Workbench) loadCustomRulesFromDisk(filePath string) {
	if strings.TrimSpace(filePath) == "" || wb.Session == nil {
		return
	}
	if _, err := os.Stat(filePath); err != nil {
		return
	}
	if _, err := wb.Session.RuleEngine().LoadYAMLFile(filePath); err == nil {
		wb.RulesEpoch.Update(func(v uint64) uint64 { return v + 1 })
	}
}

func (wb *Workbench) persistCustomRulesToDisk() {
	if strings.TrimSpace(wb.CustomRulesPath) == "" || wb.Session == nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(wb.CustomRulesPath), 0o755); err != nil {
		return
	}
	_ = wb.Session.RuleEngine().SaveYAMLFile(wb.CustomRulesPath)
}

// OpenExtractOptionsModal opens the commercial extraction options dialog with optional selected row keys.
func (wb *Workbench) OpenExtractOptionsModal(explicitKeys []string) {
	if !wb.Session.HasActive() {
		wb.ToastMgr.Push(wb.tPeek("toast.no_archive.title"), wb.tPeek("toast.no_archive.msg"), feedback.ToneWarning)
		return
	}
	wb.extractExplicitKeys = slices.Clone(explicitKeys)
	dest := wb.getLastDir()
	if diskPath := wb.Session.ActiveDiskPath(); diskPath != "" {
		dest = filepath.Dir(diskPath)
	}
	if dest == "" {
		dest, _ = os.Getwd()
	}
	wb.ExtractDestDir.Set(dest)
	if pol := wb.SettingConflictPolicy.Peek(); pol != "" {
		wb.ExtractPolicy.Set(pol)
	} else {
		wb.ExtractPolicy.Set("overwrite")
	}
	wb.ExtractPathMode.Set("full")
	wb.ExtractStripText.Set("0")
	wb.ExtractKeepBroken.Set(false)
	wb.ExtractDeleteSource.Set(false)
	wb.ExtractModal.Set(true)
}

// ExecuteExtractOptionsModal validates extraction settings and launches extraction off the UI thread.
func (wb *Workbench) ExecuteExtractOptionsModal() {
	dest := strings.TrimSpace(wb.ExtractDestDir.Peek())
	if dest == "" {
		return
	}
	wb.setLastDir(dest)
	wb.ExtractModal.Set(false)

	mode := wb.ExtractPathMode.Peek()
	flat := mode == "flat"
	trimPrefix := ""
	strip := 0
	if mode == "relative" {
		trimPrefix = strings.Trim(wb.CurrentDir.Peek(), "/")
	} else if sVal, err := strconv.Atoi(strings.TrimSpace(wb.ExtractStripText.Peek())); err == nil && sVal > 0 {
		strip = sVal
	}
	wb.runWorkbenchExtractWithOptions(
		dest,
		slices.Clone(wb.extractExplicitKeys),
		wb.ExtractPolicy.Peek(),
		flat,
		strip,
		trimPrefix,
		wb.ExtractKeepBroken.Peek(),
		wb.ExtractDeleteSource.Peek(),
	)
}

// ResolveConflictPrompt unblocks a waiting RootWriter OnConflictInfo prompt with the user's decision.
func (wb *Workbench) ResolveConflictPrompt(action security.ConflictAction) {
	applyAll := wb.ConflictApplyAll.Peek()
	wb.ConflictModal.Set(false)

	wb.conflictMu.Lock()
	ch := wb.conflictRespCh
	wb.conflictRespCh = nil
	wb.conflictMu.Unlock()

	if ch != nil {
		select {
		case ch <- conflictPromptReply{Action: action, ApplyAll: applyAll}:
		default:
		}
	}
}

func (wb *Workbench) buildRichConflictResolver(policyStr string) (security.ConflictPolicy, func(context.Context, security.ConflictInfo) (security.ConflictAction, error)) {
	pol := security.ParseConflictPolicy(policyStr)
	if pol == security.ConflictPolicyDefault {
		pol = security.ConflictPolicyOverwriteAll
	}
	if pol != security.ConflictPolicyAsk {
		return pol, nil
	}
	var stickyMu sync.Mutex
	var stickyAction security.ConflictAction
	promptFn := func(ctx context.Context, info security.ConflictInfo) (security.ConflictAction, error) {
		stickyMu.Lock()
		cached := stickyAction
		stickyMu.Unlock()
		if cached != 0 {
			return cached, nil
		}

		wb.conflictMu.Lock()
		ch := make(chan conflictPromptReply, 1)
		wb.conflictRespCh = ch
		wb.conflictMu.Unlock()

		wb.postUI(func() {
			wb.ConflictPromptPath.Set(info.RelPath)
			wb.ConflictApplyAll.Set(false)
			wb.ConflictModal.Set(true)
		})

		select {
		case <-ctx.Done():
			return security.ConflictAbort, ctx.Err()
		case rep := <-ch:
			if rep.ApplyAll && rep.Action != 0 {
				stickyMu.Lock()
				stickyAction = rep.Action
				stickyMu.Unlock()
			}
			if rep.Action == 0 {
				return security.ConflictSkip, nil
			}
			return rep.Action, nil
		}
	}
	return security.ConflictPolicyAsk, promptFn
}

// CleanOSJunkInActive removes OS metadata junk files (.DS_Store, __MACOSX, Thumbs.db, desktop.ini) from a writable archive.
func (wb *Workbench) CleanOSJunkInActive() {
	if !wb.Session.HasActive() {
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push(wb.tPeek("toast.readonly.title"), reason, feedback.ToneWarning)
		return
	}
	curDir := wb.CurrentDir.Peek()
	ctx, seq := wb.beginLoadOperation(wb.tPeek("menu.clean_junk"), wb.tPeek("load.rewriting"))

	run := func() {
		removed, err := wb.Session.CleanOSJunkInActive(ctx, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					wb.ToastMgr.Push(wb.tPeek("menu.clean_junk"), err.Error(), feedback.ToneDanger)
				}
				return
			}
			wb.afterLayerChangedKeepHistory(curDir)
			wb.ToastMgr.Push(wb.tPeek("menu.clean_junk"), fmt.Sprintf("Removed %d OS junk item(s)", removed), feedback.ToneSuccess)
		})
	}
	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}

// RunContentSearchActive executes multi-core streaming text/regex search inside the active archive layer.
func (wb *Workbench) RunContentSearchActive() {
	if !wb.Session.HasActive() {
		wb.SearchContentResults.Set(engine.SearchContentResult{})
		return
	}
	query := wb.SearchQuery.Peek()
	useRegex := wb.SearchContentRegex.Peek()
	caseSens := wb.SearchContentCase.Peek()
	workers, _ := strconv.Atoi(wb.SettingWorkerThreads.Peek())
	run := func() {
		res := wb.Session.SearchContentActive(context.Background(), engine.SearchContentOptions{
			Query:         query,
			UseRegex:      useRegex,
			CaseSensitive: caseSens,
			Concurrency:   max(workers, 0),
		})
		wb.postUI(func() {
			wb.SearchContentResults.Set(res)
		})
	}
	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}

func (wb *Workbench) sortedBrowserRows() []engine.EntryRow {
	curDir := wb.CurrentDir.Peek()
	filterQ := wb.FilterQuery.Peek()
	rawRows := wb.Session.QueryRows(curDir, filterQ)
	col := wb.SortBy.Peek()
	desc := wb.SortDesc.Peek()
	cols := []table.Column[engine.EntryRow]{
		{ID: "name", Less: func(a, b engine.EntryRow) bool {
			if a.IsDir != b.IsDir {
				return a.IsDir
			}
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}},
		{ID: "raw_size", Less: func(a, b engine.EntryRow) bool { return a.RawSize < b.RawSize }},
		{ID: "comp_size", Less: func(a, b engine.EntryRow) bool { return a.CompSize < b.CompSize }},
		{ID: "ratio", Less: func(a, b engine.EntryRow) bool { return a.RatioPct < b.RatioPct }},
		{ID: "method", Less: func(a, b engine.EntryRow) bool { return a.Method < b.Method }},
		{ID: "mode", Less: func(a, b engine.EntryRow) bool { return a.ModeStr < b.ModeStr }},
		{ID: "crc32", Less: func(a, b engine.EntryRow) bool { return a.CRC32 < b.CRC32 }},
		{ID: "mtime", Less: func(a, b engine.EntryRow) bool { return a.ModTimeStr < b.ModTimeStr }},
	}
	if col != "name" || desc {
		rawRows = table.SortRows(rawRows, cols, col, desc)
	}
	return rawRows
}

// MoveSelectedBrowserRow steps the browser selection up (-1) or down (+1) across sorted rows.
func (wb *Workbench) MoveSelectedBrowserRow(delta int, extend bool) bool {
	if !wb.Session.HasActive() {
		return false
	}
	rows := wb.sortedBrowserRows()
	if len(rows) == 0 {
		return false
	}
	curKey := wb.SelectedRow.Peek()
	curIdx := -1
	for i := range rows {
		if rows[i].Key == curKey {
			curIdx = i
			break
		}
	}
	nextIdx := 0
	if curIdx >= 0 {
		nextIdx = min(max(curIdx+delta, 0), len(rows)-1)
	} else if delta < 0 {
		nextIdx = len(rows) - 1
	}
	target := rows[nextIdx]
	wb.SelectedRow.Set(target.Key)
	if extend {
		curSel := wb.SelectedRows.Peek()
		nextSel := make(map[string]bool, len(curSel)+2)
		for k, v := range curSel {
			if v {
				nextSel[k] = true
			}
		}
		if curKey != "" && curKey != ParentNavRowKey {
			nextSel[curKey] = true
		}
		if target.Key != ParentNavRowKey {
			nextSel[target.Key] = true
		}
		wb.SelectedRows.Set(nextSel)
	}
	if !target.IsDir && target.HasEntryID {
		wb.FocusedID.Set(int(target.ID))
		if wb.IsPaneVisible(PanePreview) {
			wb.LoadPreviewAsync(target.ID)
		}
	}
	return true
}

// OpenSiblingImagePreview jumps to the previous (-1) or next (+1) image entry in the active folder.
func (wb *Workbench) OpenSiblingImagePreview(delta int) {
	if !wb.Session.HasActive() {
		return
	}
	rows := wb.sortedBrowserRows()
	var imgs []engine.EntryRow
	for _, r := range rows {
		if !r.IsDir && r.HasEntryID && isPreviewImageExt(strings.ToLower(path.Ext(r.Name))) {
			imgs = append(imgs, r)
		}
	}
	if len(imgs) == 0 {
		return
	}
	focused := vfs.EntryID(max(wb.FocusedID.Peek(), 0))
	curIdx := 0
	for i, im := range imgs {
		if im.ID == focused {
			curIdx = i
			break
		}
	}
	nextIdx := (curIdx + delta) % len(imgs)
	if nextIdx < 0 {
		nextIdx += len(imgs)
	}
	target := imgs[nextIdx]
	wb.SelectedRow.Set(target.Key)
	wb.FocusedID.Set(int(target.ID))
	wb.LoadPreviewAsync(target.ID)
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

type previewLoadMode uint8

const (
	previewModeAuto previewLoadMode = iota
	previewModeForceHex
	previewModeForceASCII
	previewModeForceSource
	previewModeEditText
	previewModeEditHex
)

// OpenPreviewForEntry opens the Preview Inspector (floating or docked per preference)
// and streams entry id once without triggering a duplicate background load.
func (wb *Workbench) OpenPreviewForEntry(id vfs.EntryID, forceHex bool) {
	wb.FocusedID.Set(int(id))
	wb.ensurePreviewVisibleWithoutLoad()
	mode := previewModeAuto
	if forceHex {
		mode = previewModeForceHex
	}
	wb.loadPreview(id, mode, wb.MainWin != nil)
}

// LoadPreviewSync loads up to 64 KiB of entry id synchronously (useful for deterministic screenshot tests).
func (wb *Workbench) LoadPreviewSync(id vfs.EntryID) {
	wb.loadPreview(id, previewModeAuto, false)
}

// LoadPreviewAsync streams up to 64 KiB of entry id on a background goroutine with cancellation and loading feedback.
func (wb *Workbench) LoadPreviewAsync(id vfs.EntryID) {
	wb.loadPreview(id, previewModeAuto, wb.MainWin != nil)
}

// LoadPreviewHexAsync streams up to 64 KiB of entry id in raw 16-byte HexView mode off the UI thread.
func (wb *Workbench) LoadPreviewHexAsync(id vfs.EntryID) {
	wb.PreviewHexEditMode.Set(false)
	wb.PreviewHexDirty.Set(map[int]bool{})
	wb.PreviewHexNibble.Set(0)
	wb.clearHexHistory()
	wb.loadPreview(id, previewModeForceHex, wb.MainWin != nil)
}

// LoadPreviewSourceAsync streams up to 64 KiB of entry id as raw syntax-highlighted source text
// (e.g. raw Markdown or raw JSON text instead of rendered views).
func (wb *Workbench) LoadPreviewSourceAsync(id vfs.EntryID) {
	wb.loadPreview(id, previewModeForceSource, wb.MainWin != nil)
}

// LoadPreviewEditAsync loads the full entry (up to 4 MiB) into the multi-line text editor.
func (wb *Workbench) LoadPreviewEditAsync(id vfs.EntryID) {
	if e, ok := wb.Session.EntryAt(id); ok && e.UncompressedSize > maxEditableEntryBytes {
		wb.ToastMgr.Push(wb.tPeek("preview.file_too_large"),
			wb.tPeek("preview.file_too_large_msg", path.Base(e.Path), explorer.FormatSize(maxEditableEntryBytes)),
			feedback.ToneWarning)
		return
	}
	wb.loadPreview(id, previewModeEditText, wb.MainWin != nil)
}

// ToggleHexEditMode enables or disables live in-place hex byte patching for the currently focused entry.
func (wb *Workbench) ToggleHexEditMode() {
	fid := wb.FocusedID.Peek()
	if fid < 0 {
		return
	}
	if wb.PreviewHexEditMode.Peek() {
		wb.PreviewHexEditMode.Set(false)
		wb.PreviewHexNibble.Set(0)
		return
	}
	if e, ok := wb.Session.EntryAt(vfs.EntryID(fid)); ok && e.UncompressedSize > maxEditableEntryBytes {
		wb.ToastMgr.Push(wb.tPeek("preview.file_too_large"),
			wb.tPeek("preview.file_too_large_msg", path.Base(e.Path), explorer.FormatSize(maxEditableEntryBytes)),
			feedback.ToneWarning)
		return
	}
	wb.loadPreview(vfs.EntryID(fid), previewModeEditHex, wb.MainWin != nil)
}

func (wb *Workbench) clearHexHistory() {
	wb.hexUndoStack = nil
	wb.hexRedoStack = nil
}

func (wb *Workbench) pushHexUndoSnapshot() {
	if wb.HexState == nil {
		return
	}
	raw := wb.HexState.Data.Peek()
	if len(raw) == 0 {
		return
	}
	snap := hexEditSnapshot{
		data:      append([]byte(nil), raw...),
		cursor:    wb.HexState.CursorOffset.Peek(),
		selectEnd: wb.HexState.SelectEnd.Peek(),
	}
	wb.hexUndoStack = append(wb.hexUndoStack, snap)
	if len(wb.hexUndoStack) > 100 {
		wb.hexUndoStack = wb.hexUndoStack[len(wb.hexUndoStack)-100:]
	}
	wb.hexRedoStack = nil
}

func (wb *Workbench) recomputeHexDirty(cur []byte) {
	dirty := make(map[int]bool)
	for i := range cur {
		if i >= len(wb.previewHexOrig) || cur[i] != wb.previewHexOrig[i] {
			dirty[i] = true
		}
	}
	wb.PreviewHexDirty.Set(dirty)
}

// CanUndoHex reports whether at least one Hex byte edit can be undone.
func (wb *Workbench) CanUndoHex() bool { return len(wb.hexUndoStack) > 0 }

// CanRedoHex reports whether at least one undone Hex byte edit can be redone.
func (wb *Workbench) CanRedoHex() bool { return len(wb.hexRedoStack) > 0 }

// UndoHexEdit reverts the most recent Hex byte edit / paste operation.
func (wb *Workbench) UndoHexEdit() bool {
	if wb.HexState == nil || len(wb.hexUndoStack) == 0 {
		return false
	}
	cur := wb.HexState.Data.Peek()
	wb.hexRedoStack = append(wb.hexRedoStack, hexEditSnapshot{
		data:      append([]byte(nil), cur...),
		cursor:    wb.HexState.CursorOffset.Peek(),
		selectEnd: wb.HexState.SelectEnd.Peek(),
	})
	last := wb.hexUndoStack[len(wb.hexUndoStack)-1]
	wb.hexUndoStack = wb.hexUndoStack[:len(wb.hexUndoStack)-1]
	wb.HexState.Data.Set(append([]byte(nil), last.data...))
	wb.HexState.CursorOffset.Set(last.cursor)
	wb.HexState.SelectEnd.Set(last.selectEnd)
	wb.PreviewHexNibble.Set(0)
	wb.recomputeHexDirty(last.data)
	return true
}

// RedoHexEdit reapplies the most recently undone Hex byte edit / paste operation.
func (wb *Workbench) RedoHexEdit() bool {
	if wb.HexState == nil || len(wb.hexRedoStack) == 0 {
		return false
	}
	cur := wb.HexState.Data.Peek()
	wb.hexUndoStack = append(wb.hexUndoStack, hexEditSnapshot{
		data:      append([]byte(nil), cur...),
		cursor:    wb.HexState.CursorOffset.Peek(),
		selectEnd: wb.HexState.SelectEnd.Peek(),
	})
	next := wb.hexRedoStack[len(wb.hexRedoStack)-1]
	wb.hexRedoStack = wb.hexRedoStack[:len(wb.hexRedoStack)-1]
	wb.HexState.Data.Set(append([]byte(nil), next.data...))
	wb.HexState.CursorOffset.Set(next.cursor)
	wb.HexState.SelectEnd.Set(next.selectEnd)
	wb.PreviewHexNibble.Set(0)
	wb.recomputeHexDirty(next.data)
	return true
}

// HandleGlobalSave dispatches Ctrl+S / Cmd+S to the active modal or preview editor.
func (wb *Workbench) HandleGlobalSave() bool {
	if wb.RuleEditorModal.Peek() {
		wb.SaveRuleEditorModal()
		return true
	}
	if wb.InfoModal.Peek() {
		info := wb.InfoData.Peek()
		if info.WritableInPlace && info.FormatID == "ZIP" {
			wb.SaveArchiveComment()
			return true
		}
		return false
	}
	if wb.IsPaneVisible(PanePreview) {
		switch wb.PreviewKind.Peek() {
		case PreviewEdit:
			if wb.PreviewEditText.Peek() != wb.PreviewEditOrig.Peek() {
				wb.SavePreviewEditToArchive()
				return true
			}
		case PreviewHex:
			if wb.PreviewHexEditMode.Peek() && len(wb.PreviewHexDirty.Peek()) > 0 {
				wb.SavePreviewEditToArchive()
				return true
			}
		}
	}
	return false
}

// HandleGlobalUndo dispatches Ctrl+Z / Cmd+Z to Hex Editor or active Code Editor.
func (wb *Workbench) HandleGlobalUndo() bool {
	if wb.IsPaneVisible(PanePreview) {
		switch wb.PreviewKind.Peek() {
		case PreviewHex:
			return wb.UndoHexEdit()
		case PreviewEdit:
			if st := wb.activeEditorState; st != nil && st.Core != nil {
				if st.Core.Run(editor.Undo) {
					return true
				}
				if st.Core.Buffer != nil {
					return st.Core.Buffer.Undo()
				}
			}
		}
	}
	return false
}

// HandleGlobalRedo dispatches Ctrl+Shift+Z / Cmd+Shift+Z / Ctrl+Y to Hex Editor or active Code Editor.
func (wb *Workbench) HandleGlobalRedo() bool {
	if wb.IsPaneVisible(PanePreview) {
		switch wb.PreviewKind.Peek() {
		case PreviewHex:
			return wb.RedoHexEdit()
		case PreviewEdit:
			if st := wb.activeEditorState; st != nil && st.Core != nil {
				if st.Core.Run(editor.Redo) {
					return true
				}
				if st.Core.Buffer != nil {
					return st.Core.Buffer.Redo()
				}
			}
		}
	}
	return false
}

// SelectAllCurrentDirRows selects all entries in the active archive folder view (Ctrl+A).
func (wb *Workbench) SelectAllCurrentDirRows() int {
	if !wb.Session.HasActive() {
		return 0
	}
	rows := wb.Session.QueryRows(wb.CurrentDir.Peek(), wb.FilterQuery.Peek())
	keys := make([]string, 0, len(rows))
	for _, r := range rows {
		if r.Key != "" && r.Key != ParentNavRowKey {
			keys = append(keys, r.Key)
		}
	}
	table.SetAllRowKeys(wb.SelectedRows, keys, true)
	return len(keys)
}

// CopyActiveBrowserSelection copies selected archive entry paths to clipboard (Ctrl+C in file browser).
func (wb *Workbench) CopyActiveBrowserSelection() bool {
	paths := wb.activeSelectedArchivePaths()
	if len(paths) == 0 {
		return false
	}
	wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), strings.Join(paths, "\n"))
	return true
}

// RefreshActiveView refreshes the active view (F5 / Ctrl+R).
func (wb *Workbench) RefreshActiveView() {
	switch wb.ActiveView.Peek() {
	case ViewSettings:
		wb.RefreshIntegrationStatus()
	case ViewAudit:
		if wb.AuditTab.Peek() == "charset" {
			wb.RefreshCharsetPreviewAsync()
		} else {
			wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
		}
	default:
		wb.ArchiveEpoch.Update(func(v uint64) uint64 { return v + 1 })
	}
}

// ApplyHexEditNibble overwrites the high or low nibble of the currently selected byte in Hex Edit Mode
// and advances to the next byte after completing the low nibble.
func (wb *Workbench) ApplyHexEditNibble(nib byte) bool {
	if !wb.PreviewHexEditMode.Peek() || wb.HexState == nil {
		return false
	}
	cur := wb.HexState.Data.Peek()
	off := wb.HexState.CursorOffset.Peek()
	if off < 0 || off >= len(cur) {
		return false
	}
	if wb.PreviewHexNibble.Peek() == 0 {
		wb.pushHexUndoSnapshot()
	}
	next := make([]byte, len(cur))
	copy(next, cur)
	if wb.PreviewHexNibble.Peek() == 0 {
		next[off] = (nib << 4) | (next[off] & 0x0f)
		wb.PreviewHexNibble.Set(1)
	} else {
		next[off] = (next[off] & 0xf0) | (nib & 0x0f)
		wb.PreviewHexNibble.Set(0)
		if off+1 < len(next) {
			wb.HexState.CursorOffset.Set(off + 1)
			wb.HexState.SelectEnd.Set(off + 1)
		}
	}
	wb.HexState.Data.Set(next)
	wb.recomputeHexDirty(next)
	return true
}

// CopySelectedHexBytes copies the active selection range in HexView as uppercase hex bytes or printable ASCII.
func (wb *Workbench) CopySelectedHexBytes(asASCII bool) {
	if wb.HexState == nil {
		return
	}
	raw := wb.HexState.Data.Peek()
	if len(raw) == 0 {
		return
	}
	lo, hi := wb.HexState.CursorOffset.Peek(), wb.HexState.SelectEnd.Peek()
	if lo > hi {
		lo, hi = hi, lo
	}
	if lo < 0 || lo >= len(raw) {
		lo, hi = 0, min(len(raw)-1, 4095)
	}
	if hi >= len(raw) {
		hi = len(raw) - 1
	}
	slice := raw[lo : hi+1]
	var sb strings.Builder
	if asASCII {
		sb.Grow(len(slice))
		for _, b := range slice {
			if b == '\n' || b == '\r' || b == '\t' || (b >= 0x20 && b <= 0x7e) {
				sb.WriteByte(b)
			} else {
				sb.WriteByte('.')
			}
		}
		wb.CopyTextToClipboard(fmt.Sprintf("%d ASCII byte(s)", len(slice)), sb.String())
		return
	}
	sb.Grow(len(slice) * 3)
	for i, b := range slice {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02X", b)
	}
	wb.CopyTextToClipboard(fmt.Sprintf("%d hex byte(s)", len(slice)), sb.String())
}

// parseHexOrRawBytes parses space/comma/colon-separated hex byte strings (e.g. "4D 5A 90 00" or "deadbeef")
// and falls back to literal UTF-8 bytes when the text is not valid hex byte pairs.
func parseHexOrRawBytes(raw string) []byte {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	onlyHex := true
	var hexDigits strings.Builder
	for _, r := range trimmed {
		switch {
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'):
			hexDigits.WriteRune(r)
		case r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ',' || r == ':':
		default:
			onlyHex = false
		}
	}
	if onlyHex && hexDigits.Len() >= 2 && hexDigits.Len()%2 == 0 {
		if decoded, err := hex.DecodeString(hexDigits.String()); err == nil && len(decoded) > 0 {
			return decoded
		}
	}
	return []byte(raw)
}

// PasteHexBytesFromClipboard overwrites bytes starting at HexState.CursorOffset from clipboard hex/text.
// Automatically activates Hex Edit Mode when the active archive is writable in-place.
func (wb *Workbench) PasteHexBytesFromClipboard() int {
	if wb.HexState == nil {
		return 0
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push(wb.tPeek("toast.readonly.title"), reason, feedback.ToneWarning)
		return 0
	}
	payload := parseHexOrRawBytes(wb.ReadClipboardText())
	if len(payload) == 0 {
		return 0
	}
	cur := wb.HexState.Data.Peek()
	if len(cur) == 0 {
		return 0
	}
	off := wb.HexState.CursorOffset.Peek()
	if off < 0 || off >= len(cur) {
		off = 0
	}
	if !wb.PreviewHexEditMode.Peek() {
		if len(wb.previewHexOrig) == 0 {
			wb.previewHexOrig = append([]byte(nil), cur...)
		}
		wb.PreviewHexEditMode.Set(true)
	}
	count := min(len(payload), len(cur)-off)
	if count <= 0 {
		return 0
	}
	wb.pushHexUndoSnapshot()
	next := make([]byte, len(cur))
	copy(next, cur)
	copy(next[off:off+count], payload[:count])
	wb.HexState.Data.Set(next)
	wb.PreviewHexNibble.Set(0)
	wb.HexState.CursorOffset.Set(off)
	wb.HexState.SelectEnd.Set(off + count - 1)
	wb.recomputeHexDirty(next)
	wb.ToastMgr.Push(wb.tPeek("toast.pasted_hex.title"), wb.tPeek("toast.pasted_hex.msg", count, off), feedback.ToneSuccess)
	return count
}

// RevertPreviewEdits discards unsaved edits in either Text Edit mode or Hex Edit mode.
func (wb *Workbench) RevertPreviewEdits() {
	switch wb.PreviewKind.Peek() {
	case PreviewEdit:
		wb.PreviewEditText.Set(wb.PreviewEditOrig.Peek())
		wb.ToastMgr.Push("Reverted Changes", "Restored original file content", feedback.ToneNeutral)
	case PreviewHex:
		if len(wb.previewHexOrig) > 0 && wb.HexState != nil {
			wb.pushHexUndoSnapshot()
			cp := make([]byte, len(wb.previewHexOrig))
			copy(cp, wb.previewHexOrig)
			wb.HexState.SetData(cp)
		}
		wb.PreviewHexDirty.Set(map[int]bool{})
		wb.PreviewHexNibble.Set(0)
		wb.ToastMgr.Push("Reverted Bytes", "Restored original binary bytes", feedback.ToneNeutral)
	}
}

// SavePreviewEditToArchive writes modified text or binary bytes from Preview Edit / Hex Edit mode
// atomically back into the currently mounted writable archive and reloads the entry preview.
func (wb *Workbench) SavePreviewEditToArchive() {
	fid := wb.FocusedID.Peek()
	if fid < 0 {
		return
	}
	e, ok := wb.Session.EntryAt(vfs.EntryID(fid))
	if !ok {
		return
	}
	writable, _, reason := wb.Session.CanMutateInPlace()
	if !writable {
		wb.ToastMgr.Push("Read-Only Archive", reason, feedback.ToneWarning)
		return
	}

	kind := wb.PreviewKind.Peek()
	var payload []byte
	switch kind {
	case PreviewEdit:
		payload = []byte(wb.PreviewEditText.Peek())
	case PreviewHex:
		if wb.HexState == nil {
			return
		}
		raw := wb.HexState.Data.Peek()
		payload = make([]byte, len(raw))
		copy(payload, raw)
	default:
		return
	}

	entryPath := strings.Trim(e.Path, "/")
	ctx, seq := wb.beginLoadOperation("Saving "+path.Base(entryPath), "Writing edited entry into archive...")
	run := func() {
		err := wb.Session.UpdateEntryBytesInActive(ctx, entryPath, payload, wb.InteractivePasswordProvider(), func(p engine.LoadProgress) {
			wb.updateLoadProgress(seq, p)
		})
		if !wb.finishLoadOperation(seq) {
			return
		}
		wb.postUI(func() {
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					wb.ToastMgr.Push("Save Failed", err.Error(), feedback.ToneDanger)
				}
				return
			}
			curDir := wb.CurrentDir.Peek()
			wb.afterLayerChangedKeepHistory(curDir)
			if updated, found := wb.Session.FindEntryByPath(entryPath); found {
				wb.FocusedID.Set(int(updated.ID))
				wb.SelectedRow.Set(fmt.Sprintf("id:%d", updated.ID))
				if kind == PreviewEdit {
					wb.PreviewEditOrig.Set(string(payload))
					wb.PreviewText.Set(capPreviewTextForInstantUI(payload))
				} else if kind == PreviewHex {
					wb.previewHexOrig = append([]byte(nil), payload...)
					wb.clearHexHistory()
					wb.PreviewHexDirty.Set(map[int]bool{})
					wb.PreviewHexNibble.Set(0)
					if wb.HexState != nil {
						wb.HexState.Data.Set(append([]byte(nil), payload...))
					}
				}
			}
			wb.StatusText.Set(fmt.Sprintf("Saved %s (%s) into archive", entryPath, explorer.FormatSize(int64(len(payload)))))
			wb.ToastMgr.Push("Saved to Archive", fmt.Sprintf("Updated %s (%s)", path.Base(entryPath), explorer.FormatSize(int64(len(payload)))), feedback.ToneSuccess)
		})
	}

	if wb.MainWin == nil {
		run()
		return
	}
	go run()
}

// LoadPreviewASCIIAsync streams up to 64 KiB of entry id as readable ASCII/text (smart text/Markdown/JSON
// for text files, or printable ASCII rendering for binary files) off the UI thread.
func (wb *Workbench) LoadPreviewASCIIAsync(id vfs.EntryID) {
	wb.PreviewHexEditMode.Set(false)
	wb.loadPreview(id, previewModeForceASCII, wb.MainWin != nil)
}

// LoadPreviewForceAsync forces the asynchronous background worker + postUI delivery path (used by regression tests).
func (wb *Workbench) LoadPreviewForceAsync(id vfs.EntryID, forceHex bool) <-chan struct{} {
	mode := previewModeAuto
	if forceHex {
		mode = previewModeForceHex
	}
	return wb.loadPreview(id, mode, true)
}

func isPreviewImageExt(ext string) bool {
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg":
		return true
	default:
		return false
	}
}

func (wb *Workbench) loadPreview(id vfs.EntryID, mode previewLoadMode, async bool) <-chan struct{} {
	wb.FocusedID.Set(int(id))
	if wb.previewLastID != int(id) {
		wb.previewLastID = int(id)
		wb.PreviewSearchQuery.Set("")
		wb.PreviewSearchMatchIdx.Set(0)
		wb.PreviewJSONFilter.Set("")
		wb.PreviewHexEditMode.Set(false)
		wb.PreviewHexDirty.Set(map[int]bool{})
		wb.PreviewHexNibble.Set(0)
		wb.previewHexOrig = nil
	}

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

	readLimit := int64(maxTextPreviewRenderBytes)
	wantImage := false
	if mode == previewModeEditText || mode == previewModeEditHex {
		readLimit = maxEditableEntryBytes
	} else if e, ok := wb.Session.EntryAt(id); ok {
		ext := strings.ToLower(path.Ext(e.Path))
		if mode == previewModeAuto && !e.IsDir() && !e.IsSymlink() {
			if isPreviewImageExt(ext) {
				wantImage = true
				readLimit = maxImagePreviewBytes
			} else if isRichDocumentExt(ext) {
				readLimit = maxEditableEntryBytes
			}
		}
	}

	readAndDecode := func() (data []byte, entry vfs.Entry, isBin bool, imgSrc ui.ImageSource, imgInfo string, err error) {
		data, entry, isBin, err = wb.Session.ReadEntryPreviewWithLimit(pCtx, id, readLimit)
		if err != nil || !wantImage || len(data) == 0 {
			return data, entry, isBin, nil, "", err
		}
		// Decode image off the UI thread so large bitmaps/SVGs never stall frame rendering.
		decoded, decErr := ui.DecodeImage(data)
		if decErr == nil && decoded != nil {
			w, h := ui.ImageSize(decoded)
			if w > 0 && h > 0 {
				extLbl := strings.ToUpper(strings.TrimPrefix(path.Ext(entry.Path), "."))
				imgInfo = fmt.Sprintf("%.0fx%.0f px · %s · %s", w, h, extLbl, explorer.FormatSize(int64(len(data))))
				return data, entry, isBin, decoded, imgInfo, nil
			}
		}
		return data, entry, isBin, nil, "", nil
	}

	doneCh := make(chan struct{})
	if !async {
		data, entry, isBin, imgSrc, imgInfo, err := readAndDecode()
		cancel()
		wb.previewMu.Lock()
		if wb.previewSeq == seq {
			wb.previewCancel = nil
		}
		wb.previewMu.Unlock()
		wb.PreviewLoading.Set(false)
		wb.applyPreviewResult(id, data, entry, isBin, mode, imgSrc, imgInfo, err)
		close(doneCh)
		return doneCh
	}

	if e, ok := wb.Session.EntryAt(id); ok {
		wb.PreviewTitle.Set("Loading " + e.Path + " ...")
	}
	wb.PreviewLoading.Set(true)

	go func() {
		defer close(doneCh)
		data, entry, isBin, imgSrc, imgInfo, err := readAndDecode()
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
			wb.applyPreviewResult(id, data, entry, isBin, mode, imgSrc, imgInfo, err)
		})
	}()
	return doneCh
}

func formatBinaryAsPrintableASCII(data []byte) string {
	if len(data) > maxTextPreviewRenderBytes {
		data = data[:maxTextPreviewRenderBytes]
	}
	var sb strings.Builder
	sb.Grow(len(data))
	for _, b := range data {
		switch {
		case b == '\n' || b == '\r' || b == '\t':
			sb.WriteByte(b)
		case b >= 0x20 && b <= 0x7e:
			sb.WriteByte(b)
		default:
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func capPreviewTextForInstantUI(data []byte) string {
	if len(data) <= maxTextPreviewRenderBytes {
		return string(data)
	}
	cut := maxTextPreviewRenderBytes
	for cut > 0 && !utf8.RuneStart(data[cut]) {
		cut--
	}
	return string(data[:cut]) + "\n\n--- [Preview truncated at 64 KB to keep UI & Float/Restore instant; switch to Hex or Extract for full file] ---"
}

func (wb *Workbench) applyPreviewResult(
	id vfs.EntryID,
	data []byte,
	entry vfs.Entry,
	isBin bool,
	mode previewLoadMode,
	imgSrc ui.ImageSource,
	imgInfo string,
	err error,
) {
	wb.FocusedID.Set(int(id))
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		wb.PreviewImageSrc.Set(nil)
		wb.PreviewImageInfo.Set("")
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

	if mode == previewModeEditText {
		wb.PreviewImageSrc.Set(nil)
		wb.PreviewImageInfo.Set("")
		wb.PreviewHexEditMode.Set(false)
		fullText := string(data)
		wb.PreviewLang.Set(detectCodeLanguage(strings.ToLower(path.Ext(entry.Path))))
		wb.PreviewText.Set(capPreviewTextForInstantUI(data))
		wb.PreviewEditOrig.Set(fullText)
		wb.PreviewEditText.Set(fullText)
		wb.PreviewKind.Set(PreviewEdit)
		return
	}

	if mode == previewModeEditHex {
		wb.PreviewImageSrc.Set(nil)
		wb.PreviewImageInfo.Set("")
		cp := append([]byte(nil), data...)
		wb.previewHexOrig = append([]byte(nil), data...)
		wb.HexState.SetData(cp)
		wb.PreviewHexDirty.Set(map[int]bool{})
		wb.PreviewHexNibble.Set(0)
		wb.PreviewHexEditMode.Set(true)
		wb.PreviewKind.Set(PreviewHex)
		return
	}

	if mode == previewModeForceHex {
		wb.PreviewImageSrc.Set(nil)
		wb.PreviewImageInfo.Set("")
		wb.PreviewHexEditMode.Set(false)
		wb.PreviewHexDirty.Set(map[int]bool{})
		wb.PreviewHexNibble.Set(0)
		hexBytes := data
		if len(hexBytes) > maxTextPreviewRenderBytes {
			hexBytes = hexBytes[:maxTextPreviewRenderBytes]
		}
		wb.HexState.SetData(hexBytes)
		wb.PreviewKind.Set(PreviewHex)
		return
	}

	if imgSrc != nil {
		wb.PreviewImageSrc.Set(imgSrc)
		wb.PreviewImageInfo.Set(imgInfo)
		wb.PreviewKind.Set(PreviewImage)
		return
	}
	wb.PreviewImageSrc.Set(nil)
	wb.PreviewImageInfo.Set("")

	ext := strings.ToLower(path.Ext(entry.Path))
	if mode == previewModeAuto && !entry.IsSymlink() && (isRichDocumentExt(ext) || ext == ".svg") {
		if rKind, rLang, rText, rInfo, ok := ExtractRichDocumentPreview(ext, data); ok {
			if rInfo != "" {
				wb.PreviewTitle.Set(fmt.Sprintf("%s (%s)", entry.Path, rInfo))
			}
			wb.PreviewLang.Set(rLang)
			wb.PreviewText.Set(rText)
			wb.PreviewKind.Set(rKind)
			return
		}
	}

	looksBinary := isBin || ext == ".bin" || ext == ".so" || ext == ".exe" || ext == ".o" || ext == ".zst" || ext == ".gz"
	switch {
	case entry.IsSymlink():
		wb.PreviewKind.Set(PreviewCode)
		wb.PreviewLang.Set("sh")
		wb.PreviewText.Set(fmt.Sprintf("# Symbolic Link\n%s -> %s", entry.Path, entry.LinkTarget))
	case looksBinary && (mode == previewModeForceASCII || mode == previewModeForceSource):
		wb.PreviewLang.Set("ascii")
		wb.PreviewText.Set(formatBinaryAsPrintableASCII(data))
		wb.PreviewKind.Set(PreviewCode)
	case looksBinary:
		hexBytes := data
		if len(hexBytes) > maxTextPreviewRenderBytes {
			hexBytes = hexBytes[:maxTextPreviewRenderBytes]
		}
		wb.HexState.SetData(hexBytes)
		wb.PreviewKind.Set(PreviewHex)
	case mode == previewModeForceSource:
		wb.PreviewLang.Set(detectCodeLanguage(ext))
		wb.PreviewText.Set(capPreviewTextForInstantUI(data))
		wb.PreviewKind.Set(PreviewCode)
	case ext == ".md" || ext == ".markdown":
		wb.PreviewText.Set(capPreviewTextForInstantUI(data))
		wb.PreviewKind.Set(PreviewMarkdown)
	case ext == ".json":
		wb.PreviewText.Set(capPreviewTextForInstantUI(data))
		wb.PreviewKind.Set(PreviewJSON)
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
	case ".toml", ".ini", ".conf":
		return "toml"
	case ".yaml", ".yml":
		return "yaml"
	case ".json":
		return "json"
	case ".xml", ".svg", ".html", ".htm":
		return "xml"
	case ".md", ".markdown":
		return "markdown"
	case ".sh", ".bash", ".zsh":
		return "shell"
	case ".sql":
		return "sql"
	case ".js", ".ts", ".jsx", ".tsx":
		return "js"
	case ".py":
		return "python"
	case ".rs":
		return "rust"
	case ".c", ".h", ".cpp", ".hpp", ".cc":
		return "c"
	case ".css":
		return "css"
	default:
		return "text"
	}
}

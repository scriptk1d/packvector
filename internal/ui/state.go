// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/hexview"
	"github.com/scriptk1d/nothing/keymap"
	"github.com/scriptk1d/nothing/layout"
	"github.com/scriptk1d/nothing/palette"
	"github.com/scriptk1d/nothing/theme"
	"github.com/scriptk1d/nothing/transfer"
	"github.com/scriptk1d/nothing/tree"
	"github.com/scriptk1d/nothing/window"
	"github.com/scriptk1d/nothing/zoom"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/internal/i18n"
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

// PreferencesState holds persisted user settings signals.
type PreferencesState struct {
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
}

func newPreferencesState(defCfg UserSettings) PreferencesState {
	return PreferencesState{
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
	}
}

// NativeDialogHooks holds pluggable OS file/folder dialog callbacks overridable in headless tests.
type NativeDialogHooks struct {
	PickOpenArchive      func() (string, error)
	PickExtractDir       func(defaultDir string) (string, error)
	PickPackFiles        func() ([]string, error)
	PickPackFolder       func() (string, error)
	PickSaveArchive      func(defaultPath string) (string, error)
	PickYAMLFile         func() (string, error)
	PickSaveYAMLFile     func(defaultPath string) (string, error)
	PickExportSHA256Path func(defaultPath string) (string, error)
}

// Workbench composes domain controllers, reactive signals, panel layout managers, and native dialog hooks.
type Workbench struct {
	Session    *engine.Session
	MainWin    *mygo.Window
	UICtx      *ui.Context
	postUIHook func(func())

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
	ActiveView      *ui.Signal[string]
	Language        *ui.Signal[string]
	ToolbarTier     *ui.Signal[string]
	ArchiveEpoch    *ui.Signal[uint64]
	RulesEpoch      *ui.Signal[uint64]
	NavEpoch        *ui.Signal[uint64]
	WinMaximized    *ui.Signal[bool]
	toolbarTierMu   sync.Mutex
	lastToolbarTier string

	ToastTTL       time.Duration
	toastTimerMu   sync.Mutex
	toastScheduled map[string]*time.Timer
	toastClosed    bool

	DrawerOpen        *ui.Signal[bool]
	CloseGuardModal   *ui.Signal[bool]
	NotificationsOpen *ui.Signal[bool]
	StatusText        *ui.Signal[string]
	ThroughputMB      *ui.Signal[float64]
	RateHistory       *ui.Signal[[]float64]

	BrowserState
	PreviewControllerState
	TransferModalState
	AuditRuleState
	ToolsState
	PreferencesState
	NativeDialogHooks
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

		ActiveView:      ui.NewSignal(startView),
		Language:        ui.NewSignal(defCfg.Language),
		ToolbarTier:     ui.NewSignal("wide"),
		lastToolbarTier: "wide",
		ArchiveEpoch:    ui.NewSignal[uint64](1),
		RulesEpoch:      ui.NewSignal[uint64](1),
		NavEpoch:        ui.NewSignal[uint64](1),
		WinMaximized:    ui.NewSignal(false),

		ToastTTL:       3 * time.Second,
		toastScheduled: make(map[string]*time.Timer),

		DrawerOpen:        ui.NewSignal(false),
		CloseGuardModal:   ui.NewSignal(false),
		NotificationsOpen: ui.NewSignal(false),
		StatusText:        ui.NewSignal(i18n.T(defCfg.Language, "status.ready")),
		ThroughputMB:      ui.NewSignal(0.0),
		RateHistory:       ui.NewSignalFunc([]float64{0, 0, 0, 0, 0, 0, 0, 0}, slices.Equal),

		BrowserState:           newBrowserState(startView, cwd, defCfg),
		PreviewControllerState: newPreviewControllerState(),
		TransferModalState:     newTransferModalState(initialArchivePath, defCfg),
		AuditRuleState:         newAuditRuleState(),
		ToolsState:             newToolsState(),
		PreferencesState:       newPreferencesState(defCfg),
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
		wb.DropChoiceModal.Peek() ||
		wb.AboutModal.Peek() ||
		wb.Updater.PackagePickerOpen.Peek() ||
		wb.Updater.RestartModalOpen.Peek() ||
		wb.LoadingActive.Peek()
}

// --- Navigation History (Back / Forward / Up + Mouse Side Buttons) ---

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
	} else if wb.postUIHook != nil {
		wb.postUIHook(fn)
	} else {
		fn()
	}
}

// HasUnsavedPreviewEdits reports whether the in-place text or hex editor has unsaved changes (UI5).
func (wb *Workbench) HasUnsavedPreviewEdits() bool {
	if wb == nil {
		return false
	}
	if wb.PreviewEditText != nil && wb.PreviewEditOrig != nil && wb.PreviewEditText.Peek() != wb.PreviewEditOrig.Peek() {
		return true
	}
	if wb.PreviewHexDirty != nil && len(wb.PreviewHexDirty.Peek()) > 0 {
		return true
	}
	return false
}

// HasActiveWork reports whether any background task or unsaved preview edit would be lost on close (UI3/UI5).
func (wb *Workbench) HasActiveWork() bool {
	if wb == nil {
		return false
	}
	if wb.TransferActive.Peek() || wb.LoadingActive.Peek() || wb.AuditRunning.Peek() {
		return true
	}
	if wb.Updater != nil && (wb.Updater.Downloading.Peek() || wb.Updater.Applying.Peek()) {
		return true
	}
	return wb.HasUnsavedPreviewEdits()
}

// RequestCloseWorkbench guards closing the window when active tasks or unsaved edits exist (UI3/UI5).
// Returns true when it is safe to close immediately, or false after opening CloseGuardModal.
func (wb *Workbench) RequestCloseWorkbench() bool {
	if wb.HasActiveWork() {
		wb.CloseGuardModal.Set(true)
		return false
	}
	return true
}

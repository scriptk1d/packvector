// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/theme"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/i18n"
	"github.com/scriptk1d/packvector/internal/security"
	"github.com/scriptk1d/packvector/pkg/simd"
	"github.com/scriptk1d/packvector/pkg/updater"
)

const maxRecentArchives = 16

// RecentArchiveItem tracks a recently opened archive for the Welcome Canvas and Archive -> Open Recent menu.
type RecentArchiveItem struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	FormatID  string `json:"format_id,omitempty"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	OpenedAt  int64  `json:"opened_at"`
	Pinned    bool   `json:"pinned,omitempty"`
}

// UserSettings represents persistent user preferences stored as JSON in os.UserConfigDir()/packvector/settings.json.
type UserSettings struct {
	Language       string `json:"language"`
	ThemeName      string `json:"theme_name"`
	ZoomPercent    int    `json:"zoom_percent"`
	DefaultPreview string `json:"default_preview"`
	ShowParentRow  bool   `json:"show_parent_row"`
	ConfirmDelete  bool   `json:"confirm_delete"`

	SmartRoot      bool   `json:"smart_root"`
	ConflictPolicy string `json:"conflict_policy"`
	WorkerThreads  int    `json:"worker_threads"`
	MaxBombRatio   int    `json:"max_bomb_ratio"`

	DefaultFormat string `json:"default_format"`
	DefaultSpeed  string `json:"default_speed"`
	DefaultSplit  string `json:"default_split"`

	DefaultCharset   string              `json:"default_charset"`
	AutoScanYAML     bool                `json:"auto_scan_yaml"`
	StrictThreats    bool                `json:"strict_threats"`
	DeepAuditLimit   int                 `json:"deep_audit_limit"`
	UpdateChannel    string              `json:"update_channel"`
	AutoCheckUpdates bool                `json:"auto_check_updates"`
	RecentArchives   []RecentArchiveItem `json:"recent_archives,omitempty"`
}

// DefaultUserSettings returns clean out-of-the-box defaults for PackVector.
func DefaultUserSettings() UserSettings {
	return UserSettings{
		Language:         i18n.LangAuto,
		ThemeName:        "Catppuccin Mocha",
		ZoomPercent:      100,
		DefaultPreview:   "collapsed",
		ShowParentRow:    true,
		ConfirmDelete:    true,
		SmartRoot:        true,
		ConflictPolicy:   "overwrite",
		WorkerThreads:    0,
		MaxBombRatio:     200,
		DefaultFormat:    "tar.zst",
		DefaultSpeed:     "balanced",
		DefaultSplit:     "0",
		DefaultCharset:   charset.EncodingAuto,
		AutoScanYAML:     true,
		StrictThreats:    false,
		DeepAuditLimit:   2000,
		UpdateChannel:    string(updater.ChannelStable),
		AutoCheckUpdates: true,
	}
}

// DefaultSettingsFilePath resolves the platform user config path for PackVector settings.
func DefaultSettingsFilePath() string {
	dir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return ""
	}
	return filepath.Join(dir, "packvector", "settings.json")
}

// DefaultCustomRulesFilePath resolves the platform user config path for persisted custom/edited YAML malware rules.
func DefaultCustomRulesFilePath() string {
	dir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return ""
	}
	return filepath.Join(dir, "packvector", "custom-rules.yaml")
}

// LoadSettingsFromFile loads UserSettings from path, falling back cleanly to DefaultUserSettings on missing/invalid files.
func LoadSettingsFromFile(filePath string) UserSettings {
	cfg := DefaultUserSettings()
	if strings.TrimSpace(filePath) == "" {
		return cfg
	}
	raw, err := os.ReadFile(filePath)
	if err != nil || len(raw) == 0 {
		return cfg
	}
	_ = json.Unmarshal(raw, &cfg)
	if cfg.Language == "" {
		cfg.Language = i18n.LangAuto
	}
	if cfg.ZoomPercent < 70 || cfg.ZoomPercent > 200 {
		cfg.ZoomPercent = 100
	}
	if cfg.MaxBombRatio < 20 {
		cfg.MaxBombRatio = 200
	}
	if cfg.DefaultFormat == "" {
		cfg.DefaultFormat = "tar.zst"
	}
	if cfg.DefaultSpeed == "" {
		cfg.DefaultSpeed = "balanced"
	}
	if cfg.DefaultSplit == "" {
		cfg.DefaultSplit = "0"
	}
	if cfg.ConflictPolicy == "" {
		cfg.ConflictPolicy = "overwrite"
	}
	if cfg.DefaultPreview == "" {
		cfg.DefaultPreview = "collapsed"
	}
	if cfg.DefaultCharset == "" {
		cfg.DefaultCharset = charset.EncodingAuto
	}
	if len(cfg.RecentArchives) > maxRecentArchives {
		cfg.RecentArchives = cfg.RecentArchives[:maxRecentArchives]
	}
	cfg.UpdateChannel = string(updater.NormalizeChannel(cfg.UpdateChannel))
	return cfg
}

// SaveSettingsToFile writes cfg atomically to filePath when non-empty.
func SaveSettingsToFile(filePath string, cfg UserSettings) error {
	if strings.TrimSpace(filePath) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := filePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filePath)
}

// SnapshotUserSettings reads the current live reactive setting signals into a serializable UserSettings struct.
func (wb *Workbench) SnapshotUserSettings() UserSettings {
	workers, _ := strconv.Atoi(wb.SettingWorkerThreads.Peek())
	bomb, _ := strconv.Atoi(wb.SettingBombRatio.Peek())
	if bomb < 20 {
		bomb = 200
	}
	auditLim, _ := strconv.Atoi(wb.SettingDeepAuditLimit.Peek())
	var recents []RecentArchiveItem
	if wb.RecentArchives != nil {
		recents = slices.Clone(wb.RecentArchives.Peek())
	}
	return UserSettings{
		Language:         wb.Language.Peek(),
		ThemeName:        wb.ThemeMgr.Name.Peek(),
		ZoomPercent:      wb.ZoomCtrl.Percent.Peek(),
		DefaultPreview:   wb.SettingDefaultPreview.Peek(),
		ShowParentRow:    wb.SettingShowParentRow.Peek(),
		ConfirmDelete:    wb.SettingConfirmDelete.Peek(),
		SmartRoot:        wb.ExtractSmartRoot.Peek(),
		ConflictPolicy:   wb.SettingConflictPolicy.Peek(),
		WorkerThreads:    max(workers, 0),
		MaxBombRatio:     bomb,
		DefaultFormat:    wb.SettingDefaultFormat.Peek(),
		DefaultSpeed:     wb.SettingDefaultSpeed.Peek(),
		DefaultSplit:     wb.SettingDefaultSplit.Peek(),
		DefaultCharset:   wb.SettingDefaultCharset.Peek(),
		AutoScanYAML:     wb.SettingAutoScanYAML.Peek(),
		StrictThreats:    wb.SettingStrictThreats.Peek(),
		DeepAuditLimit:   max(auditLim, 0),
		UpdateChannel:    string(wb.EffectiveUpdateChannel()),
		AutoCheckUpdates: wb.SettingAutoCheckUpdates == nil || wb.SettingAutoCheckUpdates.Peek(),
		RecentArchives:   recents,
	}
}

// ApplyLoadedSettings pushes a UserSettings snapshot into Workbench signals and engine runtime preferences.
func (wb *Workbench) ApplyLoadedSettings(cfg UserSettings) {
	if cfg.Language != "" {
		wb.Language.Set(i18n.Normalize(cfg.Language))
		if wb.Session == nil || !wb.Session.HasActive() {
			wb.StatusText.Set(wb.tPeek("status.ready"))
		}
		if wb.PreviewKind != nil && wb.PreviewKind.Peek() == PreviewEmpty {
			wb.PreviewTitle.Set(wb.tPeek("preview.no_selection"))
		}
	}
	if cfg.ThemeName != "" {
		wb.ThemeMgr.SetByName(cfg.ThemeName)
	}
	if cfg.ZoomPercent >= 70 && cfg.ZoomPercent <= 200 {
		wb.ZoomCtrl.Set(cfg.ZoomPercent)
	}
	wb.SettingDefaultPreview.Set(cfg.DefaultPreview)
	wb.PreviewPreferFloat.Set(cfg.DefaultPreview == "float")
	wb.SettingShowParentRow.Set(cfg.ShowParentRow)
	wb.SettingConfirmDelete.Set(cfg.ConfirmDelete)

	wb.ExtractSmartRoot.Set(cfg.SmartRoot)
	wb.SettingConflictPolicy.Set(cfg.ConflictPolicy)
	wb.SettingWorkerThreads.Set(strconv.Itoa(max(cfg.WorkerThreads, 0)))
	wb.SettingBombRatio.Set(strconv.Itoa(max(cfg.MaxBombRatio, 100)))

	wb.SettingDefaultFormat.Set(cfg.DefaultFormat)
	wb.PackPreset.Set(cfg.DefaultFormat)
	wb.SettingDefaultSpeed.Set(cfg.DefaultSpeed)
	wb.PackSpeed.Set(cfg.DefaultSpeed)
	wb.SettingDefaultSplit.Set(cfg.DefaultSplit)
	if wb.PackSplitSize != nil {
		wb.PackSplitSize.Set(cfg.DefaultSplit)
	}

	wb.SettingDefaultCharset.Set(cfg.DefaultCharset)
	wb.SettingAutoScanYAML.Set(cfg.AutoScanYAML)
	wb.SettingStrictThreats.Set(cfg.StrictThreats)
	wb.SettingDeepAuditLimit.Set(strconv.Itoa(max(cfg.DeepAuditLimit, 0)))
	if wb.SettingUpdateChannel != nil {
		wb.SettingUpdateChannel.Set(string(updater.NormalizeChannel(cfg.UpdateChannel)))
	}
	if wb.SettingAutoCheckUpdates != nil {
		wb.SettingAutoCheckUpdates.Set(cfg.AutoCheckUpdates)
	}
	if wb.RecentArchives != nil && cfg.RecentArchives != nil {
		wb.RecentArchives.Set(slices.Clone(cfg.RecentArchives))
	}

	wb.syncEngineFromSettings()
}

// RecordRecentArchive inserts or bumps an archive in the persisted RecentArchives list (capped at 16).
func (wb *Workbench) RecordRecentArchive(archivePath, formatID string, sizeBytes int64) {
	clean := filepath.Clean(strings.TrimSpace(archivePath))
	if clean == "" || clean == "." || wb.RecentArchives == nil {
		return
	}
	cur := slices.Clone(wb.RecentArchives.Peek())
	var pinned bool
	filtered := make([]RecentArchiveItem, 0, len(cur)+1)
	for _, it := range cur {
		if filepath.Clean(it.Path) == clean {
			pinned = it.Pinned
			continue
		}
		filtered = append(filtered, it)
	}
	item := RecentArchiveItem{
		Path:      clean,
		Name:      filepath.Base(clean),
		FormatID:  strings.ToUpper(strings.TrimSpace(formatID)),
		SizeBytes: sizeBytes,
		OpenedAt:  time.Now().Unix(),
		Pinned:    pinned,
	}
	next := sortAndCapRecentArchives(append([]RecentArchiveItem{item}, filtered...))
	wb.RecentArchives.Set(next)
	if wb.SettingsPath != "" {
		_ = SaveSettingsToFile(wb.SettingsPath, wb.SnapshotUserSettings())
	}
}

// TogglePinRecentArchive pins or unpins a recent archive entry and persists settings.
func (wb *Workbench) TogglePinRecentArchive(archivePath string) {
	if wb.RecentArchives == nil {
		return
	}
	clean := filepath.Clean(strings.TrimSpace(archivePath))
	cur := slices.Clone(wb.RecentArchives.Peek())
	changed := false
	for i := range cur {
		if filepath.Clean(cur[i].Path) == clean {
			cur[i].Pinned = !cur[i].Pinned
			changed = true
			break
		}
	}
	if !changed {
		return
	}
	wb.RecentArchives.Set(sortAndCapRecentArchives(cur))
	if wb.SettingsPath != "" {
		_ = SaveSettingsToFile(wb.SettingsPath, wb.SnapshotUserSettings())
	}
}

// RemoveRecentArchive removes a single path from RecentArchives and persists settings.
func (wb *Workbench) RemoveRecentArchive(archivePath string) {
	if wb.RecentArchives == nil {
		return
	}
	clean := filepath.Clean(strings.TrimSpace(archivePath))
	cur := wb.RecentArchives.Peek()
	next := make([]RecentArchiveItem, 0, len(cur))
	for _, it := range cur {
		if filepath.Clean(it.Path) != clean {
			next = append(next, it)
		}
	}
	wb.RecentArchives.Set(next)
	if wb.SettingsPath != "" {
		_ = SaveSettingsToFile(wb.SettingsPath, wb.SnapshotUserSettings())
	}
}

// ClearRecentArchives clears all entries from RecentArchives and persists settings.
func (wb *Workbench) ClearRecentArchives() {
	if wb.RecentArchives == nil {
		return
	}
	wb.RecentArchives.Set(nil)
	if wb.SettingsPath != "" {
		_ = SaveSettingsToFile(wb.SettingsPath, wb.SnapshotUserSettings())
	}
}

func sortAndCapRecentArchives(items []RecentArchiveItem) []RecentArchiveItem {
	slices.SortStableFunc(items, func(a, b RecentArchiveItem) int {
		if a.Pinned != b.Pinned {
			if a.Pinned {
				return -1
			}
			return 1
		}
		if a.OpenedAt != b.OpenedAt {
			if a.OpenedAt > b.OpenedAt {
				return -1
			}
			return 1
		}
		return 0
	})
	if len(items) > maxRecentArchives {
		items = items[:maxRecentArchives]
	}
	return items
}

func (wb *Workbench) syncEngineFromSettings() {
	bomb, _ := strconv.Atoi(wb.SettingBombRatio.Peek())
	if bomb < 20 {
		bomb = 200
	}
	workers, _ := strconv.Atoi(wb.SettingWorkerThreads.Peek())
	wb.Session.SetEnginePreferences(
		float64(bomb),
		wb.SettingAutoScanYAML.Peek(),
		wb.SettingDefaultCharset.Peek(),
		max(workers, 0),
	)
}

// ApplyAndSaveSettings synchronizes live signals to the archive engine and persists settings.json if configured.
func (wb *Workbench) ApplyAndSaveSettings() {
	wb.PreviewPreferFloat.Set(wb.SettingDefaultPreview.Peek() == "float")
	wb.PackPreset.Set(wb.SettingDefaultFormat.Peek())
	wb.PackSpeed.Set(wb.SettingDefaultSpeed.Peek())
	if wb.PackSplitSize != nil {
		wb.PackSplitSize.Set(wb.SettingDefaultSplit.Peek())
	}
	wb.syncEngineFromSettings()
	if wb.SettingsPath != "" {
		_ = SaveSettingsToFile(wb.SettingsPath, wb.SnapshotUserSettings())
	}
}

// ResetSettingsToDefaults restores factory defaults and saves them.
func (wb *Workbench) ResetSettingsToDefaults() {
	wb.ApplyLoadedSettings(DefaultUserSettings())
	wb.ApplyAndSaveSettings()
	wb.ToastMgr.Push(wb.tPeek("toast.settings_reset.title"), wb.tPeek("toast.settings_reset.msg"), feedback.ToneSuccess)
}

func (wb *Workbench) buildConflictResolver() security.ConflictResolver {
	switch strings.ToLower(strings.TrimSpace(wb.SettingConflictPolicy.Peek())) {
	case "skip", "identical":
		return func(_ context.Context, _ string) (security.ConflictAction, error) {
			return security.ConflictSkip, nil
		}
	case "autorename", "rename":
		return func(_ context.Context, _ string) (security.ConflictAction, error) {
			return security.ConflictAutoRename, nil
		}
	case "rename_existing":
		return func(_ context.Context, _ string) (security.ConflictAction, error) {
			return security.ConflictAutoRenameExisting, nil
		}
	case "abort":
		return func(_ context.Context, _ string) (security.ConflictAction, error) {
			return security.ConflictAbort, nil
		}
	default:
		return func(_ context.Context, _ string) (security.ConflictAction, error) {
			return security.ConflictOverwrite, nil
		}
	}
}

// speedPresetToLevel maps the 5-tier compression preset to an integer compression level.
func speedPresetToLevel(code string) int {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "store":
		return 0
	case "fast":
		return 2
	case "maximum":
		return 7
	case "ultra":
		return 9
	default:
		return 5
	}
}

func resolveSplitVolumeBytes(preset, customMB string) int64 {
	if strings.EqualFold(strings.TrimSpace(preset), "custom") {
		mb, err := strconv.ParseInt(strings.TrimSpace(customMB), 10, 64)
		if err != nil || mb <= 0 {
			return 0
		}
		return mb << 20
	}
	return parseSplitVolumeBytes(preset)
}

// parseSplitVolumeBytes translates a human preset ("0", "100M", "700M", "2G", "4G"/"4092M", "4480M") into byte size.
// Note: "4G" and "4092M" use 4092 MiB (FAT32-safe limit < 4 GiB).
func parseSplitVolumeBytes(code string) int64 {
	raw := strings.ToUpper(strings.TrimSpace(code))
	switch raw {
	case "", "0":
		return 0
	case "100M":
		return 100 << 20
	case "700M":
		return 700 << 20
	case "2G":
		return 2 << 30
	case "4G", "4092M":
		return 4092 << 20
	case "4480M":
		return 4480 << 20
	}
	if strings.HasSuffix(raw, "M") {
		if mb, err := strconv.ParseInt(strings.TrimSuffix(raw, "M"), 10, 64); err == nil && mb > 0 {
			return mb << 20
		}
	}
	if strings.HasSuffix(raw, "G") {
		if gb, err := strconv.ParseInt(strings.TrimSuffix(raw, "G"), 10, 64); err == nil && gb > 0 {
			return gb << 30
		}
	}
	if mb, err := strconv.ParseInt(raw, 10, 64); err == nil && mb > 0 {
		return mb << 20
	}
	return 0
}

// renderSettingsView renders the dedicated composable Settings Panel (dockable, floatable, or full workspace tab).
func (wb *Workbench) renderSettingsView() {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Overflow(s.Clip),
	).Children(func() {
		// Settings Header Bar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(38),
			s.Shrink(0),
			s.Padding(0, 12),
			s.Gap(8),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
				ui.Icon(icons.Settings).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
				ui.Text(func() string { return wb.t("settings.title") }).
					Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
			})
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
					renderSquareToolbarButton(wb.tPeek("settings.reset_defaults"), wb.tPeek("settings.reset_defaults"), icons.Refresh, false, func() {
						wb.ResetSettingsToDefaults()
					})
					ui.ButtonBase().
						Label("Close Settings").
						Tooltip(wb.tPeek("settings.back_browser")+" (Esc)").
						OnClick(func() { wb.CloseDockedPane(PaneSettings) }).
						Style(
							s.Height(28),
							s.Padding(0, 9),
							s.Gap(5),
							s.Radius(0),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.BorderStrong),
							s.TextColor(s.Palette.Text),
							s.Hover(s.Background(s.Palette.Danger.Alpha(0.16)), s.BorderColor(s.Palette.Danger), s.TextColor(s.Palette.Danger)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(icons.Close).Style(s.Width(12), s.Height(12), s.Shrink(0))
							ui.Text(wb.tPeek("settings.back_browser")).Style(s.FontSize(11), s.FontWeight(s.Medium), s.SingleLine(true))
						})
				})
			})
		})

		// Bounded Scrollable Settings Cards (fixed finite card count: < 60 nodes total, zero data loops!)
		ui.ScrollView().Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
			s.Padding(12, 14),
		).Children(func() {
			ui.Dynamic(func() {
				_ = wb.Language.Get()
				ui.Column().Style(s.Width(s.Fill), s.Gap(12)).Children(func() {
					// 1. Appearance, Language & Workspace Behavior
					renderSquareSectionCard(
						wb.tPeek("settings.sec1.title"),
						wb.tPeek("settings.sec1.desc"),
						icons.Display,
						nil,
						func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
								renderSettingControlRow(wb.tPeek("settings.lang.title"), wb.tPeek("settings.lang.desc"), func() {
									opts := []input.SegmentOption{
										{Key: i18n.LangAuto, Label: wb.tPeek("menu.lang.auto")},
									}
									for _, lang := range i18n.SupportedLanguages() {
										opts = append(opts, input.SegmentOption{Key: lang.Code, Label: lang.NativeName})
									}
									renderSquareSegmented(opts, wb.Language, func(chosen string) {
										wb.SetLanguage(chosen)
									})
								})

								renderSettingControlRow(wb.tPeek("settings.theme.title"), wb.tPeek("settings.theme.desc"), func() {
									var themeOpts []input.SelectOption
									for _, name := range theme.Featured() {
										themeOpts = append(themeOpts, input.SelectOption{Key: name, Label: name})
									}
									themeSig := ui.NewSignal(wb.ThemeMgr.Name.Peek())
									input.Select(themeOpts, themeSig, input.SelectOptions{
										Width:  190,
										Height: 26,
										OnChange: func(chosen string) {
											wb.ThemeMgr.SetByName(chosen)
											wb.ApplyAndSaveSettings()
										},
									})
								})

								renderSettingControlRow(wb.tPeek("settings.zoom.title"), wb.tPeek("settings.zoom.desc"), func() {
									zoomSig := ui.NewSignal(strconv.Itoa(wb.ZoomCtrl.Percent.Peek()))
									renderSquareSegmented([]input.SegmentOption{
										{Key: "85", Label: "85%"},
										{Key: "100", Label: "100%"},
										{Key: "115", Label: "115%"},
										{Key: "125", Label: "125%"},
										{Key: "150", Label: "150%"},
									}, zoomSig, func(v string) {
										if pct, err := strconv.Atoi(v); err == nil {
											wb.ZoomCtrl.Set(pct)
											wb.ApplyAndSaveSettings()
										}
									})
								})

								renderSettingControlRow(wb.tPeek("settings.preview.title"), wb.tPeek("settings.preview.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "collapsed", Label: wb.tPeek("settings.preview.collapsed")},
										{Key: "dock_right", Label: wb.tPeek("settings.preview.dock_right")},
										{Key: "float", Label: wb.tPeek("settings.preview.float")},
									}, wb.SettingDefaultPreview, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.parent.title"), wb.tPeek("settings.parent.desc"), func() {
									renderSquareSwitch(wb.SettingShowParentRow, wb.tPeek("settings.enabled"), func(_ bool) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.confirm_del.title"), wb.tPeek("settings.confirm_del.desc"), func() {
									renderSquareSwitch(wb.SettingConfirmDelete, wb.tPeek("settings.confirm"), func(_ bool) {
										wb.ApplyAndSaveSettings()
									})
								})
							})
						},
						s.Width(s.Fill),
					)

					// 2. Extraction & Performance
					renderSquareSectionCard(
						wb.tPeek("settings.sec2.title"),
						wb.tPeek("settings.sec2.desc"),
						icons.Cpu,
						nil,
						func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
								renderSettingControlRow(wb.tPeek("settings.smartroot.title"), wb.tPeek("settings.smartroot.desc"), func() {
									renderSquareSwitch(wb.ExtractSmartRoot, wb.tPeek("settings.smartroot.on"), func(_ bool) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.conflict.title"), wb.tPeek("settings.conflict.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "overwrite", Label: wb.tPeek("settings.conflict.overwrite")},
										{Key: "skip", Label: wb.tPeek("settings.conflict.skip")},
										{Key: "autorename", Label: wb.tPeek("settings.conflict.autorename")},
										{Key: "older", Label: wb.tPeek("settings.conflict.older")},
										{Key: "ask", Label: wb.tPeek("settings.conflict.ask")},
									}, wb.SettingConflictPolicy, func(_ string) {
										if wb.ExtractPolicy != nil {
											wb.ExtractPolicy.Set(wb.SettingConflictPolicy.Peek())
										}
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.threads.title"), wb.tPeek("settings.threads.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "0", Label: wb.tPeek("settings.threads.auto")},
										{Key: "2", Label: "2"},
										{Key: "4", Label: "4"},
										{Key: "8", Label: "8"},
										{Key: "16", Label: "16"},
									}, wb.SettingWorkerThreads, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.bomb.title"), wb.tPeek("settings.bomb.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "100", Label: "100x"},
										{Key: "200", Label: "200x"},
										{Key: "500", Label: "500x"},
										{Key: "1000", Label: "1000x"},
									}, wb.SettingBombRatio, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.simd.title"), wb.tPeek("settings.simd.desc"), func() {
									caps := simd.Capabilities()
									tone := badge.ToneSuccess
									if caps.VectorBits <= 64 {
										tone = badge.ToneNeutral
									}
									badge.Pill(caps.Summary(), tone)
								})
							})
						},
						s.Width(s.Fill),
					)

					// 3. Archive Creation Defaults
					renderSquareSectionCard(
						wb.tPeek("settings.sec3.title"),
						wb.tPeek("settings.sec3.desc"),
						icons.ArchiveZip,
						nil,
						func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
								renderSettingControlRow(wb.tPeek("settings.format.title"), wb.tPeek("settings.format.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "tar.zst", Label: ".tar.zst"},
										{Key: "zip", Label: ".zip"},
										{Key: "zip.zst", Label: ".zip (Zstd)"},
										{Key: "7z", Label: ".7z"},
										{Key: "tar.xz", Label: ".tar.xz"},
										{Key: "tar.gz", Label: ".tar.gz"},
									}, wb.SettingDefaultFormat, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.speed.title"), wb.tPeek("settings.speed.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "store", Label: wb.tPeek("settings.speed.store")},
										{Key: "fast", Label: wb.tPeek("settings.speed.fast")},
										{Key: "balanced", Label: wb.tPeek("settings.speed.balanced")},
										{Key: "maximum", Label: wb.tPeek("settings.speed.maximum")},
										{Key: "ultra", Label: wb.tPeek("settings.speed.ultra")},
									}, wb.SettingDefaultSpeed, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.split.title"), wb.tPeek("settings.split.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "0", Label: wb.tPeek("settings.split.single")},
										{Key: "100M", Label: "100M"},
										{Key: "700M", Label: "700M"},
										{Key: "4092M", Label: "4092M (FAT32)"},
										{Key: "4480M", Label: "4480M (DVD)"},
									}, wb.SettingDefaultSplit, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})
							})
						},
						s.Width(s.Fill),
					)

					// 4. Security Check & Filename Encoding
					renderSquareSectionCard(
						wb.tPeek("settings.sec4.title"),
						wb.tPeek("settings.sec4.desc"),
						icons.Shield,
						nil,
						func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
								renderSettingControlRow(wb.tPeek("settings.charset.title"), wb.tPeek("settings.charset.desc"), func() {
									var encOpts []input.SelectOption
									for _, name := range charset.SupportedEncodings() {
										encOpts = append(encOpts, input.SelectOption{Key: name, Label: name})
									}
									input.Select(encOpts, wb.SettingDefaultCharset, input.SelectOptions{
										Width:  160,
										Height: 26,
										OnChange: func(_ string) {
											wb.ApplyAndSaveSettings()
										},
									})
								})

								renderSettingControlRow(wb.tPeek("settings.autoscan.title"), wb.tPeek("settings.autoscan.desc"), func() {
									renderSquareSwitch(wb.SettingAutoScanYAML, wb.tPeek("settings.enabled"), func(_ bool) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.strict.title"), wb.tPeek("settings.strict.desc"), func() {
									renderSquareSwitch(wb.SettingStrictThreats, wb.tPeek("settings.enabled"), func(_ bool) {
										wb.ApplyAndSaveSettings()
									})
								})

								renderSettingControlRow(wb.tPeek("settings.auditcap.title"), wb.tPeek("settings.auditcap.desc"), func() {
									renderSquareSegmented([]input.SegmentOption{
										{Key: "500", Label: "500"},
										{Key: "2000", Label: "2,000"},
										{Key: "10000", Label: "10,000"},
										{Key: "0", Label: wb.tPeek("settings.auditcap.unlimited")},
									}, wb.SettingDeepAuditLimit, func(_ string) {
										wb.ApplyAndSaveSettings()
									})
								})

								if wb.SettingsPath != "" {
									ui.Text(filepath.Base(wb.SettingsPath)).
										Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
								}
							})
						},
						s.Width(s.Fill),
					)

					// 5. Cross-Platform File Manager Context Menu Integration
					renderSquareSectionCard(
						wb.tPeek("settings.sec5.title"),
						wb.tPeek("settings.sec5.desc"),
						icons.Explorer,
						func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
								renderSquareHeaderBtn(wb.tPeek("settings.shell_extensions_btn"), icons.Download, wb.tPeek("settings.shell_extensions_tip"), func() {
									wb.ExportShellExtensionBundle()
								})
								renderSquareHeaderBtn(wb.tPeek("settings.sec5.refresh"), icons.Refresh, wb.tPeek("settings.sec5.refresh.tip"), func() {
									wb.RefreshIntegrationStatus()
								})
								renderSquareToolbarButton(wb.tPeek("settings.sec5.uninstall"), wb.tPeek("settings.sec5.uninstall.tip"), icons.Trash, false, func() {
									wb.UninstallSystemIntegration()
								})
								renderSquareToolbarButton(wb.tPeek("settings.sec5.install"), wb.tPeek("settings.sec5.install.tip"), icons.Check, true, func() {
									wb.InstallSystemIntegration()
								})
							})
						},
						func() {
							ui.Dynamic(func() {
								_ = wb.Language.Get()
								rep := wb.IntegrationStatus.Get()
								ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
									ui.Text(wb.tPeek("settings.sec5.platform_info", rep.Platform, rep.ExecPath)).
										Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									for _, tgt := range rep.Targets {
										tCopy := tgt
										ui.Row().Style(
											s.Width(s.Fill),
											s.Padding(6, 8),
											s.Gap(10),
											s.Align(s.Center),
											s.Justify(s.SpaceBetween),
											s.Background(s.Palette.Background),
											s.BorderWidth(1),
											s.BorderColor(s.Palette.Border),
										).Children(func() {
											ui.Column().Style(s.Gap(1), s.Grow(1), s.MinWidth(0)).Children(func() {
												ui.Text(tCopy.Name).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
												ui.Text(tCopy.Detail).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
											})
											if tCopy.Installed {
												badge.Pill(wb.tPeek("settings.sec5.installed"), badge.ToneSuccess)
											} else {
												badge.Pill(wb.tPeek("settings.sec5.not_installed"), badge.ToneNeutral)
											}
										})
									}
								})
							})
						},
						s.Width(s.Fill),
					)

					// 6. Software Updates & About
					renderSquareSectionCard(
						wb.tPeek("settings.sec6.title"),
						wb.tPeek("settings.sec6.desc"),
						icons.Shield,
						func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
								renderSquareToolbarButton(wb.tPeek("upd.btn_check"), updater.DefaultReleasesURL, icons.Refresh, true, func() {
									wb.CheckForUpdatesAsync(true)
								})
								renderSquareToolbarButton(wb.tPeek("menu.help.about"), wb.tPeek("about.dialog_title"), icons.Shield, false, func() {
									wb.OpenAboutModal(false)
								})
							})
						},
						func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
								renderSettingControlRow(
									wb.tPeek("settings.sec6.autocheck_title"),
									wb.tPeek("settings.sec6.autocheck_desc"),
									func() {
										renderSquareSwitch(wb.SettingAutoCheckUpdates, "", func(_ bool) {
											wb.ApplyAndSaveSettings()
										})
									},
								)
								renderSettingControlRow(
									wb.tPeek("settings.sec6.channel_title"),
									wb.tPeek("settings.sec6.channel_desc"),
									func() {
										renderSquareSegmented([]input.SegmentOption{
											{Key: string(updater.ChannelStable), Label: wb.tPeek("upd.channel_stable")},
											{Key: string(updater.ChannelPrerelease), Label: wb.tPeek("upd.channel_prerelease")},
										}, wb.SettingUpdateChannel, func(v string) {
											wb.SetUpdateChannel(updater.NormalizeChannel(v), false)
										})
									},
								)
								ui.Text(wb.tPeek("settings.sec6.version_line", updater.AppVersion, updater.AppGitHubRepoSlug)).
									Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
							})
						},
						s.Width(s.Fill),
					)
				})
			})
		})
	})
}

func renderSettingControlRow(title, desc string, rightControl func()) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Padding(6, 8),
		s.Gap(12),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
			ui.Text(title).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
			ui.Text(desc).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		})
		if rightControl != nil {
			ui.Row().Style(s.Align(s.Center), s.Shrink(0)).Children(rightControl)
		}
	})
}

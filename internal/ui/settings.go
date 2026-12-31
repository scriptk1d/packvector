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

	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/i18n"
	"github.com/scriptk1d/packvector/internal/security"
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
	if cfg.WorkerThreads < 0 {
		cfg.WorkerThreads = 0
	} else if cfg.WorkerThreads > 256 {
		cfg.WorkerThreads = 256
	}
	if cfg.MaxBombRatio < 20 || cfg.MaxBombRatio > 10000 {
		cfg.MaxBombRatio = 200
	}
	if cfg.DeepAuditLimit < 0 {
		cfg.DeepAuditLimit = 0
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

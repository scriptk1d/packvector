// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/theme"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/security"
)

// UserSettings represents persistent user preferences stored as JSON in os.UserConfigDir()/packvector/settings.json.
type UserSettings struct {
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

	DefaultCharset string `json:"default_charset"`
	AutoScanYAML   bool   `json:"auto_scan_yaml"`
	StrictThreats  bool   `json:"strict_threats"`
	DeepAuditLimit int    `json:"deep_audit_limit"`
}

// DefaultUserSettings returns clean out-of-the-box defaults for PackVector.
func DefaultUserSettings() UserSettings {
	return UserSettings{
		ThemeName:      "Catppuccin Mocha",
		ZoomPercent:    100,
		DefaultPreview: "collapsed",
		ShowParentRow:  true,
		ConfirmDelete:  true,
		SmartRoot:      true,
		ConflictPolicy: "overwrite",
		WorkerThreads:  0,
		MaxBombRatio:   200,
		DefaultFormat:  "tar.zst",
		DefaultSpeed:   "balanced",
		DefaultSplit:   "0",
		DefaultCharset: charset.EncodingAuto,
		AutoScanYAML:   true,
		StrictThreats:  false,
		DeepAuditLimit: 2000,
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
	return UserSettings{
		ThemeName:      wb.ThemeMgr.Name.Peek(),
		ZoomPercent:    wb.ZoomCtrl.Percent.Peek(),
		DefaultPreview: wb.SettingDefaultPreview.Peek(),
		ShowParentRow:  wb.SettingShowParentRow.Peek(),
		ConfirmDelete:  wb.SettingConfirmDelete.Peek(),
		SmartRoot:      wb.ExtractSmartRoot.Peek(),
		ConflictPolicy: wb.SettingConflictPolicy.Peek(),
		WorkerThreads:  max(workers, 0),
		MaxBombRatio:   bomb,
		DefaultFormat:  wb.SettingDefaultFormat.Peek(),
		DefaultSpeed:   wb.SettingDefaultSpeed.Peek(),
		DefaultSplit:   wb.SettingDefaultSplit.Peek(),
		DefaultCharset: wb.SettingDefaultCharset.Peek(),
		AutoScanYAML:   wb.SettingAutoScanYAML.Peek(),
		StrictThreats:  wb.SettingStrictThreats.Peek(),
		DeepAuditLimit: max(auditLim, 0),
	}
}

// ApplyLoadedSettings pushes a UserSettings snapshot into Workbench signals and engine runtime preferences.
func (wb *Workbench) ApplyLoadedSettings(cfg UserSettings) {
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

	wb.SettingDefaultCharset.Set(cfg.DefaultCharset)
	wb.SettingAutoScanYAML.Set(cfg.AutoScanYAML)
	wb.SettingStrictThreats.Set(cfg.StrictThreats)
	wb.SettingDeepAuditLimit.Set(strconv.Itoa(max(cfg.DeepAuditLimit, 0)))

	wb.syncEngineFromSettings()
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
	wb.syncEngineFromSettings()
	if wb.SettingsPath != "" {
		_ = SaveSettingsToFile(wb.SettingsPath, wb.SnapshotUserSettings())
	}
}

// ResetSettingsToDefaults restores factory defaults and saves them.
func (wb *Workbench) ResetSettingsToDefaults() {
	wb.ApplyLoadedSettings(DefaultUserSettings())
	wb.ApplyAndSaveSettings()
	wb.ToastMgr.Push("Settings Reset", "Restored default PackVector configuration", feedback.ToneSuccess)
}

func (wb *Workbench) buildConflictResolver() security.ConflictResolver {
	switch wb.SettingConflictPolicy.Peek() {
	case "skip":
		return func(_ context.Context, _ string) (security.ConflictAction, error) {
			return security.ConflictSkip, nil
		}
	case "autorename":
		return func(_ context.Context, _ string) (security.ConflictAction, error) {
			return security.ConflictAutoRename, nil
		}
	default:
		return func(_ context.Context, _ string) (security.ConflictAction, error) {
			return security.ConflictOverwrite, nil
		}
	}
}

// parseSplitVolumeBytes translates a human preset ("0", "100M", "700M", "2G", "4G") into byte size.
func parseSplitVolumeBytes(code string) int64 {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "100M":
		return 100 << 20
	case "700M":
		return 700 << 20
	case "2G":
		return 2 << 30
	case "4G":
		return 4 << 30
	default:
		return 0
	}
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
				ui.Text("PackVector Settings & Preferences").
					Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
			})
			ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
				renderSquareToolbarButton("Reset Defaults", "Restore factory defaults", icons.Refresh, false, func() {
					wb.ResetSettingsToDefaults()
				})
				renderSquareToolbarButton("Back to Browser", "Return to Archive Browser (Ctrl+1)", icons.ArrowLeft, true, func() {
					wb.ApplyWorkspacePreset(ViewBrowser)
				})
			})
		})

		// Bounded Scrollable Settings Cards (fixed finite card count: < 50 nodes total, zero data loops!)
		ui.ScrollView().Style(
			s.Width(s.Fill),
			s.Height(0),
			s.Grow(1),
			s.MinHeight(0),
			s.Padding(12, 14),
		).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Gap(12)).Children(func() {
				// 1. Appearance & Workspace Behavior
				renderSquareSectionCard(
					"1. Interface, Theme & Navigation",
					"Customize color theme, DPI scaling, parent row navigation, and inspector docking",
					icons.Display,
					nil,
					func() {
						ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
							renderSettingControlRow("Color Theme", "Active GPU palette across all docked and floating panels", func() {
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

							renderSettingControlRow("Interface Scale (Zoom)", "Adjust text and control density (Ctrl++ / Ctrl+- / Ctrl+0)", func() {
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

							renderSettingControlRow("Default Preview Inspector", "Preferred layout when opening the file preview inspector", func() {
								renderSquareSegmented([]input.SegmentOption{
									{Key: "collapsed", Label: "Collapsed"},
									{Key: "dock_right", Label: "Dock Right"},
									{Key: "float", Label: "Floating Window"},
								}, wb.SettingDefaultPreview, func(_ string) {
									wb.ApplyAndSaveSettings()
								})
							})

							renderSettingControlRow("Show '..' Parent Folder Row", "Display double-clickable '..' row at top of subfolders and nested archives", func() {
								renderSquareSwitch(wb.SettingShowParentRow, "Enabled", func(_ bool) {
									wb.ApplyAndSaveSettings()
								})
							})

							renderSettingControlRow("Confirm Archive Deletions", "Prompt for confirmation before deleting entries from an archive", func() {
								renderSquareSwitch(wb.SettingConfirmDelete, "Confirm", func(_ bool) {
									wb.ApplyAndSaveSettings()
								})
							})
						})
					},
					s.Width(s.Fill),
				)

				// 2. Extraction, Concurrency & Bomb Protection
				renderSquareSectionCard(
					"2. Extraction & Multi-Core Performance",
					"Configure SmartRoot anti-scatter, conflict resolution, CPU concurrency, and decompression-bomb limits",
					icons.Cpu,
					nil,
					func() {
						ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
							renderSettingControlRow("SmartRoot Anti-Scatter Guard", "Automatically wrap multi-root archives in a clean subfolder on Extract Here", func() {
								renderSquareSwitch(wb.ExtractSmartRoot, "SmartRoot ON", func(_ bool) {
									wb.ApplyAndSaveSettings()
								})
							})

							renderSettingControlRow("Existing File Conflict Policy", "How extraction handles files that already exist in destination folder", func() {
								renderSquareSegmented([]input.SegmentOption{
									{Key: "overwrite", Label: "Overwrite"},
									{Key: "skip", Label: "Skip Existing"},
									{Key: "autorename", Label: "Auto-Rename"},
								}, wb.SettingConflictPolicy, func(_ string) {
									wb.ApplyAndSaveSettings()
								})
							})

							renderSettingControlRow("Parallel Worker Threads", "CPU threads used for parallel extraction, compression, and stream auditing", func() {
								renderSquareSegmented([]input.SegmentOption{
									{Key: "0", Label: "Auto (All Cores)"},
									{Key: "2", Label: "2"},
									{Key: "4", Label: "4"},
									{Key: "8", Label: "8"},
									{Key: "16", Label: "16"},
								}, wb.SettingWorkerThreads, func(_ string) {
									wb.ApplyAndSaveSettings()
								})
							})

							renderSettingControlRow("Decompression Bomb Threshold", "Flag or block entries whose expansion ratio exceeds this multiplier", func() {
								renderSquareSegmented([]input.SegmentOption{
									{Key: "100", Label: "100x"},
									{Key: "200", Label: "200x"},
									{Key: "500", Label: "500x"},
									{Key: "1000", Label: "1000x"},
								}, wb.SettingBombRatio, func(_ string) {
									wb.ApplyAndSaveSettings()
								})
							})
						})
					},
					s.Width(s.Fill),
				)

				// 3. Packing, Conversion & Split Volumes
				renderSquareSectionCard(
					"3. Compression & Encryption Defaults",
					"Default container format, codec speed, and split-volume size for new or converted archives",
					icons.ArchiveZip,
					nil,
					func() {
						ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
							renderSettingControlRow("Default Archive Format", "Pre-selected format when opening Create Archive or Convert dialog", func() {
								renderSquareSegmented([]input.SegmentOption{
									{Key: "tar.zst", Label: ".tar.zst"},
									{Key: "zip", Label: ".zip"},
									{Key: "zip.zst", Label: ".zip (Zstd)"},
									{Key: "tar.xz", Label: ".tar.xz"},
									{Key: "tar.gz", Label: ".tar.gz"},
								}, wb.SettingDefaultFormat, func(_ string) {
									wb.ApplyAndSaveSettings()
								})
							})

							renderSettingControlRow("Default Compression Speed", "Tradeoff between multi-core throughput and compression ratio", func() {
								renderSquareSegmented([]input.SegmentOption{
									{Key: "fast", Label: "Fast"},
									{Key: "balanced", Label: "Balanced"},
									{Key: "ultra", Label: "Max Ratio"},
								}, wb.SettingDefaultSpeed, func(_ string) {
									wb.ApplyAndSaveSettings()
								})
							})

							renderSettingControlRow("Default Split Volume Size", "Split large created archives into numbered multi-volume parts (.001, .002...)", func() {
								renderSquareSegmented([]input.SegmentOption{
									{Key: "0", Label: "Single File"},
									{Key: "100M", Label: "100 MB"},
									{Key: "700M", Label: "700 MB"},
									{Key: "2G", Label: "2 GB"},
									{Key: "4G", Label: "4 GB"},
								}, wb.SettingDefaultSplit, func(_ string) {
									wb.ApplyAndSaveSettings()
								})
							})
						})
					},
					s.Width(s.Fill),
				)

				// 4. Security Audit & Legacy Charset Defaults
				renderSquareSectionCard(
					"4. YAML Security Audit & Filename Charset",
					"Configure pre-flight YAML rule scanning, strict threat confinement, and legacy filename encoding",
					icons.Shield,
					nil,
					func() {
						ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
							renderSettingControlRow("Default Filename Encoding", "Automatic charset detector or forced legacy codepage when opening archives", func() {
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

							renderSettingControlRow("Auto-Scan YAML Metadata Rules", "Evaluate static pre-flight and YAML path/extension rules immediately on open", func() {
								renderSquareSwitch(wb.SettingAutoScanYAML, "Auto-Scan", func(_ bool) {
									wb.ApplyAndSaveSettings()
								})
							})

							renderSettingControlRow("Strict Threat Extraction Gate", "Skip or block flagged high-risk entries automatically during extraction", func() {
								renderSquareSwitch(wb.SettingStrictThreats, "Strict Gate", func(_ bool) {
									wb.ApplyAndSaveSettings()
								})
							})

							renderSettingControlRow("Deep Stream Audit File Cap", "Maximum regular files scanned per deep stream audit pass", func() {
								renderSquareSegmented([]input.SegmentOption{
									{Key: "500", Label: "500"},
									{Key: "2000", Label: "2,000"},
									{Key: "10000", Label: "10,000"},
									{Key: "0", Label: "Unlimited"},
								}, wb.SettingDeepAuditLimit, func(_ string) {
									wb.ApplyAndSaveSettings()
								})
							})

							if wb.SettingsPath != "" {
								ui.Text(fmt.Sprintf("Configuration persisted automatically to: %s", filepath.Base(wb.SettingsPath))).
									Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
							}
						})
					},
					s.Width(s.Fill),
				)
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

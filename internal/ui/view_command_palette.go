// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/command"

	"github.com/scriptk1d/nothing/layout"
	"github.com/scriptk1d/nothing/palette"
)

func (wb *Workbench) mountCommandPalette() {
	palette.Mount(wb.CmdPalette, func() []palette.Entry {
		_ = wb.ArchiveEpoch.Get()
		_ = wb.Language.Get()
		hasArc := wb.Session.HasActive()
		writable, _, _ := wb.Session.CanMutateInPlace()
		selRow := wb.SelectedRow.Get()
		hasSel := hasArc && selRow != "" && selRow != ParentNavRowKey

		entries := []palette.Entry{
			{
				ID:       "archive.open",
				Title:    "Archive: Open Archive via File Chooser...",
				Keywords: "open zip tar 7z rar deb rpm",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyO},
				OnSelect: func() { wb.TriggerNativeOpenArchive() },
			},
			{
				ID:       "archive.pack",
				Title:    "Archive: Create New Archive...",
				Keywords: "create pack compress zstd zip aes256",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyN},
				OnSelect: func() { wb.PackModal.Set(true) },
			},
		}
		if hasArc {
			entries = append(entries,
				palette.Entry{
					ID:       "archive.close",
					Title:    "Archive: Close Active Archive",
					Keywords: "close unmount exit archive ctrl+w",
					Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyW},
					OnSelect: func() { wb.CloseActiveArchive() },
				},
				palette.Entry{
					ID:       "archive.extract_here",
					Title:    "Archive: Extract Here",
					Keywords: "extract here unpack",
					OnSelect: func() { wb.TriggerExtractHere() },
				},
				palette.Entry{
					ID:       "archive.extract_to",
					Title:    "Archive: Extract To Chosen Folder...",
					Keywords: "extract folder destination",
					Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyE},
					OnSelect: func() { wb.TriggerExtractToFolder() },
				},
				palette.Entry{
					ID:       "archive.extract_options",
					Title:    "Archive: Extract with Options...",
					Keywords: "extract overwrite rename flat strip delete source",
					Shortcut: command.Shortcut{Mods: ui.Cmd | ui.Shift, Key: ui.KeyE},
					OnSelect: func() { wb.OpenExtractOptionsModal(nil) },
				},
			)
		}
		if writable {
			entries = append(entries,
				palette.Entry{
					ID:       "archive.add_files",
					Title:    "Archive: Add Files into Current Archive...",
					Keywords: "add append insert winrar",
					OnSelect: func() { wb.TriggerAddFilesToArchive(wb.CurrentDir.Peek()) },
				},
			)
			if totalEntries, _, _, _ := wb.Session.ActiveStats(); totalEntries > 0 {
				entries = append(entries, palette.Entry{
					ID:       "archive.batch_rename",
					Title:    "Archive: Batch Multi-Rename Entries...",
					Keywords: "rename batch regex prefix suffix counter case replace",
					OnSelect: func() { wb.OpenBatchRenameModal(wb.activeSelectedArchivePaths()) },
				})
			}
			entries = append(entries, palette.Entry{
				ID:       "archive.clean_junk",
				Title:    "Archive: Remove OS Metadata Junk (.DS_Store / __MACOSX / Thumbs.db)",
				Keywords: "clean junk ds_store macosx thumbs.db desktop.ini",
				OnSelect: func() { wb.CleanOSJunkInActive() },
			})
		}
		if hasArc {
			entries = append(entries,
				palette.Entry{
					ID:       "archive.encrypt_convert",
					Title:    "Archive: Set AES-256 Password / Convert Format...",
					Keywords: "password encrypt aes256 convert split volume winrar",
					Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyL},
					OnSelect: func() { wb.OpenEncryptConvertModal(true) },
				},
				palette.Entry{
					ID:       "archive.test_integrity",
					Title:    "Archive: Test Archive Integrity (CRC-32)",
					Keywords: "test verify crc32 corrupt winrar",
					Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyT},
					OnSelect: func() { wb.TriggerTestIntegrity(nil) },
				},
				palette.Entry{
					ID:       "archive.global_search",
					Title:    "Archive: Find Across Entire Archive (Recursive)...",
					Keywords: "find search recursive glob regex ctrl+f",
					Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyF},
					OnSelect: func() { wb.OpenGlobalSearchModal() },
				},
				palette.Entry{
					ID:       "archive.compare_diff",
					Title:    "Archive: Compare With Another Archive (Diff)...",
					Keywords: "diff compare version changes unified ctrl+d",
					Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyD},
					OnSelect: func() { wb.TriggerCompareWithArchive() },
				},
				palette.Entry{
					ID:       "archive.recovery_record",
					Title:    "Archive: Protect & Repair Recovery Record (.pvrec / .par2)...",
					Keywords: "recovery record repair protect parity pvrec par2",
					OnSelect: func() { wb.OpenRecoveryModal() },
				},
				palette.Entry{
					ID:       "archive.info_comment",
					Title:    "Archive: Properties, Container SHA-256 & Comment...",
					Keywords: "info properties comment sha256 winrar",
					OnSelect: func() { wb.OpenArchiveInfoModal() },
				},
			)
		}
		if hasSel {
			entries = append(entries, palette.Entry{
				ID:       "archive.entry_props",
				Title:    "Entry: Properties & Cryptographic Hashes...",
				Keywords: "entry properties sha256 md5 entropy crc32",
				Shortcut: command.Shortcut{Mods: ui.Alt, Key: ui.KeyEnter},
				OnSelect: func() { wb.OpenEntryPropertiesModal(wb.SelectedRow.Peek()) },
			})
		}
		entries = append(entries,
			palette.Entry{
				ID:       "tools.benchmark_simd",
				Title:    "Tools: Speed & Archive Benchmark...",
				Keywords: "benchmark speed throughput performance cpu",
				OnSelect: func() { wb.OpenBenchModal() },
			},
			palette.Entry{
				ID:       "archive.salvage",
				Title:    "Archive: Salvage Damaged Archive...",
				Keywords: "salvage repair corrupt truncated zip recover",
				OnSelect: func() { wb.OpenSalvageModal("") },
			},
			palette.Entry{
				ID:       "tools.password_book",
				Title:    "Tools: Password Manager...",
				Keywords: "password book autotry decrypt aes",
				OnSelect: func() { wb.OpenPasswordBookModal() },
			},
			palette.Entry{
				ID:       "security.new_rule",
				Title:    "Security: Create New YAML Detection Rule...",
				Keywords: "yaml rule create add malware sigma nuclei",
				OnSelect: func() {
					wb.ApplyWorkspacePreset(ViewAudit)
					wb.AuditTab.Set("rules")
					wb.OpenNewRuleModal()
				},
			},
			palette.Entry{
				ID:       "panel.preview_toggle",
				Title:    "Panel: Toggle Preview Inspector (Dock / Collapse)",
				Keywords: "preview inspector hex code collapse",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyP},
				OnSelect: func() { wb.TogglePreviewInspector() },
			},
			palette.Entry{
				ID:       "panel.preview_float",
				Title:    "Panel: Float Preview Inspector Window",
				Keywords: "float preview window detach",
				OnSelect: func() { wb.FloatPanel(PanePreview) },
			},
			palette.Entry{
				ID:       "panel.audit_split",
				Title:    "Panel: Split Right with YAML Security Audit",
				Keywords: "split combine security yaml sigma nuclei",
				OnSelect: func() { wb.DockPanel(PaneAudit, layout.SplitRight) },
			},
			palette.Entry{
				ID:       "panel.structure_split",
				Title:    "Panel: Split Right with Space Analytics",
				Keywords: "split combine structure space largest",
				OnSelect: func() { wb.DockPanel(PaneStructure, layout.SplitRight) },
			},
			palette.Entry{
				ID:       "view.browser",
				Title:    "Workspace: File Browser",
				Keywords: "browser files tree",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.Key1},
				OnSelect: func() { wb.ApplyWorkspacePreset(ViewBrowser) },
			},
			palette.Entry{
				ID:       "view.structure",
				Title:    "Workspace: Space & Largest Files Analytics",
				Keywords: "structure chart donut largest codec",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.Key2},
				OnSelect: func() { wb.ApplyWorkspacePreset(ViewStructure) },
			},
			palette.Entry{
				ID:       "view.audit",
				Title:    "Workspace: YAML Malware & Security Audit",
				Keywords: "security yaml sigma nuclei malware sha256 charset",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.Key3},
				OnSelect: func() { wb.ApplyWorkspacePreset(ViewAudit) },
			},
			palette.Entry{
				ID:       "view.settings",
				Title:    "Workspace: Settings & Preferences",
				Keywords: "settings preferences config theme threads bomb",
				Shortcut: command.Shortcut{Mods: ui.Ctrl, Key: ui.KeyComma},
				OnSelect: func() { wb.ApplyWorkspacePreset(ViewSettings) },
			},
		)
		entries = append(entries, palette.ThemeEntries(wb.ThemeMgr, false)...)
		return entries
	}, func(id string) {
		wb.StatusText.Set("Command executed: " + id)
	})
}

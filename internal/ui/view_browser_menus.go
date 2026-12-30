// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"path"
	"strings"

	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/layout"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

func (wb *Workbench) populateWinRARToolsMenu(m *ui.Menu) {
	hasArc := wb.Session.HasActive()
	writable, _, _ := wb.Session.CanMutateInPlace()
	curDir := wb.CurrentDir.Peek()
	selPaths := wb.activeSelectedArchivePaths()

	m.Item(wb.tPeek("extract.title") + "...").Disabled(!hasArc).OnClick(func() {
		wb.OpenExtractOptionsModal(nil)
	})
	m.Item(wb.tPeek("menu.add_files")).Disabled(!writable).OnClick(func() {
		wb.TriggerAddFilesToArchive(curDir)
	})
	m.Item(wb.tPeek("menu.add_folder")).Disabled(!writable).OnClick(func() {
		wb.TriggerAddFolderToArchive(curDir)
	})
	m.Item(wb.tPeek("menu.new_folder")).Disabled(!writable).OnClick(func() {
		wb.OpenNewFolderModal(curDir)
	})
	totalEntries, _, _, _ := wb.Session.ActiveStats()
	m.Item(wb.tPeek("menu.batch_rename")).Disabled(!writable || totalEntries == 0).OnClick(func() {
		wb.OpenBatchRenameModal(wb.activeSelectedArchivePaths())
	})
	m.Separator()
	m.Item(wb.tPeek("menu.encrypt_convert")).Disabled(!hasArc).OnClick(func() {
		wb.OpenEncryptConvertModal(true)
	})
	m.Item(wb.tPeek("menu.test_integrity")).Disabled(!hasArc).OnClick(func() {
		wb.TriggerTestIntegrity(nil)
	})
	m.Item(wb.tPeek("menu.find_archive")).Disabled(!hasArc).OnClick(func() {
		wb.OpenGlobalSearchModal()
	})
	m.Item(wb.tPeek("menu.compare_archive")).Disabled(!hasArc).OnClick(func() {
		wb.TriggerCompareWithArchive()
	})
	m.Item(wb.tPeek("menu.clean_junk")).Disabled(!writable).OnClick(func() {
		wb.CleanOSJunkInActive()
	})
	m.Item(wb.tPeek("pwdbook.title") + "...").OnClick(func() {
		wb.OpenPasswordBookModal()
	})
	m.Item(wb.tPeek("entryprop.title") + "...").Disabled(!hasArc || wb.SelectedRow.Peek() == "" || wb.SelectedRow.Peek() == ParentNavRowKey).OnClick(func() {
		wb.OpenEntryPropertiesModal(wb.SelectedRow.Peek())
	})
	m.Item(wb.tPeek("menu.properties")).Disabled(!hasArc).OnClick(func() {
		wb.OpenArchiveInfoModal()
	})
	m.Item(wb.tPeek("menu.close_archive")).Disabled(!hasArc).OnClick(func() {
		wb.CloseActiveArchive()
	})
	m.Separator()
	if curDir != "" {
		m.Item(wb.tPeek("pane.audit") + " (" + path.Base(curDir) + "/)").Disabled(!hasArc).OnClick(func() {
			wb.TriggerAuditScope(curDir, true)
		})
	}
	m.Item(wb.tPeek("pane.audit")).Disabled(!hasArc).OnClick(func() {
		wb.TriggerAuditScope("", true)
	})
	if len(selPaths) > 0 {
		m.Separator()
		if len(selPaths) == 1 {
			m.Item(wb.tPeek("menu.rename")).Disabled(!writable).OnClick(func() {
				wb.OpenRenameModal(selPaths[0])
			})
		}
		m.Item(wb.tPeek("menu.batch_rename")).Disabled(!writable).OnClick(func() {
			wb.OpenBatchRenameModal(selPaths)
		})
		m.Item(wb.tPeek("menu.delete")).Danger().Disabled(!writable).OnClick(func() {
			wb.RequestDeletePaths(selPaths)
		})
	} else {
		m.Separator()
		m.Item(wb.tPeek("menu.batch_rename")).Disabled(!writable).OnClick(func() {
			wb.OpenBatchRenameModal(nil)
		})
	}
	m.Separator()
	m.Item(wb.tPeek("menu.settings")).OnClick(func() {
		wb.ApplyWorkspacePreset(ViewSettings)
	})
}

func (wb *Workbench) populateFileRowContextMenu(m *ui.Menu, r engine.EntryRow) {
	if r.Key == ParentNavRowKey {
		m.Item(wb.tPeek("ctx.nav_up")).OnClick(func() {
			wb.NavigateUp()
		})
		if wb.CanNavigateBack() {
			m.Item(wb.tPeek("ctx.nav_back")).OnClick(func() {
				wb.NavigateBack()
			})
		}
		return
	}

	// Ensure right-clicked row is active selection if not already part of multi-selection.
	if !wb.SelectedRows.Peek()[r.Key] {
		wb.SelectedRow.Set(r.Key)
	}
	writable, _, _ := wb.Session.CanMutateInPlace()
	selKeys := wb.effectiveSelectionKeysForRow(r)
	selPaths := wb.Session.ResolveSelectionPaths(selKeys)

	if r.IsDir {
		m.Item(wb.tPeek("ctx.open_folder")).OnClick(func() {
			wb.NavigateToDir(r.FullPath)
		})
	} else if r.Flags&vfs.EntryFlagNestedHint != 0 && r.HasEntryID {
		m.Item(wb.tPeek("ctx.mount_nested")).OnClick(func() {
			wb.drillIntoNestedAsync(r)
		})
		m.Item(wb.tPeek("ctx.preview_raw_header")).OnClick(func() {
			wb.OpenPreviewForEntry(r.ID, false)
		})
	} else if r.HasEntryID {
		m.Item(wb.tPeek("ctx.preview_file")).OnClick(func() {
			wb.OpenPreviewForEntry(r.ID, false)
		})
		m.Item(wb.tPeek("ctx.inspect_hex")).OnClick(func() {
			wb.OpenPreviewForEntry(r.ID, true)
		})
	}

	auditLabel := wb.tPeek("ctx.audit_file")
	if r.IsDir {
		auditLabel = wb.tPeek("ctx.audit_folder")
	}
	m.Item(auditLabel).OnClick(func() {
		wb.TriggerAuditScope(r.FullPath, true)
	})

	m.Separator()
	if len(selKeys) == 1 {
		cleanName := strings.TrimSuffix(r.Name, "/")
		m.Item(wb.tPeek("ctx.extract_item_here", cleanName)).OnClick(func() {
			wb.TriggerExtractTargetsHere(selKeys)
		})
		m.Item(wb.tPeek("ctx.extract_item_to", cleanName)).OnClick(func() {
			wb.TriggerExtractTargetsToFolder(selKeys)
		})
	} else {
		m.Item(wb.tPeek("ctx.extract_multi_here", len(selKeys))).OnClick(func() {
			wb.TriggerExtractTargetsHere(selKeys)
		})
		m.Item(wb.tPeek("ctx.extract_multi_to", len(selKeys))).OnClick(func() {
			wb.TriggerExtractTargetsToFolder(selKeys)
		})
	}
	m.Item(wb.tPeek("ctx.test_integrity")).OnClick(func() {
		wb.TriggerTestIntegrity(wb.Session.ResolveSelectionTargets(selKeys))
	})

	m.Separator()
	targetAddDir := wb.CurrentDir.Peek()
	if r.IsDir {
		targetAddDir = r.FullPath
		cleanDir := strings.TrimSuffix(r.Name, "/")
		m.Item(wb.tPeek("ctx.add_files_into", cleanDir)).Disabled(!writable).OnClick(func() {
			wb.TriggerAddFilesToArchive(targetAddDir)
		})
		m.Item(wb.tPeek("ctx.add_folder_into", cleanDir)).Disabled(!writable).OnClick(func() {
			wb.TriggerAddFolderToArchive(targetAddDir)
		})
	} else {
		m.Item(wb.tPeek("ctx.add_files_cur")).Disabled(!writable).OnClick(func() {
			wb.TriggerAddFilesToArchive(targetAddDir)
		})
		m.Item(wb.tPeek("ctx.add_folder_cur")).Disabled(!writable).OnClick(func() {
			wb.TriggerAddFolderToArchive(targetAddDir)
		})
	}
	m.Item(wb.tPeek("ctx.new_subfolder")).Disabled(!writable).OnClick(func() {
		wb.OpenNewFolderModal(targetAddDir)
	})
	m.Item(wb.tPeek("ctx.encrypt_convert")).OnClick(func() {
		wb.OpenEncryptConvertModal(true)
	})

	m.Separator()
	m.Item(wb.tPeek("ctx.rename")).Disabled(!writable).OnClick(func() {
		wb.OpenRenameModal(r.FullPath)
	})
	m.Item(wb.tPeek("menu.batch_rename")).Disabled(!writable).OnClick(func() {
		targets := []string{r.FullPath}
		if sel := wb.activeSelectedArchivePaths(); len(sel) > 1 {
			targets = sel
		}
		wb.OpenBatchRenameModal(targets)
	})
	delLabel := wb.tPeek("ctx.delete")
	if len(selPaths) > 1 {
		delLabel = wb.tPeek("ctx.delete_multi", len(selPaths))
	}
	m.Item(delLabel).Danger().Disabled(!writable).OnClick(func() {
		if len(selPaths) > 0 {
			wb.RequestDeletePaths(selPaths)
		} else {
			wb.RequestDeletePaths([]string{r.FullPath})
		}
	})

	m.Separator()
	m.Item(wb.tPeek("entryprop.title") + "...").OnClick(func() {
		wb.OpenEntryPropertiesModal(r.Key)
	})
	m.Item(wb.tPeek("ctx.copy_path")).OnClick(func() {
		wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), r.FullPath)
	})
	if !r.IsDir && r.HasEntryID {
		m.Item(wb.tPeek("ctx.copy_sha256")).OnClick(func() {
			wb.CopyEntrySHA256Async(r.ID, r.FullPath)
		})
	}
}

func (wb *Workbench) populateEmptyBrowserContextMenu(m *ui.Menu) {
	curDir := wb.CurrentDir.Peek()
	writable, _, _ := wb.Session.CanMutateInPlace()

	if wb.CanNavigateUp() {
		m.Item(wb.tPeek("ctx.nav_up")).OnClick(func() { wb.NavigateUp() })
	}
	if wb.CanNavigateBack() {
		m.Item(wb.tPeek("ctx.nav_back")).OnClick(func() { wb.NavigateBack() })
	}
	if wb.CanNavigateForward() {
		m.Item(wb.tPeek("ctx.nav_forward")).OnClick(func() { wb.NavigateForward() })
	}
	if wb.CanNavigateUp() || wb.CanNavigateBack() || wb.CanNavigateForward() {
		m.Separator()
	}

	m.Item(wb.tPeek("ctx.add_files_cur")).Disabled(!writable).OnClick(func() { wb.TriggerAddFilesToArchive(curDir) })
	m.Item(wb.tPeek("ctx.add_folder_cur")).Disabled(!writable).OnClick(func() { wb.TriggerAddFolderToArchive(curDir) })
	m.Item(wb.tPeek("ctx.new_folder")).Disabled(!writable).OnClick(func() { wb.OpenNewFolderModal(curDir) })
	totalEntries, _, _, _ := wb.Session.ActiveStats()
	m.Item(wb.tPeek("menu.batch_rename")).Disabled(!writable || totalEntries == 0).OnClick(func() { wb.OpenBatchRenameModal(nil) })
	m.Separator()
	m.Item(wb.tPeek("ctx.extract_all_here")).OnClick(func() { wb.TriggerExtractHere() })
	m.Item(wb.tPeek("ctx.extract_all_to")).OnClick(func() { wb.TriggerExtractToFolder() })
	m.Item(wb.tPeek("extract.title") + "...").OnClick(func() { wb.OpenExtractOptionsModal(nil) })
	m.Item(wb.tPeek("ctx.test_integrity")).OnClick(func() { wb.TriggerTestIntegrity(nil) })
	if curDir != "" {
		m.Item(wb.tPeek("ctx.audit_cur_folder", path.Base(curDir))).OnClick(func() {
			wb.TriggerAuditScope(curDir, true)
		})
	}
	m.Item(wb.tPeek("ctx.audit_all")).OnClick(func() { wb.TriggerAuditScope("", true) })
	m.Separator()
	m.Item(wb.tPeek("ctx.encrypt_convert")).OnClick(func() {
		wb.OpenEncryptConvertModal(true)
	})
	m.Item(wb.tPeek("menu.clean_junk")).Disabled(!writable).OnClick(func() {
		wb.CleanOSJunkInActive()
	})
	m.Item(wb.tPeek("ctx.properties")).OnClick(func() {
		wb.OpenArchiveInfoModal()
	})
}

func (wb *Workbench) populateDirTreeContextMenu(m *ui.Menu, n engine.DirTreeNode) {
	writable, _, _ := wb.Session.CanMutateInPlace()

	m.Item(wb.tPeek("ctx.open_folder")).OnClick(func() {
		wb.NavigateToDir(n.Path)
	})
	if n.HasSubdirs {
		exp := wb.ExpandedDirs.Peek()[n.Path]
		lbl := wb.tPeek("ctx.expand_sub")
		if exp {
			lbl = wb.tPeek("ctx.collapse_sub")
		}
		m.Item(lbl).OnClick(func() {
			wb.ToggleDirExpanded(n.Path)
		})
	}
	m.Item(wb.tPeek("ctx.collapse_all")).OnClick(func() {
		wb.CollapseAllDirs()
	})
	m.Separator()
	if n.Path == "" {
		m.Item(wb.tPeek("ctx.extract_all_to")).OnClick(func() { wb.TriggerExtractToFolder() })
		m.Item(wb.tPeek("ctx.audit_all")).OnClick(func() { wb.TriggerAuditScope("", true) })
	} else {
		m.Item(wb.tPeek("ctx.extract_folder_here")).OnClick(func() {
			wb.TriggerExtractTargetsHere([]string{"dir:" + n.Path})
		})
		m.Item(wb.tPeek("ctx.extract_folder_to")).OnClick(func() {
			wb.TriggerExtractTargetsToFolder([]string{"dir:" + n.Path})
		})
		m.Item(wb.tPeek("ctx.audit_folder")).OnClick(func() {
			wb.TriggerAuditScope(n.Path, true)
		})
	}
	m.Separator()
	m.Item(wb.tPeek("ctx.add_files_cur")).Disabled(!writable).OnClick(func() {
		wb.TriggerAddFilesToArchive(n.Path)
	})
	m.Item(wb.tPeek("ctx.add_folder_cur")).Disabled(!writable).OnClick(func() {
		wb.TriggerAddFolderToArchive(n.Path)
	})
	m.Item(wb.tPeek("ctx.new_subfolder")).Disabled(!writable).OnClick(func() {
		wb.OpenNewFolderModal(n.Path)
	})
	if n.Path != "" {
		m.Separator()
		m.Item(wb.tPeek("ctx.rename_folder")).Disabled(!writable).OnClick(func() {
			wb.OpenRenameModal(n.Path)
		})
		m.Item(wb.tPeek("ctx.delete_folder")).Danger().Disabled(!writable).OnClick(func() {
			wb.RequestDeletePaths([]string{n.Path})
		})
		m.Separator()
		m.Item(wb.tPeek("ctx.copy_folder_path")).OnClick(func() {
			wb.CopyTextToClipboard(wb.tPeek("storage.col.path"), n.Path)
		})
	}
}

func (wb *Workbench) populatePaneHeaderContextMenu(m *ui.Menu, paneID string) {
	m.Item(wb.tPeek("ctx.pane_float")).OnClick(func() {
		wb.FloatPanel(paneID)
	})
	m.Item(wb.tPeek("ctx.pane_split_right")).OnClick(func() {
		wb.DockPanel(paneID, layout.SplitRight)
	})
	m.Item(wb.tPeek("ctx.pane_split_bottom")).OnClick(func() {
		wb.DockPanel(paneID, layout.SplitDown)
	})
	if wb.SplitTree.Count() >= 2 {
		m.Item(wb.tPeek("ctx.pane_max")).OnClick(func() {
			wb.SplitTree.ToggleZoom(paneID)
		})
		m.Separator()
		m.Item(wb.tPeek("ctx.pane_collapse")).OnClick(func() {
			wb.CollapsePanel(paneID)
		})
	}
}

func (wb *Workbench) effectiveSelectionKeysForRow(r engine.EntryRow) []string {
	sel := wb.SelectedRows.Peek()
	if sel[r.Key] {
		out := make([]string, 0, len(sel))
		for k, on := range sel {
			if on && k != ParentNavRowKey {
				out = append(out, k)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if r.Key == "" || r.Key == ParentNavRowKey {
		return nil
	}
	return []string{r.Key}
}

func (wb *Workbench) activeSelectedArchivePaths() []string {
	sel := wb.SelectedRows.Peek()
	var keys []string
	for k, on := range sel {
		if on && k != ParentNavRowKey {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		if single := wb.SelectedRow.Peek(); single != "" && single != ParentNavRowKey {
			keys = []string{single}
		}
	}
	return wb.Session.ResolveSelectionPaths(keys)
}

func (wb *Workbench) primarySelectedArchivePath() string {
	paths := wb.activeSelectedArchivePaths()
	if len(paths) == 0 {
		return ""
	}
	return paths[0]
}

func (wb *Workbench) activateFocusedOrSelectedBrowserRow() bool {
	key := wb.SelectedRow.Peek()
	if key == "" {
		return false
	}
	if key == ParentNavRowKey {
		return wb.NavigateUp()
	}
	if after, ok := strings.CutPrefix(key, "dir:"); ok {
		wb.NavigateToDir(after)
		return true
	}
	if after, ok := strings.CutPrefix(key, "id:"); ok {
		var id uint32
		if _, err := fmt.Sscanf(after, "%d", &id); err == nil {
			if e, exists := wb.Session.EntryAt(vfs.EntryID(id)); exists {
				if e.IsDir() {
					wb.NavigateToDir(strings.Trim(e.Path, "/"))
					return true
				}
				if e.Flags&vfs.EntryFlagNestedHint != 0 {
					wb.drillIntoNestedAsync(engine.EntryRow{
						Key:        key,
						ID:         e.ID,
						HasEntryID: true,
						Name:       path.Base(e.Path),
						FullPath:   e.Path,
						Flags:      e.Flags,
					})
					return true
				}
				wb.OpenPreviewForEntry(e.ID, false)
				return true
			}
		}
	}
	return false
}

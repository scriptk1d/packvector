// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"fmt"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/explorer"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"
	"github.com/scriptk1d/nothing/inspector"

	"github.com/scriptk1d/packvector/internal/security"
)

// applySquareMenuTheme applies PackVector's crisp square-cornered dark surface styling to any PopoverMenu.
func applySquareMenuTheme(m *ui.Menu) {
	m.MaxWidth(290)
	m.Style(
		s.Radius(0),
		s.Padding(4),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.BorderStrong),
		s.Shadow(s.BoxShadow{Y: 8, Blur: 22, Color: s.RGBA(0, 0, 0, 0.45)}),
	)
	m.ItemStyle(
		s.Radius(0),
		s.FontSize(11.5),
	)
}

// renderWinRARAndSecurityModals mounts all square-cornered WinRAR-parity and YAML Rule CRUD modal dialogs.
func (wb *Workbench) renderWinRARAndSecurityModals() {
	wb.renderEncryptConvertModal()
	wb.renderNamePromptModal()
	wb.renderDeleteConfirmModal()
	wb.renderArchiveInfoModal()
	wb.renderRuleEditorModal()
}

// 1. Set Password (AES-256) / Convert Archive Format / Split Volumes Modal (Zero manual path typing!)
func (wb *Workbench) renderEncryptConvertModal() {
	ui.Show(wb.EncryptModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.EncryptModal.Set(false) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.56)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(620),
						s.MaxWidth(s.Percent(94)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.5)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								ui.Icon(icons.Lock).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
								ui.Column().Style(s.Gap(1)).Children(func() {
									ui.Text("Encrypt Password (AES-256) & Convert Archive").
										Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
									ui.Text("Add WinZip AE-2 AES-256 password protection, split volumes, or convert container format").
										Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
								})
							})
							renderSquareHeaderBtn("", icons.Close, "Close", func() { wb.EncryptModal.Set(false) })
						})

						ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(12)).Children(func() {
							// Target format selector
							ui.Column().Style(s.Width(s.Fill), s.Gap(5)).Children(func() {
								ui.Text("TARGET CONTAINER FORMAT").
									Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
								renderSquareSegmented([]input.SegmentOption{
									{Key: "zip", Label: ".zip (AES-256 Ready)"},
									{Key: "zip.zst", Label: ".zip (Zstd + AES)"},
									{Key: "tar.zst", Label: ".tar.zst"},
									{Key: "tar.xz", Label: ".tar.xz"},
									{Key: "tar.gz", Label: ".tar.gz"},
								}, wb.EncryptFormat, func(fmtKey string) {
									if !strings.HasPrefix(fmtKey, "zip") {
										wb.EncryptEnablePwd.Set(false)
										wb.EncryptInPlace.Set(false)
									}
								})
							})

							// In-place vs Save As New File (when active archive is already a writable .zip on disk)
							ui.Dynamic(func() {
								_ = wb.ArchiveEpoch.Get()
								writable, fid, _ := wb.Session.CanMutateInPlace()
								fmtChoice := wb.EncryptFormat.Get()
								splitChoice := wb.EncryptSplitSize.Get()
								canInPlace := writable && fid == "zip" && strings.HasPrefix(fmtChoice, "zip") && (splitChoice == "0" || splitChoice == "")
								if canInPlace {
									ui.Row().Style(
										s.Width(s.Fill), s.Padding(8, 10), s.Align(s.Center), s.Justify(s.SpaceBetween),
										s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
									).Children(func() {
										ui.Column().Style(s.Gap(1)).Children(func() {
											ui.Text("Update Open .zip Archive In-Place").
												Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
											ui.Text("Atomically rewrites current .zip file without picking a new output path").
												Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
										})
										renderSquareSwitch(wb.EncryptInPlace, "In-Place", nil)
									})
								}
							})

							// Speed + Split Volume
							ui.Row().Style(s.Width(s.Fill), s.Wrap(true), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(10)).Children(func() {
								ui.Column().Style(s.Gap(4)).Children(func() {
									ui.Text("COMPRESSION SPEED").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									renderSquareSegmented([]input.SegmentOption{
										{Key: "fast", Label: "Fast"},
										{Key: "balanced", Label: "Balanced"},
										{Key: "ultra", Label: "Max Ratio"},
									}, wb.EncryptSpeed, nil)
								})
								ui.Column().Style(s.Gap(4)).Children(func() {
									ui.Text("SPLIT VOLUMES").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									renderSquareSegmented([]input.SegmentOption{
										{Key: "0", Label: "Single"},
										{Key: "100M", Label: "100M"},
										{Key: "700M", Label: "700M"},
										{Key: "2G", Label: "2G"},
									}, wb.EncryptSplitSize, func(v string) {
										if v != "0" {
											wb.EncryptInPlace.Set(false)
										}
									})
								})
							})

							// AES-256 Password Section
							ui.Dynamic(func() {
								isZip := strings.HasPrefix(wb.EncryptFormat.Get(), "zip")
								if !isZip {
									ui.Text("Note: Switch format to .zip above to enable WinZip AE-2 AES-256 password encryption.").
										Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
									return
								}
								ui.Column().Style(
									s.Width(s.Fill), s.Padding(10, 12), s.Gap(8),
									s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								).Children(func() {
									ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
										ui.Text("WinZip AE-2 AES-256 Password Protection").
											Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
										renderSquareSwitch(wb.EncryptEnablePwd, "Encrypt", nil)
									})
									if wb.EncryptEnablePwd.Get() {
										input.Password(wb.EncryptPassword, input.PasswordOptions{
											Placeholder: "Enter AES-256 archive password (min 4 characters)",
											AutoFocus:   true,
											OuterStyle:  []s.Attr{s.Radius(0)},
											OnSubmit: func() {
												wb.ExecuteEncryptConvertModal()
											},
										})
									} else {
										ui.Text("Leave unchecked to remove encryption or convert without a password.").
											Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
									}
								})
							})
						})

						ui.Row().Style(
							s.Width(s.Fill), s.Padding(10, 16), s.Gap(8), s.Justify(s.End),
							s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							renderSquareToolbarButton("Cancel", "Close dialog", nil, false, func() {
								wb.EncryptModal.Set(false)
							})
							ui.Dynamic(func() {
								inPlace := wb.EncryptInPlace.Get()
								btnLbl := "Save Converted Archive..."
								if inPlace {
									if wb.EncryptEnablePwd.Get() {
										btnLbl = "Apply AES-256 Password Now"
									} else {
										btnLbl = "Update Archive In-Place"
									}
								}
								renderSquareToolbarButton(btnLbl, "Run multi-core conversion / encryption", icons.Lock, true, func() {
									wb.ExecuteEncryptConvertModal()
								})
							})
						})
					})
			})
	})
}

// 2. Rename Entry / Create New Folder Modal (Single Name Input — Zero File Path Typing!)
func (wb *Workbench) renderNamePromptModal() {
	ui.Show(wb.NamePromptModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.NamePromptModal.Set(false) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.56)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(420),
						s.MaxWidth(s.Percent(92)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 10, Blur: 28, Color: s.RGBA(0, 0, 0, 0.5)}),
					).
					Children(func() {
						ui.Dynamic(func() {
							mode := wb.NamePromptMode.Get()
							target := wb.NamePromptTarget.Get()
							title := "Rename Archive Entry"
							ic := icons.Edit
							hint := "Enter new name for: " + target
							placeholder := "New filename or folder name"
							submitLbl := "Rename"
							if mode == "new_folder" {
								title = "Create New Folder in Archive"
								ic = icons.NewFolder
								if target == "" {
									hint = "Creating inside archive root (/)"
								} else {
									hint = "Creating inside folder: " + target
								}
								placeholder = "Folder name"
								submitLbl = "Create Folder"
							}

							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Align(s.Center),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								ui.Icon(ic).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent))
								ui.Text(title).Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.Grow(1))
							})

							ui.Column().Style(s.Width(s.Fill), s.Padding(14), s.Gap(8)).Children(func() {
								ui.Text(hint).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								input.Text(wb.NamePromptInput, input.TextOptions{
									Placeholder: placeholder,
									OuterStyle:  []s.Attr{s.Radius(0)},
									OnSubmit: func() {
										wb.SubmitNamePromptModal()
									},
								})
							})

							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
							).Children(func() {
								renderSquareToolbarButton("Cancel", "Cancel", nil, false, func() {
									wb.NamePromptModal.Set(false)
								})
								renderSquareToolbarButton(submitLbl, submitLbl, ic, true, func() {
									wb.SubmitNamePromptModal()
								})
							})
						})
					})
			})
	})
}

// 3. Delete Entries from Archive Confirmation Modal
func (wb *Workbench) renderDeleteConfirmModal() {
	ui.Show(wb.DeleteConfirmModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.DeleteConfirmModal.Set(false) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.56)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(440),
						s.MaxWidth(s.Percent(92)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Danger),
						s.Shadow(s.BoxShadow{Y: 10, Blur: 28, Color: s.RGBA(0, 0, 0, 0.5)}),
					).
					Children(func() {
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Align(s.Center),
							s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Icon(icons.Trash).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Danger))
							ui.Text("Delete From Archive").Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.Grow(1))
						})

						ui.Column().Style(s.Width(s.Fill), s.Padding(14), s.Gap(8)).Children(func() {
							ui.Dynamic(func() {
								targets := wb.DeleteTargetPaths.Get()
								ui.Text(fmt.Sprintf("Permanently remove %d selected item(s) (and any nested children) from this archive?", len(targets))).
									Style(s.FontSize(11.5), s.TextColor(s.Palette.Text))
								preview := strings.Join(targets[:min(len(targets), 4)], ", ")
								if len(targets) > 4 {
									preview += fmt.Sprintf(" (+%d more)", len(targets)-4)
								}
								ui.Text(preview).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
							})
						})

						ui.Row().Style(
							s.Width(s.Fill), s.Padding(10, 14), s.Gap(8), s.Justify(s.End),
							s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							renderSquareToolbarButton("Cancel", "Keep entries", nil, false, func() {
								wb.DeleteConfirmModal.Set(false)
							})
							renderSquareToolbarButton("Delete Now", "Atomically rewrite archive without selected entries", icons.Trash, true, func() {
								wb.ConfirmDeletePaths()
							})
						})
					})
			})
	})
}

// 4. WinRAR-Style Archive Info, Container SHA-256 & Comment Editor Modal
func (wb *Workbench) renderArchiveInfoModal() {
	ui.Show(wb.InfoModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.InfoModal.Set(false) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.56)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(560),
						s.MaxWidth(s.Percent(94)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.5)}),
					).
					Children(func() {
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								ui.Icon(icons.Info).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
								ui.Text("Archive Properties & Comment").
									Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
							})
							renderSquareHeaderBtn("", icons.Close, "Close", func() { wb.InfoModal.Set(false) })
						})

						ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(12)).Children(func() {
							ui.Dynamic(func() {
								info := wb.InfoData.Get()
								encSummary := "Unencrypted"
								if info.HeaderEncrypted {
									encSummary = "Full Header + Payload Encrypted"
								} else if info.EncryptedEntries > 0 {
									encSummary = fmt.Sprintf("%d Encrypted Entries (AES-256 / ZipCrypto)", info.EncryptedEntries)
								}
								shaVal := info.ContainerSHA256
								if shaVal == "" {
									shaVal = "(in-memory or > 512 MiB)"
								}
								inspector.PropertyGrid([]inspector.PropertyGroup{
									{
										ID:    "arc-props",
										Title: "Container & Compression Metrics",
										Rows: []inspector.PropertyRow{
											{Key: "Archive Name", Value: info.Name, Monospace: true},
											{Key: "Container Format", Value: fmt.Sprintf("%s (%s)", info.FormatID, info.Topology), Monospace: true},
											{Key: "Entries", Value: fmt.Sprintf("%d regular files · %d folders (%d total)", info.RegularFiles, info.TotalDirs, info.TotalEntries)},
											{Key: "Uncompressed / Packed", Value: fmt.Sprintf("%s / %s (%.1f%% saved)", explorer.FormatSize(info.TotalUncompressed), explorer.FormatSize(max(info.TotalCompressed, info.FileSize)), info.SavedPercent), Monospace: true},
											{Key: "Encryption State", Value: encSummary},
											{Key: "Decoded Charset", Value: info.Charset, Monospace: true},
											{Key: "Container SHA-256", Value: shaVal, Monospace: true},
										},
									},
								})

								if info.ContainerSHA256 != "" {
									ui.Row().Style(s.Justify(s.End)).Children(func() {
										renderSquareToolbarButton("Copy Container SHA-256", "Copy archive file SHA-256 to clipboard", icons.Copy, false, func() {
											wb.CopyTextToClipboard("Archive SHA-256", info.ContainerSHA256)
										})
									})
								}

								// Archive Comment Editor (supported on writable ZIP archives)
								ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
									ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
										ui.Text("ARCHIVE COMMENT").
											Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										if info.WritableInPlace && info.FormatID == "ZIP" {
											badge.Pill("Editable", badge.ToneAccent)
										}
									})
									input.Text(wb.InfoCommentInput, input.TextOptions{
										Placeholder: "No archive comment set",
										OuterStyle:  []s.Attr{s.Radius(0)},
									})
								})
							})
						})

						ui.Row().Style(
							s.Width(s.Fill), s.Padding(10, 16), s.Gap(8), s.Justify(s.End),
							s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
						).Children(func() {
							renderSquareToolbarButton("Close", "Close dialog", nil, false, func() {
								wb.InfoModal.Set(false)
							})
							ui.Dynamic(func() {
								info := wb.InfoData.Get()
								if info.WritableInPlace && info.FormatID == "ZIP" {
									renderSquareToolbarButton("Save Comment", "Write updated comment into ZIP archive", icons.Save, true, func() {
										wb.SaveArchiveComment()
									})
								}
							})
						})
					})
			})
	})
}

// 5. Visual YAML Malware Detection Rule Builder Modal (Full CRUD — Zero Raw YAML Hand-Writing!)
func (wb *Workbench) renderRuleEditorModal() {
	ui.Show(wb.RuleEditorModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.RuleEditorModal.Set(false) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.60)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(640),
						s.MaxWidth(s.Percent(95)),
						s.MaxHeight(s.Percent(90)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.55)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						// Header
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border), s.Shrink(0),
						).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
								ui.Icon(icons.Shield).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
								ui.Text(func() string {
									if wb.RuleEditorIsNew.Get() {
										return "Create Detection Rule (Visual YAML Builder)"
									}
									return "Edit Detection Rule — " + wb.RuleEditID.Get()
								}).Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
							})
							renderSquareHeaderBtn("", icons.Close, "Close Rule Builder", func() {
								wb.RuleEditorModal.Set(false)
							})
						})

						// Form Body (Fixed ~25 fields, bounded inside modal)
						ui.ScrollView().Style(
							s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(180), s.Padding(14, 16),
						).Children(func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
								// Row 1: Rule ID + Category + Enabled
								ui.Row().Style(s.Width(s.Fill), s.Gap(10), s.Align(s.End)).Children(func() {
									ui.Column().Style(s.Width(156), s.Gap(3)).Children(func() {
										ui.Text("RULE ID").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										input.Text(wb.RuleEditID, input.TextOptions{
											Placeholder: "PV-CUSTOM-001",
											Font:        "monospace",
											OuterStyle:  []s.Attr{s.Radius(0)},
										})
									})
									ui.Column().Style(s.Grow(1), s.Gap(3)).Children(func() {
										ui.Text("CATEGORY").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										input.Text(wb.RuleEditCategory, input.TextOptions{
											Placeholder: "webshell / backdoor / persistence / secrets / custom",
											OuterStyle:  []s.Attr{s.Radius(0)},
										})
									})
									ui.Row().Style(s.Height(28), s.Align(s.Center)).Children(func() {
										renderSquareSwitch(wb.RuleEditEnabled, "Active", nil)
									})
								})

								// Row 2: Rule Name & Description
								ui.Column().Style(s.Width(s.Fill), s.Gap(3)).Children(func() {
									ui.Text("RULE NAME").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									input.Text(wb.RuleEditName, input.TextOptions{
										Placeholder: "e.g. Reverse Shell / Embedded Backdoor Script",
										OuterStyle:  []s.Attr{s.Radius(0)},
									})
								})
								ui.Column().Style(s.Width(s.Fill), s.Gap(3)).Children(func() {
									ui.Text("DESCRIPTION").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									input.Text(wb.RuleEditDesc, input.TextOptions{
										Placeholder: "Short explanation shown when this rule triggers",
										OuterStyle:  []s.Attr{s.Radius(0)},
									})
								})

								// Row 3: Severity & Logic Condition
								ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(10)).Children(func() {
									ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
										ui.Text("SEVERITY").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										renderSquareSegmented([]input.SegmentOption{
											{Key: string(security.RiskWarning), Label: "Warning"},
											{Key: string(security.RiskBlocked), Label: "High Risk (Block)"},
										}, wb.RuleEditSeverity, nil)
									})
									ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
										ui.Text("LOGIC").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
										renderSquareSegmented([]input.SegmentOption{
											{Key: "any", Label: "Match Any"},
											{Key: "all", Label: "Require All"},
										}, wb.RuleEditCondition, nil)
									})
									renderSquareSwitch(wb.RuleEditCaseInsensitive, "Ignore Case", nil)
								})

								// Section A: Fast Metadata Matchers (Zero I/O)
								ui.Column().Style(
									s.Width(s.Fill), s.Padding(10, 12), s.Gap(8),
									s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								).Children(func() {
									ui.Text("A. FAST HEADER / FILENAME MATCHERS (ZERO STREAM I/O)").
										Style(s.FontSize(10), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))

									ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
										ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(3)).Children(func() {
											ui.Text("Trigger Extensions (comma-separated)").Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.RuleEditExts, input.TextOptions{
												Placeholder: ".scr, .hta, .pif, .vbs",
												Font:        "monospace",
												OuterStyle:  []s.Attr{s.Radius(0)},
											})
										})
										ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(3)).Children(func() {
											ui.Text("Path Substrings (comma-separated)").Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.RuleEditPathContains, input.TextOptions{
												Placeholder: "etc/cron, .ssh/authorized_keys, init.d/",
												Font:        "monospace",
												OuterStyle:  []s.Attr{s.Radius(0)},
											})
										})
									})
									ui.Column().Style(s.Width(s.Fill), s.Gap(3)).Children(func() {
										ui.Text("Filename / Path Regular Expression (optional)").Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
										input.Text(wb.RuleEditPathRegex, input.TextOptions{
											Placeholder: `(?i)\.(pdf|docx|jpg)\.(exe|bat|cmd|sh)$`,
											Font:        "monospace",
											OuterStyle:  []s.Attr{s.Radius(0)},
										})
									})
								})

								// Section B: Deep Stream Payload Matchers
								ui.Column().Style(
									s.Width(s.Fill), s.Padding(10, 12), s.Gap(8),
									s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								).Children(func() {
									ui.Text("B. DEEP STREAM PAYLOAD MATCHERS (EVALUATED DURING STREAM AUDIT)").
										Style(s.FontSize(10), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))

									ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
										ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(3)).Children(func() {
											ui.Text("Limit to Target Extensions (blank = all)").Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.RuleEditTargetExts, input.TextOptions{
												Placeholder: ".sh, .py, .php, .jsp, .js",
												Font:        "monospace",
												OuterStyle:  []s.Attr{s.Radius(0)},
											})
										})
										ui.Column().Style(s.Width(170), s.Gap(3)).Children(func() {
											ui.Text("Min Shannon Entropy (0-8)").Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.RuleEditMinEntropy, input.TextOptions{
												Placeholder: "0 (e.g. 7.65)",
												Font:        "monospace",
												OuterStyle:  []s.Attr{s.Radius(0)},
											})
										})
									})

									ui.Column().Style(s.Width(s.Fill), s.Gap(3)).Children(func() {
										ui.Text("Payload Signature Keywords (comma-separated)").Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
										input.Text(wb.RuleEditWords, input.TextOptions{
											Placeholder: "/dev/tcp/, bash -i, eval(base64_decode(, xmrig",
											Font:        "monospace",
											OuterStyle:  []s.Attr{s.Radius(0)},
										})
									})

									ui.Row().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
										ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(3)).Children(func() {
											ui.Text("Payload Content Regex (optional)").Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.RuleEditContentRegex, input.TextOptions{
												Placeholder: `AKIA[0-9A-Z]{16}|BEGIN (RSA|OPENSSH) PRIVATE KEY`,
												Font:        "monospace",
												OuterStyle:  []s.Attr{s.Radius(0)},
											})
										})
										ui.Column().Style(s.Width(180), s.Gap(3)).Children(func() {
											ui.Text("Binary Hex Magic (optional)").Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
											input.Text(wb.RuleEditHexMagic, input.TextOptions{
												Placeholder: "7F454C46, 4D5A",
												Font:        "monospace",
												OuterStyle:  []s.Attr{s.Radius(0)},
											})
										})
									})
								})
							})
						})

						// Footer
						ui.Row().Style(
							s.Width(s.Fill), s.Padding(10, 16), s.Gap(8), s.Justify(s.SpaceBetween), s.Align(s.Center),
							s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border), s.Shrink(0),
						).Children(func() {
							ui.Dynamic(func() {
								if !wb.RuleEditorIsNew.Get() {
									id := wb.RuleEditID.Get()
									renderSquareToolbarButton("Delete Rule", "Delete this rule", icons.Trash, false, func() {
										wb.RuleEditorModal.Set(false)
										wb.DeleteRuleByID(id)
									})
								} else {
									ui.Spacer()
								}
							})
							ui.Row().Style(s.Gap(8)).Children(func() {
								renderSquareToolbarButton("Cancel", "Discard changes", nil, false, func() {
									wb.RuleEditorModal.Set(false)
								})
								renderSquareToolbarButton("Save Rule & Rescan", "Compile YAML rule and rescan archive", icons.Check, true, func() {
									wb.SaveRuleEditorModal()
								})
							})
						})
					})
			})
	})
}

func splitCommaList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseOptionalFloat(raw string) float64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

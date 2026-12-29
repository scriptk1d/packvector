// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/feedback"
	"github.com/scriptk1d/nothing/icons"
	"github.com/scriptk1d/nothing/input"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

// PasswordBookEntry stores a saved archive password with optional automatic silent retry.
type PasswordBookEntry struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Password  string `json:"password"`
	AutoTry   bool   `json:"auto_try"`
	CreatedAt int64  `json:"created_at"`
}

// DefaultPasswordBookFilePath resolves os.UserConfigDir()/packvector/passwords.json.
func DefaultPasswordBookFilePath() string {
	dir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return ""
	}
	return filepath.Join(dir, "packvector", "passwords.json")
}

// LoadPasswordBookFromFile loads saved password book entries from disk.
func LoadPasswordBookFromFile(filePath string) []PasswordBookEntry {
	if strings.TrimSpace(filePath) == "" {
		return nil
	}
	raw, err := os.ReadFile(filePath)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var entries []PasswordBookEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil
	}
	out := make([]PasswordBookEntry, 0, len(entries))
	for i, e := range entries {
		if e.Password == "" {
			continue
		}
		if strings.TrimSpace(e.ID) == "" {
			e.ID = fmt.Sprintf("pwd-%d-%d", e.CreatedAt, i)
		}
		out = append(out, e)
	}
	return out
}

// SavePasswordBookToFile writes password book entries atomically with strict 0o600 permissions.
func SavePasswordBookToFile(filePath string, entries []PasswordBookEntry) error {
	if strings.TrimSpace(filePath) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	tmp := filePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, filePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(filePath, 0o600)
	return nil
}

// OpenPasswordBookModal opens the square-cornered Password Manager modal.
func (wb *Workbench) OpenPasswordBookModal() {
	wb.PwdBookLabelInput.Set("")
	wb.PwdBookPwdInput.Set("")
	wb.PwdBookAutoTryInput.Set(true)
	wb.PwdBookModal.Set(true)
}

// AddPasswordBookEntry adds or updates an entry in the password book and persists it with 0o600 permissions.
func (wb *Workbench) AddPasswordBookEntry(label, password string, autoTry bool) {
	if password == "" {
		wb.ToastMgr.Push(wb.tPeek("pwdbook.title"), wb.tPeek("toast.pwd_short.msg"), feedback.ToneWarning)
		return
	}
	lbl := strings.TrimSpace(label)
	cur := slices.Clone(wb.PasswordBook.Peek())
	updated := false
	for i := range cur {
		if cur[i].Password == password {
			if lbl != "" {
				cur[i].Label = lbl
			}
			cur[i].AutoTry = autoTry
			updated = true
			break
		}
	}
	if !updated {
		now := time.Now().UnixNano()
		if lbl == "" {
			lbl = fmt.Sprintf("Password #%d", len(cur)+1)
		}
		cur = append([]PasswordBookEntry{{
			ID:        fmt.Sprintf("pwd-%d", now),
			Label:     lbl,
			Password:  password,
			AutoTry:   autoTry,
			CreatedAt: time.Now().Unix(),
		}}, cur...)
	}
	wb.PasswordBook.Set(cur)
	if wb.PasswordBookPath != "" {
		_ = SavePasswordBookToFile(wb.PasswordBookPath, cur)
	}
	wb.PwdBookLabelInput.Set("")
	wb.PwdBookPwdInput.Set("")
}

// TogglePasswordBookAutoTry toggles AutoTry on a saved password entry and persists changes.
func (wb *Workbench) TogglePasswordBookAutoTry(id string) {
	cur := slices.Clone(wb.PasswordBook.Peek())
	changed := false
	for i := range cur {
		if cur[i].ID == id {
			cur[i].AutoTry = !cur[i].AutoTry
			changed = true
			break
		}
	}
	if !changed {
		return
	}
	wb.PasswordBook.Set(cur)
	if wb.PasswordBookPath != "" {
		_ = SavePasswordBookToFile(wb.PasswordBookPath, cur)
	}
}

// DeletePasswordBookEntry removes an entry by ID from the password book and persists changes.
func (wb *Workbench) DeletePasswordBookEntry(id string) {
	cur := wb.PasswordBook.Peek()
	next := make([]PasswordBookEntry, 0, len(cur))
	for _, e := range cur {
		if e.ID != id {
			next = append(next, e)
		}
	}
	wb.PasswordBook.Set(next)
	if wb.PasswordBookPath != "" {
		_ = SavePasswordBookToFile(wb.PasswordBookPath, next)
	}
}

// buildPasswordBookProvider wraps interactiveFallback so saved AutoTry passwords are tried silently first.
func (wb *Workbench) buildPasswordBookProvider(interactiveFallback vfs.PasswordProvider) vfs.PasswordProvider {
	var (
		mu       sync.Mutex
		triedIdx = make(map[string]int)
	)
	return func(ctx context.Context, req vfs.PasswordRequest) ([]byte, error) {
		entries := wb.PasswordBook.Peek()
		var candidates []string
		for _, e := range entries {
			if e.AutoTry && e.Password != "" {
				candidates = append(candidates, e.Password)
			}
		}
		if len(candidates) > 0 {
			key := req.ArchiveName + "\x00" + req.EntryPath
			mu.Lock()
			idx := triedIdx[key]
			if idx < len(candidates) {
				triedIdx[key] = idx + 1
				pwd := candidates[idx]
				mu.Unlock()
				return []byte(pwd), nil
			}
			mu.Unlock()
		}
		if interactiveFallback == nil {
			return nil, context.Canceled
		}
		return interactiveFallback(ctx, req)
	}
}

func maskPasswordDisplay(pwd string) string {
	n := len([]rune(pwd))
	if n <= 0 {
		return ""
	}
	if n > 12 {
		n = 12
	}
	return strings.Repeat("*", n)
}

func (wb *Workbench) renderPasswordBookModal() {
	ui.Show(wb.PwdBookModal.Get, func() {
		ui.Box().
			OnClick(func() { wb.PwdBookModal.Set(false) }).
			Style(
				s.Position(s.Absolute),
				s.Top(0), s.Right(0), s.Bottom(0), s.Left(0),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(s.RGBA(0, 0, 0, 0.58)),
			).
			Children(func() {
				ui.Column().
					OnClick(func() {}).
					Style(
						s.Width(600),
						s.MaxWidth(s.Percent(94)),
						s.MaxHeight(s.Percent(86)),
						s.Radius(0),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 12, Blur: 32, Color: s.RGBA(0, 0, 0, 0.5)}),
						s.Overflow(s.Clip),
					).
					Children(func() {
						ui.Dynamic(func() {
							_ = wb.Language.Get()
							// Header
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(12, 16), s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
								s.Shrink(0),
							).Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
									ui.Icon(icons.Lock).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent))
									ui.Column().Style(s.Gap(1)).Children(func() {
										ui.Text(wb.tPeek("pwdbook.title")).
											Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text))
										ui.Text(wb.tPeek("pwdbook.desc")).
											Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
									})
								})
								renderSquareHeaderBtn("", icons.Close, wb.tPeek("modal.close"), func() {
									wb.PwdBookModal.Set(false)
								})
							})

							// Add new entry bar
							ui.Column().Style(
								s.Width(s.Fill), s.Padding(12, 16), s.Gap(8),
								s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
								s.Shrink(0),
							).Children(func() {
								ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center)).Children(func() {
									ui.Box().Style(s.Width(180), s.Shrink(0)).Children(func() {
										input.Text(wb.PwdBookLabelInput, input.TextOptions{
											Placeholder: wb.tPeek("pwdbook.label_placeholder"),
											OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
										})
									})
									ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
										input.Password(wb.PwdBookPwdInput, input.PasswordOptions{
											Placeholder: wb.tPeek("pwdbook.pwd_placeholder"),
											OuterStyle:  []s.Attr{s.Width(s.Fill), s.Radius(0)},
											OnSubmit: func() {
												wb.AddPasswordBookEntry(
													wb.PwdBookLabelInput.Peek(),
													wb.PwdBookPwdInput.Peek(),
													wb.PwdBookAutoTryInput.Peek(),
												)
											},
										})
									})
								})
								ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
									renderSquareSwitch(wb.PwdBookAutoTryInput, wb.tPeek("pwdbook.autotry"), nil)
									renderSquareToolbarButton(wb.tPeek("pwdbook.add_btn"), wb.tPeek("pwdbook.add_btn"), icons.Save, true, func() {
										wb.AddPasswordBookEntry(
											wb.PwdBookLabelInput.Peek(),
											wb.PwdBookPwdInput.Peek(),
											wb.PwdBookAutoTryInput.Peek(),
										)
									})
								})
							})

							// Saved password entries list
							ui.ScrollView().Style(
								s.Width(s.Fill), s.Height(240), s.Background(s.Palette.Background),
							).Children(func() {
								ui.Dynamic(func() {
									_ = wb.Language.Get()
									entries := wb.PasswordBook.Get()
									if len(entries) == 0 {
										ui.Box().Style(s.Width(s.Fill), s.Height(160), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
											ui.Text(wb.tPeek("pwdbook.empty")).
												Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
										})
										return
									}
									ui.Column().Style(s.Width(s.Fill)).Children(func() {
										for _, entry := range entries {
											eCopy := entry
											ui.Row().Style(
												s.Width(s.Fill), s.Height(36), s.Padding(0, 12), s.Gap(8),
												s.Align(s.Center), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
												s.Hover(s.Background(s.Palette.SurfaceHover)),
											).Children(func() {
												ui.Icon(icons.Lock).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
												ui.Text(eCopy.Label).Style(
													s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text),
													s.SingleLine(true), s.Grow(1), s.MinWidth(0),
												)
												ui.Text(maskPasswordDisplay(eCopy.Password)).Style(
													s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0),
												)
												tone := badge.ToneNeutral
												if eCopy.AutoTry {
													tone = badge.ToneSuccess
												}
												ui.ButtonBase().
													Label("autotry-"+eCopy.ID).
													Tooltip(wb.tPeek("pwdbook.autotry")).
													OnClick(func() { wb.TogglePasswordBookAutoTry(eCopy.ID) }).
													Style(s.Radius(0), s.Cursor(s.CursorPointer)).
													Children(func() {
														badge.Pill(wb.tPeek("pwdbook.autotry"), tone)
													})
												renderSquareHeaderBtn("", icons.Copy, wb.tPeek("ctx.copy_value"), func() {
													wb.CopyTextToClipboard(eCopy.Label, eCopy.Password)
												})
												renderSquareHeaderBtn("", icons.Trash, wb.tPeek("audit.rules.delete"), func() {
													wb.DeletePasswordBookEntry(eCopy.ID)
												})
											})
										}
									})
								})
							})

							// Footer
							ui.Row().Style(
								s.Width(s.Fill), s.Padding(10, 16), s.Align(s.Center), s.Justify(s.End),
								s.Background(s.Palette.Background), s.BorderWidth(1, 0, 0, 0), s.BorderColor(s.Palette.Border),
								s.Shrink(0),
							).Children(func() {
								renderSquareToolbarButton(wb.tPeek("modal.close"), wb.tPeek("modal.close"), nil, false, func() {
									wb.PwdBookModal.Set(false)
								})
							})
						})
					})
			})
	})
}

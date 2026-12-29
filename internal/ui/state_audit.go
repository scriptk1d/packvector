// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/nothing/feedback"

	"github.com/scriptk1d/packvector/internal/charset"
	"github.com/scriptk1d/packvector/internal/security"
)

// AuditRuleState holds scoped security audit progress, YAML rule editor/catalog state,
// async charset preview healer state, and password book signals.
type AuditRuleState struct {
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

	CharsetDiffBefore   *ui.Signal[string]
	CharsetDiffAfter    *ui.Signal[string]
	CharsetDiffResolved *ui.Signal[string]
	charsetMu           sync.Mutex
	charsetSeq          uint64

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
	CustomRulesPath         string

	PwdBookModal        *ui.Signal[bool]
	PasswordBook        *ui.Signal[[]PasswordBookEntry]
	PasswordBookPath    string
	PwdBookLabelInput   *ui.Signal[string]
	PwdBookPwdInput     *ui.Signal[string]
	PwdBookAutoTryInput *ui.Signal[bool]
}

func newAuditRuleState() AuditRuleState {
	return AuditRuleState{
		AuditTab:                ui.NewSignal("findings"),
		AuditScope:              ui.NewSignal(""),
		AuditSeverityFilter:     ui.NewSignal("ALL"),
		AuditSearchQuery:        ui.NewSignal(""),
		RuleSearchQuery:         ui.NewSignal(""),
		RuleCategoryFilter:      ui.NewSignal(""),
		HashRows:                ui.NewSignalFunc([]security.HashAuditRow(nil), nil),
		AuditRunning:            ui.NewSignal(false),
		AuditProgressPct:        ui.NewSignal[float32](0),
		AuditProgressText:       ui.NewSignal(""),
		ShowRuleCatalog:         ui.NewSignal(false),
		CharsetDiffBefore:       ui.NewSignal(""),
		CharsetDiffAfter:        ui.NewSignal(""),
		CharsetDiffResolved:     ui.NewSignal(charset.EncodingUTF8),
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
		PwdBookModal:            ui.NewSignal(false),
		PasswordBook:            ui.NewSignalFunc([]PasswordBookEntry(nil), nil),
		PwdBookLabelInput:       ui.NewSignal(""),
		PwdBookPwdInput:         ui.NewSignal(""),
		PwdBookAutoTryInput:     ui.NewSignal(true),
	}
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

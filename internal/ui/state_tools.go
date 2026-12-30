// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ui

import (
	"context"
	"strconv"
	"sync"

	"github.com/egoist/mygo/ui"

	"github.com/scriptk1d/packvector/internal/engine"
	"github.com/scriptk1d/packvector/pkg/vfs"
)

// ToolsState holds search/content search, in-memory archive diff, storage dedup analytics,
// SIMD benchmark, Reed-Solomon recovery, salvage, and about/updater modal signals.
type ToolsState struct {
	SearchModal          *ui.Signal[bool]
	SearchQuery          *ui.Signal[string]
	SearchScope          *ui.Signal[string]
	SearchRegex          *ui.Signal[bool]
	SearchEncrypted      *ui.Signal[bool]
	SearchNested         *ui.Signal[bool]
	SearchSelectedKey    *ui.Signal[string]
	SearchContentMode    *ui.Signal[bool]
	SearchContentCase    *ui.Signal[bool]
	SearchContentRegex   *ui.Signal[bool]
	SearchContentResults *ui.Signal[engine.SearchContentResult]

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

	RecoveryModal      *ui.Signal[bool]
	RecoveryRedundancy *ui.Signal[string]
	RecoveryBusy       *ui.Signal[bool]
	RecoveryStatus     *ui.Signal[string]
	RecoverySummary    *ui.Signal[string]
	RecoveryCanRepair  *ui.Signal[bool]
	RecoveryUsePAR2    *ui.Signal[bool]
	recoveryMu         sync.Mutex
	recoveryCancel     context.CancelFunc

	SalvageModal    *ui.Signal[bool]
	SalvagePath     *ui.Signal[string]
	SalvageBusy     *ui.Signal[bool]
	SalvageStatus   *ui.Signal[string]
	SalvageEntries  *ui.Signal[[]vfs.Entry]
	SalvageSelected *ui.Signal[map[vfs.EntryID]bool]
	salvageMu       sync.Mutex
	salvageCancel   context.CancelFunc

	BenchModal      *ui.Signal[bool]
	BenchRunning    *ui.Signal[bool]
	BenchCategory   *ui.Signal[string]
	BenchProgress   *ui.Signal[string]
	BenchLastReport *ui.Signal[engine.BenchSuiteReport]
	BenchRows       *ui.Signal[[]BenchRow]

	AboutModal *ui.Signal[bool]
	Updater    *UpdaterUIState

	StorageSubTab *ui.Signal[string]
	DedupRunning  *ui.Signal[bool]
	DedupEpoch    *ui.Signal[uint64]
	DedupReport   *ui.Signal[engine.DedupReport]
}

func newToolsState() ToolsState {
	return ToolsState{
		SearchModal:          ui.NewSignal(false),
		SearchQuery:          ui.NewSignal(""),
		SearchScope:          ui.NewSignal(string(engine.SearchScopeAll)),
		SearchRegex:          ui.NewSignal(false),
		SearchEncrypted:      ui.NewSignal(false),
		SearchNested:         ui.NewSignal(false),
		SearchSelectedKey:    ui.NewSignal(""),
		SearchContentMode:    ui.NewSignal(false),
		SearchContentCase:    ui.NewSignal(false),
		SearchContentRegex:   ui.NewSignal(false),
		SearchContentResults: ui.NewSignalFunc(engine.SearchContentResult{}, nil),
		DiffModal:            ui.NewSignal(false),
		DiffLoading:          ui.NewSignal(false),
		DiffError:            ui.NewSignal(""),
		DiffReport:           ui.NewSignalFunc(engine.ArchiveDiffReport{}, nil),
		DiffFilter:           ui.NewSignal("changes"),
		DiffSearch:           ui.NewSignal(""),
		DiffSelectedPath:     ui.NewSignal(""),
		DiffLineLoading:      ui.NewSignal(false),
		DiffLines:            ui.NewSignalFunc([]engine.UnifiedDiffLine(nil), nil),
		DiffLineNote:         ui.NewSignal(""),
		RecoveryModal:        ui.NewSignal(false),
		RecoveryRedundancy:   ui.NewSignal("10"),
		RecoveryBusy:         ui.NewSignal(false),
		RecoveryStatus:       ui.NewSignal("none"),
		RecoverySummary:      ui.NewSignal(""),
		RecoveryCanRepair:    ui.NewSignal(false),
		RecoveryUsePAR2:      ui.NewSignal(false),
		SalvageModal:         ui.NewSignal(false),
		SalvagePath:          ui.NewSignal(""),
		SalvageBusy:          ui.NewSignal(false),
		SalvageStatus:        ui.NewSignal(""),
		SalvageEntries:       ui.NewSignalFunc([]vfs.Entry(nil), nil),
		SalvageSelected:      ui.NewSignalFunc(map[vfs.EntryID]bool{}, nil),
		BenchModal:           ui.NewSignal(false),
		BenchRunning:         ui.NewSignal(false),
		BenchCategory:        ui.NewSignal("all"),
		BenchProgress:        ui.NewSignal(""),
		BenchLastReport:      ui.NewSignalFunc(engine.BenchSuiteReport{}, nil),
		BenchRows:            ui.NewSignalFunc([]BenchRow(nil), nil),
		AboutModal:           ui.NewSignal(false),
		Updater:              newUpdaterUIState(),
		StorageSubTab:        ui.NewSignal("largest"),
		DedupRunning:         ui.NewSignal(false),
		DedupEpoch:           ui.NewSignal[uint64](0),
		DedupReport:          ui.NewSignalFunc(engine.DedupReport{}, nil),
	}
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

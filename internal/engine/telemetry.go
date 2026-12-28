// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// TelemetrySnapshot holds a point-in-time progress and EWMA throughput sample for UI polling.
type TelemetrySnapshot struct {
	Seq           uint64
	ActiveTasks   int
	BytesDone     int64
	BytesTotal    int64
	FilesDone     int64
	FilesTotal    int64
	ProgressRatio float64
	MBPerSec      float64
	ETASeconds    int64
}

// Telemetry aggregates lock-free atomic byte/file counters across worker goroutines.
type Telemetry struct {
	seq              atomic.Uint64
	activeTasks      atomic.Int32
	bytesDone        atomic.Int64
	bytesTotal       atomic.Int64
	filesDone        atomic.Int64
	filesTotal       atomic.Int64
	progressHintBits atomic.Uint64

	rateMu    sync.Mutex
	lastTick  time.Time
	lastBytes int64
	ewmaMBps  float64
}

// NewTelemetry constructs an idle Telemetry collector.
func NewTelemetry() *Telemetry {
	return &Telemetry{lastTick: time.Now()}
}

// BeginTask initializes expected totals when starting an extraction or packing job.
func (t *Telemetry) BeginTask(totalBytes, totalFiles int64) {
	t.activeTasks.Add(1)
	t.bytesDone.Store(0)
	t.filesDone.Store(0)
	t.bytesTotal.Store(max(totalBytes, 0))
	t.filesTotal.Store(max(totalFiles, 0))
	t.progressHintBits.Store(0)
	t.rateMu.Lock()
	t.lastTick = time.Now()
	t.lastBytes = 0
	t.ewmaMBps = 0
	t.rateMu.Unlock()
	t.seq.Add(1)
}

// SetProgressHint records an estimated [0, 1] progress ratio for streaming tasks whose total
// uncompressed size is unknown upfront (such as single-pass .tar.zst/.tar.xz extraction).
func (t *Telemetry) SetProgressHint(ratio float64) {
	clamped := min(max(ratio, 0), 1)
	t.progressHintBits.Store(math.Float64bits(clamped))
}

// EndTask decrements active tasks and bumps the sequence counter.
func (t *Telemetry) EndTask() {
	if t.activeTasks.Add(-1) < 0 {
		t.activeTasks.Store(0)
	}
	t.seq.Add(1)
}

// Add increments processed byte and file counters without unnecessary cache-line contention.
func (t *Telemetry) Add(bytesDelta, filesDelta int64) {
	if bytesDelta > 0 {
		t.bytesDone.Add(bytesDelta)
	}
	if filesDelta > 0 {
		t.filesDone.Add(filesDelta)
	}
}

// Snapshot computes an EWMA-smoothed throughput and progress sample.
func (t *Telemetry) Snapshot() TelemetrySnapshot {
	bDone := t.bytesDone.Load()
	bTot := t.bytesTotal.Load()
	fDone := t.filesDone.Load()
	fTot := t.filesTotal.Load()
	active := int(t.activeTasks.Load())

	var ratio float64
	switch {
	case bTot > 0:
		ratio = min(float64(bDone)/float64(bTot), 1.0)
	case fTot > 0:
		ratio = min(float64(fDone)/float64(fTot), 1.0)
	case active == 0 && (bDone > 0 || fDone > 0):
		ratio = 1.0
	default:
		if bits := t.progressHintBits.Load(); bits != 0 {
			ratio = math.Float64frombits(bits)
		}
	}

	now := time.Now()
	t.rateMu.Lock()
	dt := now.Sub(t.lastTick).Seconds()
	if dt >= 0.025 {
		instMB := float64(max(bDone-t.lastBytes, 0)) / (1024.0 * 1024.0) / dt
		if t.ewmaMBps == 0 {
			t.ewmaMBps = instMB
		} else {
			t.ewmaMBps = 0.35*instMB + 0.65*t.ewmaMBps
		}
		t.lastTick = now
		t.lastBytes = bDone
	}
	mbps := t.ewmaMBps
	t.rateMu.Unlock()

	var eta int64
	if bTot > bDone && mbps > 0.05 {
		remMB := float64(bTot-bDone) / (1024.0 * 1024.0)
		eta = int64(math.Ceil(remMB / mbps))
	}

	return TelemetrySnapshot{
		Seq:           t.seq.Load(),
		ActiveTasks:   active,
		BytesDone:     bDone,
		BytesTotal:    bTot,
		FilesDone:     fDone,
		FilesTotal:    fTot,
		ProgressRatio: ratio,
		MBPerSec:      mbps,
		ETASeconds:    eta,
	}
}

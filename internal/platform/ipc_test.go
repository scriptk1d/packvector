// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package platform_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/scriptk1d/packvector/internal/platform"
)

func TestSingleInstanceIPCForwardAndRestartCleanup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ipc-state")
	if platform.TrySendIPC(dir, platform.IPCMessage{Action: "focus"}) {
		t.Fatal("expected TrySendIPC to return false before server starts")
	}

	got := make(chan platform.IPCMessage, 4)
	srv, err := platform.StartIPCServer(dir, func(m platform.IPCMessage) {
		got <- m
	})
	if err != nil {
		t.Fatalf("StartIPCServer: %v", err)
	}

	// Second start must fail while server is live.
	if srv2, err2 := platform.StartIPCServer(dir, nil); err2 == nil {
		_ = srv2.Close()
		t.Fatal("expected second StartIPCServer to reject while live instance holds lock")
	}

	want := platform.IPCMessage{
		Action: "open",
		Paths:  []string{"/tmp/demo.7z"},
		View:   "browser",
	}
	if !platform.TrySendIPC(dir, want) {
		t.Fatal("TrySendIPC failed to deliver message to running IPC server")
	}

	select {
	case msg := <-got:
		if msg.Action != want.Action || len(msg.Paths) != 1 || msg.Paths[0] != want.Paths[0] || msg.View != want.View {
			t.Fatalf("unexpected received IPC message: %+v", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for IPC message delivery")
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close IPC server: %v", err)
	}
	if platform.TrySendIPC(dir, platform.IPCMessage{Action: "focus"}) {
		t.Fatal("expected TrySendIPC to fail cleanly after server shutdown")
	}
}

func TestSingleInstanceIPCLongStateDir(t *testing.T) {
	longDir := filepath.Join(
		t.TempDir(),
		"nested-macos-tmpdir-simulation-segment-alpha",
		"nested-macos-tmpdir-simulation-segment-beta",
		"ipc-state",
	)
	if len(longDir) < 110 {
		t.Fatalf("expected long test dir >= 110 bytes, got %d: %q", len(longDir), longDir)
	}
	srv, err := platform.StartIPCServer(longDir, nil)
	if err != nil {
		t.Fatalf("StartIPCServer on long path failed: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if !platform.TrySendIPC(longDir, platform.IPCMessage{Action: "focus"}) {
		t.Fatal("expected TrySendIPC to succeed on long stateDir socket")
	}
}

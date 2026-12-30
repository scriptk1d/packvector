// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !windows

package platform

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func ipcSocketPath(stateDir string) string {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = DefaultIPCStateDir()
	}
	cleanDir := filepath.Clean(stateDir)
	cand := filepath.Join(cleanDir, "instance.sock")
	if len(cand) <= 96 {
		return cand
	}
	// sockaddr_un.sun_path is limited to 104 bytes on macOS/BSD and 108 bytes on Linux.
	sum := sha256.Sum256([]byte(cleanDir))
	return filepath.Join("/tmp", fmt.Sprintf("pv-ipc-%d", os.Getuid()), fmt.Sprintf("%x.sock", sum[:8]))
}

// TrySendIPC attempts to forward msg to an already-running PackVector GUI instance over its
// per-user Unix domain socket. Returns true if an active instance acknowledged the message.
func TrySendIPC(stateDir string, msg IPCMessage) bool {
	sock := ipcSocketPath(stateDir)
	conn, err := net.DialTimeout("unix", sock, 250*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(800 * time.Millisecond))

	raw, err := json.Marshal(msg)
	if err != nil {
		return false
	}
	raw = append(raw, '\n')
	if _, err := conn.Write(raw); err != nil {
		return false
	}
	ack, err := bufio.NewReader(conn).ReadString('\n')
	return err == nil && strings.TrimSpace(ack) == "ok"
}

type unixIPCServer struct {
	sockPath string
	ln       net.Listener
	wg       sync.WaitGroup
	once     sync.Once
}

func (s *unixIPCServer) Close() error {
	var closeErr error
	s.once.Do(func() {
		closeErr = s.ln.Close()
		_ = os.Remove(s.sockPath)
		s.wg.Wait()
	})
	return closeErr
}

// StartIPCServer starts the primary single-instance Unix socket listener in stateDir.
func StartIPCServer(stateDir string, onMsg func(IPCMessage)) (io.Closer, error) {
	sock := ipcSocketPath(stateDir)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		return nil, err
	}
	// Clean stale socket if no live server responds.
	if probe, err := net.DialTimeout("unix", sock, 120*time.Millisecond); err == nil {
		_ = probe.Close()
		return nil, errors.New("ipc: another active instance already holds the socket")
	}
	_ = os.Remove(sock)

	ln, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sock, 0o600)

	srv := &unixIPCServer{sockPath: sock, ln: ln}
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(1 * time.Second))
				line, rErr := bufio.NewReader(io.LimitReader(c, 1<<20)).ReadBytes('\n')
				if rErr != nil && len(line) == 0 {
					return
				}
				var msg IPCMessage
				if err := json.Unmarshal(bytesTrimSpace(line), &msg); err != nil {
					return
				}
				_, _ = c.Write([]byte("ok\n"))
				if onMsg != nil && msg.Action != "ping" {
					onMsg(msg)
				}
			}(conn)
		}
	}()
	return srv, nil
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

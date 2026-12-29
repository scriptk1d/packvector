// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package platform

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type winIPCLock struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
	PID   int    `json:"pid"`
}

type winIPCEnvelope struct {
	Token   string     `json:"token"`
	Message IPCMessage `json:"message"`
}

func winIPCLockPath(stateDir string) string {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = DefaultIPCStateDir()
	}
	return filepath.Join(stateDir, "instance.lock.json")
}

// TrySendIPC forwards msg over an authenticated per-user loopback socket to an active Windows GUI instance.
func TrySendIPC(stateDir string, msg IPCMessage) bool {
	rawLock, err := os.ReadFile(winIPCLockPath(stateDir))
	if err != nil {
		return false
	}
	var lock winIPCLock
	if err := json.Unmarshal(rawLock, &lock); err != nil || lock.Addr == "" || lock.Token == "" {
		return false
	}
	conn, err := net.DialTimeout("tcp", lock.Addr, 250*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(800 * time.Millisecond))

	raw, err := json.Marshal(winIPCEnvelope{Token: lock.Token, Message: msg})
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

type winIPCServer struct {
	lockPath string
	ln       net.Listener
	wg       sync.WaitGroup
	once     sync.Once
}

func (s *winIPCServer) Close() error {
	var closeErr error
	s.once.Do(func() {
		closeErr = s.ln.Close()
		_ = os.Remove(s.lockPath)
		s.wg.Wait()
	})
	return closeErr
}

// StartIPCServer starts an authenticated per-user loopback IPC listener on Windows.
func StartIPCServer(stateDir string, onMsg func(IPCMessage)) (io.Closer, error) {
	lockPath := winIPCLockPath(stateDir)
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	if TrySendIPC(stateDir, IPCMessage{Action: "ping"}) {
		return nil, errors.New("ipc: another active instance already holds the lock")
	}

	var rnd [24]byte
	_, _ = io.ReadFull(rand.Reader, rnd[:])
	token := hex.EncodeToString(rnd[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	lockData, _ := json.Marshal(winIPCLock{
		Addr:  ln.Addr().String(),
		Token: token,
		PID:   os.Getpid(),
	})
	if wErr := os.WriteFile(lockPath, lockData, 0o600); wErr != nil {
		_ = ln.Close()
		return nil, wErr
	}

	srv := &winIPCServer{lockPath: lockPath, ln: ln}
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
				var env winIPCEnvelope
				if err := json.Unmarshal([]byte(strings.TrimSpace(string(line))), &env); err != nil {
					return
				}
				if subtle.ConstantTimeCompare([]byte(env.Token), []byte(token)) != 1 {
					return
				}
				_, _ = c.Write([]byte("ok\n"))
				if onMsg != nil && env.Message.Action != "ping" {
					onMsg(env.Message)
				}
			}(conn)
		}
	}()
	return srv, nil
}

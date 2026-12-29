// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func readLineUnbuffered(r io.Reader) ([]byte, error) {
	var out []byte
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				return bytes.TrimRight(out, "\r"), nil
			}
			out = append(out, b[0])
			if len(out) >= 4096 {
				return bytes.TrimRight(out, "\r"), nil
			}
			continue
		}
		if err != nil {
			if len(out) > 0 {
				return bytes.TrimRight(out, "\r"), nil
			}
			return nil, err
		}
	}
}

func resolveExplicitPassword(pwdFlag, pwdFile string) (string, error) {
	if pwdFlag != "" {
		return pwdFlag, nil
	}
	if strings.TrimSpace(pwdFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(pwdFile))
		if err != nil {
			return "", fmt.Errorf("read password file %q: %w", pwdFile, err)
		}
		trimmed := strings.TrimRight(string(raw), "\r\n")
		return trimmed, nil
	}
	return "", nil
}

func resolveCLIPasswordProvider(pwdFlag, pwdFile string, stderr io.Writer) (vfs.PasswordProvider, error) {
	explicit, err := resolveExplicitPassword(pwdFlag, pwdFile)
	if err != nil {
		return nil, err
	}
	if explicit != "" {
		return vfs.StaticPassword(explicit), nil
	}

	fd := int(os.Stdin.Fd())
	if !isTerminalFD(fd) {
		return nil, nil
	}

	var mu sync.Mutex
	return func(ctx context.Context, req vfs.PasswordRequest) ([]byte, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if req.Attempt > 32 {
			return nil, vfs.ErrInvalidPassword
		}
		mu.Lock()
		defer mu.Unlock()

		label := req.ArchiveName
		if req.EntryPath != "" {
			label += " (" + req.EntryPath + ")"
		}
		if req.Attempt > 1 {
			fmt.Fprintf(stderr, "Incorrect password. Retry (%d/32) for %s: ", req.Attempt, label)
		} else {
			fmt.Fprintf(stderr, "Enter password for %s: ", label)
		}
		sec, rErr := readPasswordNoEchoFromFD(fd)
		fmt.Fprintln(stderr)
		if rErr != nil {
			return nil, rErr
		}
		return sec, nil
	}, nil
}

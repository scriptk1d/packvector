// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package engine

import (
	"context"
	"slices"
	"sync"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

// PasswordBook maintains a bounded MRU list of passwords tried automatically before interactive prompting.
type PasswordBook struct {
	mu    sync.Mutex
	items []string
}

// NewPasswordBook constructs a PasswordBook preloaded with optional saved entries.
func NewPasswordBook(initial ...string) *PasswordBook {
	pb := &PasswordBook{}
	for _, p := range initial {
		pb.Remember(p)
	}
	return pb
}

// Remember inserts or promotes pwd to the front of the MRU password list (capped at 64 entries).
func (pb *PasswordBook) Remember(pwd string) {
	if pb == nil || pwd == "" {
		return
	}
	pb.mu.Lock()
	defer pb.mu.Unlock()
	out := make([]string, 0, min(len(pb.items)+1, 64))
	out = append(out, pwd)
	for _, existing := range pb.items {
		if existing != pwd && len(out) < 64 {
			out = append(out, existing)
		}
	}
	pb.items = out
}

// Remove deletes pwd from the saved MRU list.
func (pb *PasswordBook) Remove(pwd string) {
	if pb == nil {
		return
	}
	pb.mu.Lock()
	defer pb.mu.Unlock()
	pb.items = slices.DeleteFunc(pb.items, func(s string) bool { return s == pwd })
}

// Clear removes all saved passwords.
func (pb *PasswordBook) Clear() {
	if pb == nil {
		return
	}
	pb.mu.Lock()
	pb.items = nil
	pb.mu.Unlock()
}

// Replace overwrites the password book contents with entries (MRU order preserved, capped at 64).
func (pb *PasswordBook) Replace(entries []string) {
	if pb == nil {
		return
	}
	pb.mu.Lock()
	defer pb.mu.Unlock()
	seen := make(map[string]bool, len(entries))
	out := make([]string, 0, min(len(entries), 64))
	for _, e := range entries {
		if e != "" && !seen[e] && len(out) < 64 {
			seen[e] = true
			out = append(out, e)
		}
	}
	pb.items = out
}

// List returns a snapshot of saved passwords in MRU order.
func (pb *PasswordBook) List() []string {
	if pb == nil {
		return nil
	}
	pb.mu.Lock()
	defer pb.mu.Unlock()
	return slices.Clone(pb.items)
}

// Provider builds a vfs.PasswordProvider that tries book entries on early attempts (capped cleanly at Attempt <= 32)
// and promotes interactively entered passwords into the book when promptFn succeeds.
func (pb *PasswordBook) Provider(promptFn vfs.PasswordProvider) vfs.PasswordProvider {
	return func(ctx context.Context, req vfs.PasswordRequest) ([]byte, error) {
		if req.Attempt > 32 {
			return nil, vfs.ErrInvalidPassword
		}
		if pb != nil {
			pb.mu.Lock()
			saved := slices.Clone(pb.items)
			pb.mu.Unlock()
			idx := req.Attempt - 1
			if req.Attempt >= 1 && idx < len(saved) && idx < 28 {
				return []byte(saved[idx]), nil
			}
		}
		if promptFn == nil {
			return nil, vfs.ErrPasswordRequired
		}
		sec, err := promptFn(ctx, req)
		if err != nil {
			return nil, err
		}
		if pb != nil && len(sec) > 0 {
			pb.Remember(string(sec))
		}
		return sec, nil
	}
}

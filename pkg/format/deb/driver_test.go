// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package deb

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/scriptk1d/packvector/pkg/vfs"
)

func buildArArchive(members []struct {
	name string
	data []byte
}) []byte {
	var buf bytes.Buffer
	buf.Write(debArMagic)
	for _, m := range members {
		hdr := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8o%-10d`\n",
			m.name, 0, 0, 0, 0o100644, len(m.data))
		buf.WriteString(hdr)
		buf.Write(m.data)
		if len(m.data)%2 != 0 {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

func buildTarBytes(files map[string]string) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	return buf.Bytes()
}

func TestDebDriverProbeMembersAndWritableCaps(t *testing.T) {
	ctx := context.Background()
	drv := Driver{}
	if drv.ID() != "deb" || len(drv.Extensions()) < 3 {
		t.Fatalf("unexpected deb metadata: id=%q exts=%v", drv.ID(), drv.Extensions())
	}
	caps, writable := drv.WriterCaps()
	if !writable || caps.FormatID != "deb" || !caps.PreservesPOSIX {
		t.Fatalf("expected deb driver WriterCaps writable=true FormatID=deb PreservesPOSIX=true, got writable=%v caps=%+v", writable, caps)
	}

	ctrlTar := buildTarBytes(map[string]string{"./control": "Package: packvector-demo\nVersion: 1.0\n"})
	dataTar := buildTarBytes(map[string]string{"./usr/bin/hello": "#!/bin/sh\necho hi\n"})
	arRaw := buildArArchive([]struct {
		name string
		data []byte
	}{
		{name: "debian-binary", data: []byte("2.0\n")},
		{name: "control.tar", data: ctrlTar},
		{name: "data.tar", data: dataTar},
	})

	pCtx := vfs.BuildProbeContext("demo.deb", int64(len(arRaw)), bytes.NewReader(arRaw))
	if score := drv.Probe(ctx, pCtx); score != 100 {
		t.Fatalf("expected Probe score 100 for standard ar .deb, got %d", score)
	}

	members, err := scanDebMembers(bytes.NewReader(arRaw), int64(len(arRaw)))
	if err != nil || len(members) != 3 {
		t.Fatalf("scanDebMembers failed: members=%d err=%v", len(members), err)
	}
	if members[0].name != "debian-binary" || members[1].name != "control.tar" || members[2].name != "data.tar" {
		t.Fatalf("unexpected member names: %+v", members)
	}

	// OpenWrt tar-wrapped .ipk probe verification
	ipkTar := buildTarBytes(map[string]string{
		"./debian-binary": "2.0\n",
		"./data.tar":      string(dataTar),
	})
	ipkProbe := vfs.BuildProbeContext("pkg_1.0_all.ipk", int64(len(ipkTar)), bytes.NewReader(ipkTar))
	if score := drv.Probe(ctx, ipkProbe); score < 95 {
		t.Fatalf("expected high Probe score for tar-wrapped .ipk, got %d", score)
	}

	// Malformed inputs should reject cleanly without panics
	if _, err := scanDebMembers(bytes.NewReader([]byte("not-ar")), 6); !errors.Is(err, vfs.ErrCorruptArchive) {
		t.Fatalf("expected ErrCorruptArchive for tiny payload, got %v", err)
	}
}

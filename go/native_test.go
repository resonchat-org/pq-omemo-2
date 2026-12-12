// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	name := "libomemo_pq_go.so"
	switch runtime.GOOS {
	case "windows":
		name = "omemo_pq_go.dll"
	case "darwin":
		name = "libomemo_pq_go.dylib"
	}
	path, err := filepath.Abs(filepath.Join("rust", "target", "release", name))
	if err != nil {
		panic(err)
	}
	if err = Init(path); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func TestHybridFingerprint(t *testing.T) {
	ik := bytes.Repeat([]byte{0x11}, 32)
	h, err := HybridFingerprint(ik, bytes.Repeat([]byte{0x22}, 2592))
	if err != nil || h != "6b6ea370b7cbc0078f992487b235ab384a7f272b232e508a2d27da9b42f1def7f2def0daffbdfd91a33065c1e383473a1eacce6e5709833d286c5e399e19c77a" {
		t.Fatal(h, err)
	}
	f := Fingerprint{42, ClassicalFingerprint(ik), h}
	got := ParseFingerprints("xmpp:alice@ex?omemo-sid-42=" + strings.Repeat("00", 32) + ";" + f.URIParams(true))
	if len(got) != 1 || got[0] != f {
		t.Fatal(got)
	}
}

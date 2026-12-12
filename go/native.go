// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

// Package omemopq implements the monocles PQ-OMEMO2 profile. Call Init once,
// then Open one Manager for each local account. The caller owns XMPP transport
// and durable storage. No library is loaded just by importing this package.
package omemopq

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/fxamacker/cbor/v2"
)

type library struct {
	path string
	call func(*byte, uintptr, **byte) uintptr
	free func(*byte, uintptr)
}

var loaded atomic.Pointer[library]
var loadMu sync.Mutex

// Init loads the matching Rust library for the lifetime of this process.
// Use an absolute path in a trusted installation directory.
func Init(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("omemopq: absolute library path required")
	}
	loadMu.Lock()
	defer loadMu.Unlock()
	if prev := loaded.Load(); prev != nil {
		if prev.path == path {
			return nil
		}
		return errors.New("omemopq: another library already loaded")
	}
	call, free, err := symbols(path)
	if err != nil {
		return fmt.Errorf("omemopq: %w", err)
	}
	lib := &library{path: path}
	purego.RegisterFunc(&lib.call, call)
	purego.RegisterFunc(&lib.free, free)
	loaded.Store(lib)
	return nil
}

// ErrorKind can be tested with errors.Is, even when wrapped in a native error.
type ErrorKind string

func (k ErrorKind) Error() string { return "omemopq: " + string(k) }

const (
	ErrDuplicate       ErrorKind = "DuplicatedMessage"
	ErrMissingSession  ErrorKind = "SessionNotFound"
	ErrReusedBaseKey   ErrorKind = "ReusedBaseKey"
	ErrPayload         ErrorKind = "PayloadAuthentication"
	ErrSignature       ErrorKind = "SignatureValidationFailed"
	ErrPreKey          ErrorKind = "InvalidPreKeyId"
	ErrSignedPreKey    ErrorKind = "InvalidSignedPreKeyId"
	ErrKEMPreKey       ErrorKind = "InvalidKyberPreKeyId"
	ErrInvalidMessage  ErrorKind = "InvalidMessage"
	ErrUntrusted       ErrorKind = "UntrustedIdentity"
	ErrIdentityChanged ErrorKind = "IdentityChanged"
	ErrPinConflict     ErrorKind = "PQIdentityChanged"
	ErrNoRecipient     ErrorKind = "NoRecipient"
	ErrNotForDevice    ErrorKind = "NotForDevice"
	ErrBundle          ErrorKind = "InvalidBundle"
	ErrDeviceIDInUse   ErrorKind = "DeviceIDInUse"
	ErrStorage         ErrorKind = "InvalidStore"
)

func invoke[T any](op string, args ...any) (T, error) {
	var zero T
	lib := loaded.Load()
	if lib == nil {
		return zero, errors.New("omemopq: call Init before using cryptography")
	}
	if args == nil {
		args = []any{}
	}
	input, err := cbor.Marshal(map[string][]any{op: args})
	if err != nil {
		return zero, err
	}
	defer clear(input)
	var out *byte
	n := lib.call(&input[0], uintptr(len(input)), &out)
	if out == nil {
		return zero, errors.New("omemopq: empty native result")
	}
	defer lib.free(out, n)
	var result struct {
		Value  *T
		Kind   ErrorKind
		Detail string
	}
	if err = cbor.Unmarshal(unsafe.Slice(out, n), &result); err != nil {
		return zero, err
	}
	if result.Kind != "" {
		return zero, fmt.Errorf("%s: %w: %s", op, result.Kind, result.Detail)
	}
	if result.Value == nil {
		return zero, fmt.Errorf("omemopq: invalid result for %s", op)
	}
	return *result.Value, nil
}

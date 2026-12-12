// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"bytes"
	"sync"

	"github.com/fxamacker/cbor/v2"
)

// Store is exclusive to one local device. Protect its contents as private keys.
// Load returns nil for absent records. Commit atomically applies all records,
// deleting nil entries. On error the entire previous state must remain intact.
// The manager serializes calls. Never open concurrent managers over one store.
type Store interface {
	Load(key string) ([]byte, error)
	Commit(records map[string][]byte) error
}

// MemoryStore is a volatile Store for ephemeral clients and tests.
type MemoryStore struct {
	mu   sync.Mutex
	data map[string][]byte
}

func (s *MemoryStore) Load(key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.data[key]), nil
}
func (s *MemoryStore) Commit(records map[string][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil {
		s.data = make(map[string][]byte)
	}
	for k, v := range records {
		if v == nil {
			delete(s.data, k)
		} else {
			s.data[k] = bytes.Clone(v)
		}
	}
	return nil
}

type changes map[string][]byte

func (c changes) deleteSession(a Address) {
	c[a.record()] = nil
	c[a.heartbeatRecord()] = nil
}

func (c changes) put(k string, v any) error {
	b, err := cbor.Marshal(v)
	if err == nil {
		c[k] = b
	}
	return err
}

func read[T any](s Store, k string) (*T, error) {
	data, err := s.Load(k)
	if err != nil || data == nil {
		return nil, err
	}
	var v *T
	if cbor.Unmarshal(data, &v) != nil || v == nil {
		return nil, ErrStorage
	}
	return v, nil
}

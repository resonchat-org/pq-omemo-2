// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"math/big"
	"slices"
	"time"
)

// PreKey uses tagged libsignal public keys. The XML codec removes the EC tag.
type PreKey struct {
	ID        uint32 `cbor:"id"`
	Public    []byte `cbor:"public"`
	Signature []byte `cbor:"signature,omitempty"`
}

type Signatures struct {
	PQ []byte `cbor:"pq"`
	IK []byte `cbor:"ik"`
}

type Auth struct {
	Identity []byte
	Signatures
}

type Bundle struct {
	Identity        []byte
	SignedPreKey    PreKey
	PreKeys         []PreKey
	KEMSignedPreKey PreKey
	KEMPreKeys      []PreKey
	Auth            Auth
}

func (a Auth) valid() bool { return len(a.Identity) == 2592 && len(a.PQ) == 4627 && len(a.IK) == 64 }
func (b Bundle) validate() error {
	if len(b.Identity) != 33 || b.Identity[0] != 5 || !b.Auth.valid() {
		return ErrBundle
	}
	for i, keys := range [][]PreKey{append([]PreKey{b.SignedPreKey}, b.PreKeys...), append([]PreKey{b.KEMSignedPreKey}, b.KEMPreKeys...)} {
		seen := map[uint32]bool{}
		for j, k := range keys {
			if i == 0 && (len(k.Public) != 33 || k.Public[0] != 5) || i == 1 && (len(k.Public) != 1569 || k.Public[0] != 10) {
				return ErrBundle
			}
			if (i == 1 || j == 0) && len(k.Signature) != 64 {
				return ErrBundle
			}
			if j == 0 && i == 0 {
				continue
			}
			if seen[k.ID] {
				return ErrBundle
			}
			seen[k.ID] = true
		}
	}
	return nil
}

func (b Bundle) transcript() any {
	return struct {
		Signed  PreKey   `cbor:"signed"`
		KEM     PreKey   `cbor:"kem"`
		OneTime []PreKey `cbor:"one_time"`
	}{b.SignedPreKey, b.KEMSignedPreKey, b.KEMPreKeys}
}

// Verify checks both identity signatures over the v4 bundle transcript.
// BuildSession additionally authenticates the selected signed prekeys.
func (b Bundle) Verify() error {
	_, err := b.verifiedFingerprint()
	return err
}

func (b Bundle) verifiedFingerprint() (string, error) {
	if err := b.validate(); err != nil {
		return "", err
	}
	return invoke[string]("VerifyBundle", b.Identity, b.Auth.Identity, b.Auth.Signatures, b.transcript())
}

type peerInput struct {
	Local   Address `cbor:"local"`
	Key     []byte  `cbor:"key"`
	Remote  Address `cbor:"remote"`
	Session []byte  `cbor:"session"`
}

func (m *Manager) input(a Address, record []byte) peerInput {
	return peerInput{m.local.Address, m.local.Secret.Classical, a, record}
}
func choose(keys []PreKey) (*PreKey, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keys))))
	if err != nil {
		return nil, err
	}
	return &keys[n.Int64()], nil
}

// BuildSession establishes or rebuilds a PQXDH session. A changed identity
// requires an explicit decision from the client before replacing a session.
func (m *Manager) BuildSession(a Address, b Bundle) error { return m.buildSession(a, b, false) }

// EnsureSession keeps a usable session established while the bundle was fetched.
func (m *Manager) EnsureSession(a Address, b Bundle) error { return m.buildSession(a, b, true) }

func (m *Manager) buildSession(a Address, b Bundle, ifNeeded bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.JID = bare(a.JID)
	if a.ID == 0 || a == m.local.Address || len(b.PreKeys) == 0 && !m.allowMissing {
		return ErrBundle
	}
	if err := b.validate(); err != nil {
		return err
	}
	p, err := m.peer(a.JID)
	if err != nil {
		return err
	}
	if ifNeeded {
		info, err := m.inspect(a.JID, p, []uint32{a.ID}, false)
		if err != nil {
			return err
		}
		if info[a.ID].Usable {
			return nil
		}
	}
	fp := ClassicalFingerprint(b.Identity)
	if err = p.check(a.ID, fp, b.Auth.Identity); err != nil {
		return err
	}
	ec, err := choose(b.PreKeys)
	if err != nil {
		return err
	}
	kem, err := choose(b.KEMPreKeys)
	if err != nil {
		return err
	}
	if kem == nil {
		kem = &b.KEMSignedPreKey
	}
	record, err := m.store.Load(a.record())
	if err != nil {
		return err
	}
	next, err := invoke[[]byte]("Build", m.input(a, record), b.Identity, b.Auth.Identity, b.Auth.Signatures, b.transcript(), ec, kem, m.now().UnixMilli())
	if err != nil {
		return err
	}
	p.remember(a.ID, fp, b.Auth.Identity, m.tofu)
	return m.savePeer(a.JID, p, changes{a.record(): next})
}

const (
	rotateAfter = 30 * 24 * time.Hour
	archiveFor  = 90 * 24 * time.Hour
)

type inventory struct {
	Signed, EC, KEM uint32
	Rotated         time.Time
	Bundle          Bundle
	Archive         []archived
}
type archived struct {
	At          time.Time
	Signed, KEM uint32
}

func keyName(kind string, id uint32) string { return fmt.Sprintf("key/%s/%d", kind, id) }

type generatedPreKey struct {
	PreKey
	Record []byte
}

func (m *Manager) generate(c changes, kind string, seq *uint32, count int) ([]PreKey, error) {
	if count <= 0 {
		return nil, nil
	}
	if uint64(*seq)+uint64(count) > uint64(^uint32(0)) {
		return nil, ErrStorage
	}
	records, err := invoke[[]generatedPreKey]("Generate", kind, *seq+1, count, m.now().UnixMilli(), m.local.Secret.Classical)
	if err != nil {
		return nil, err
	}
	keys := make([]PreKey, len(records))
	for i, r := range records {
		c[keyName(kind, r.ID)] = r.Record
		keys[i] = r.PreKey
		*seq = r.ID
	}
	return keys, nil
}

// Bundle returns the current PEP bundle. Signed keys rotate together, with an
// archive for delayed prekey messages. Only consumed one-time keys are replaced.
func (m *Manager) Bundle() (Bundle, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, err := read[inventory](m.store, "inventory")
	if err != nil {
		return Bundle{}, err
	}
	if inv == nil {
		inv = &inventory{}
	} else if !bytes.Equal(inv.Bundle.Identity, m.public.Classical) || !bytes.Equal(inv.Bundle.Auth.Identity, m.public.PQ) {
		return Bundle{}, ErrStorage
	}
	now := m.now()
	c := changes{}
	b := &inv.Bundle
	if inv.Rotated.IsZero() || now.Before(inv.Rotated) || now.Sub(inv.Rotated) >= rotateAfter {
		if !inv.Rotated.IsZero() {
			inv.Archive = append(inv.Archive, archived{now, b.SignedPreKey.ID, b.KEMSignedPreKey.ID})
		}
		signed, err := m.generate(c, "signed", &inv.Signed, 1)
		if err != nil {
			return Bundle{}, err
		}
		kem, err := m.generate(c, "kem", &inv.KEM, 1)
		if err != nil {
			return Bundle{}, err
		}
		b.SignedPreKey = signed[0]
		b.KEMSignedPreKey = kem[0]
		inv.Rotated = now
	}
	inv.Archive = slices.DeleteFunc(inv.Archive, func(old archived) bool {
		if now.Sub(old.At) < archiveFor {
			return false
		}
		c[keyName("signed", old.Signed)] = nil
		c[keyName("kem", old.KEM)] = nil
		c[keyName("uses", old.KEM)] = nil
		return true
	})
	ec, err := m.generate(c, "ec", &inv.EC, m.pool.EC-len(b.PreKeys))
	if err != nil {
		return Bundle{}, err
	}
	kem, err := m.generate(c, "kem", &inv.KEM, m.pool.KEM-len(b.KEMPreKeys))
	if err != nil {
		return Bundle{}, err
	}
	if len(c) == 0 && b.Auth.valid() {
		return *b, b.validate()
	}
	b.Identity = bytes.Clone(m.public.Classical)
	b.Auth.Identity = bytes.Clone(m.public.PQ)
	b.PreKeys = append(b.PreKeys, ec...)
	b.KEMPreKeys = append(b.KEMPreKeys, kem...)
	b.Auth.Signatures, err = invoke[Signatures]("SignBundle", m.local.Secret.Classical, m.local.Secret.PQ, b.transcript())
	if err != nil {
		return Bundle{}, err
	}
	if err = b.validate(); err != nil {
		return Bundle{}, err
	}
	if err = c.put("inventory", inv); err != nil {
		return Bundle{}, err
	}
	if err = m.store.Commit(c); err != nil {
		return Bundle{}, err
	}
	return *b, nil
}

// BundleToPublish replenishes and rotates the local bundle, then compares it
// with the copy fetched from PEP. Pass nil if the item was missing or invalid.
// A failed publication can be retried with the same published copy.
func (m *Manager) BundleToPublish(published *Bundle) (*Bundle, error) {
	current, err := m.Bundle()
	if err != nil {
		return nil, err
	}
	if published != nil && current.sameMaterial(*published) {
		return nil, nil
	}
	return &current, nil
}

func (b Bundle) sameMaterial(other Bundle) bool {
	equalKey := func(a, b PreKey) bool {
		return a.ID == b.ID && bytes.Equal(a.Public, b.Public) && bytes.Equal(a.Signature, b.Signature)
	}
	equalPool := func(a, b []PreKey) bool {
		if len(a) != len(b) {
			return false
		}
		keys := make(map[uint32]PreKey, len(a))
		for _, key := range a {
			keys[key.ID] = key
		}
		for _, key := range b {
			previous, ok := keys[key.ID]
			if !ok || !equalKey(previous, key) {
				return false
			}
			delete(keys, key.ID)
		}
		return true
	}
	return bytes.Equal(b.Identity, other.Identity) &&
		bytes.Equal(b.Auth.Identity, other.Auth.Identity) &&
		bytes.Equal(b.Auth.IK, other.Auth.IK) && bytes.Equal(b.Auth.PQ, other.Auth.PQ) &&
		equalKey(b.SignedPreKey, other.SignedPreKey) &&
		equalKey(b.KEMSignedPreKey, other.KEMSignedPreKey) &&
		equalPool(b.PreKeys, other.PreKeys) && slices.EqualFunc(b.KEMPreKeys, other.KEMPreKeys, equalKey)
}

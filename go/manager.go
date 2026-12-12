// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

type Address struct {
	JID string
	ID  uint32
}

func (a Address) record() string { return fmt.Sprintf("session/%s/%d", a.JID, a.ID) }

func (a Address) heartbeatRecord() string { return "heartbeat/" + a.record() }

func bare(jid string) string {
	name, _, _ := strings.Cut(jid, "/")
	if name == "" || !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return ""
	}
	return strings.ToLower(name)
}

type Config struct {
	JID string
	// DeviceID is generated for new devices if zero.
	DeviceID uint32
	// ReservedDeviceIDs contains IDs already in use on the local account,
	// from PEP. It is consulted only when creating a new device.
	ReservedDeviceIDs []uint32
	// TrustOnFirstUse allows sending to new identities until a verified one exists.
	TrustOnFirstUse    bool
	AllowMissingPreKey bool
	// Pool defaults to 100 EC and 32 one-time KEM prekeys.
	Pool *PoolSize
}
type PoolSize struct{ EC, KEM int }

type keyPair struct{ Classical, PQ []byte }
type localDevice struct {
	Address
	Secret keyPair
}
type Manager struct {
	mu                 sync.Mutex
	store              Store
	local              localDevice
	public             keyPair
	pool               PoolSize
	tofu, allowMissing bool
	now                func() time.Time
}

// Open restores the account's device, or persists a new identity on first use.
func Open(store Store, c Config) (*Manager, error) {
	jid := bare(c.JID)
	if store == nil || jid == "" {
		return nil, errors.New("omemopq: require store and local JID")
	}
	pool := PoolSize{100, 32}
	if c.Pool != nil {
		pool = *c.Pool
	}
	if pool.EC < 0 || pool.EC > 1024 || pool.KEM < 0 || pool.KEM > 1024 || pool.EC == 0 && !c.AllowMissingPreKey {
		return nil, errors.New("omemopq: invalid prekey pool")
	}
	d, err := read[localDevice](store, "local")
	if err != nil {
		return nil, err
	}
	var public keyPair
	if d == nil {
		id := c.DeviceID
		if id != 0 && slices.Contains(c.ReservedDeviceIDs, id) {
			return nil, ErrDeviceIDInUse
		}
		for id == 0 {
			n, err := rand.Int(rand.Reader, big.NewInt(1<<31-1))
			if err != nil {
				return nil, err
			}
			if candidate := uint32(n.Int64()) + 1; !slices.Contains(c.ReservedDeviceIDs, candidate) {
				id = candidate
			}
		}
		keys, err := invoke[struct{ Secret, Public keyPair }]("Identity")
		if err != nil {
			return nil, err
		}
		d = &localDevice{Address{jid, id}, keys.Secret}
		public = keys.Public
		records := changes{}
		if err = records.put("local", d); err != nil {
			return nil, err
		}
		if err = store.Commit(records); err != nil {
			return nil, err
		}
	} else {
		if d.JID != jid || d.ID == 0 || c.DeviceID != 0 && c.DeviceID != d.ID {
			return nil, fmt.Errorf("%w: account or device mismatch", ErrStorage)
		}
		public, err = invoke[keyPair]("Public", d.Secret.Classical, d.Secret.PQ)
		if err != nil {
			return nil, err
		}
	}
	return &Manager{store: store, local: *d, public: public, pool: pool, tofu: c.TrustOnFirstUse, allowMissing: c.AllowMissingPreKey, now: time.Now}, nil
}

func (m *Manager) Address() Address { return m.local.Address }

// PublicIdentity returns independent copies of the local classical and PQ keys.
func (m *Manager) PublicIdentity() (classical, postQuantum []byte) {
	return bytes.Clone(m.public.Classical), bytes.Clone(m.public.PQ)
}

func (m *Manager) Fingerprint() (Fingerprint, error) {
	h, err := HybridFingerprint(m.public.Classical, m.public.PQ)
	return Fingerprint{m.local.ID, ClassicalFingerprint(m.public.Classical), h}, err
}

type Trust uint8

const (
	Undecided Trust = iota
	Untrusted
	Trusted
	Verified
	VerifiedX509
	Compromised
)

func (t Trust) CanSend() bool { return t == Trusted || t == Verified || t == VerifiedX509 }

type identity struct {
	Trust Trust
	Pin   []byte
}
type peerState struct {
	Devices    map[uint32]string
	Identities map[string]identity
	// nil until the first PEP snapshot. An empty list revokes all recipients.
	Announced []uint32
}

func (p *peerState) active(id uint32) bool {
	return p.Announced == nil || slices.Contains(p.Announced, id)
}
func (m *Manager) peer(jid string) (*peerState, error) {
	if jid == "" {
		return nil, errors.New("omemopq: empty JID")
	}
	p, err := read[peerState](m.store, "peer/"+jid)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return &peerState{Devices: map[uint32]string{}, Identities: map[string]identity{}}, nil
	}
	if p.Devices == nil || p.Identities == nil {
		return nil, ErrStorage
	}
	// An empty stored byte string represents the same missing pin as null.
	for fp, status := range p.Identities {
		if status.Pin != nil && len(status.Pin) == 0 {
			status.Pin = nil
			p.Identities[fp] = status
		}
	}
	return p, nil
}

func (p *peerState) check(id uint32, fp string, pq []byte) error {
	if prev := p.Devices[id]; prev != "" && prev != fp {
		return ErrIdentityChanged
	}
	status := p.Identities[fp]
	if status.Trust == Compromised {
		return ErrUntrusted
	}
	if pq != nil && status.Pin != nil && !bytes.Equal(status.Pin, pq) {
		return ErrPinConflict
	}
	return nil
}

func (p *peerState) remember(id uint32, fp string, pq []byte, tofu bool) {
	status, ok := p.Identities[fp]
	if !ok && tofu {
		status.Trust = Trusted
		for _, existing := range p.Identities {
			if existing.Trust == Verified || existing.Trust == VerifiedX509 {
				status.Trust = Undecided
				break
			}
		}
	}
	status.Pin = pq
	p.Identities[fp] = status
	p.Devices[id] = fp
}

func (m *Manager) savePeer(jid string, p *peerState, c changes) error {
	if err := c.put("peer/"+jid, p); err != nil {
		return err
	}
	return m.store.Commit(c)
}

// SetTrust applies to a classical fingerprint, never just a reusable device ID.
func (m *Manager) SetTrust(jid, fp string, t Trust) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	jid = bare(jid)
	p, err := m.peer(jid)
	if err != nil {
		return err
	}
	s, ok := p.Identities[fp]
	if !ok || t > Compromised {
		return ErrUntrusted
	}
	s.Trust = t
	p.Identities[fp] = s
	return m.savePeer(jid, p, changes{})
}

// VerifyFingerprint verifies a scanned device against its locally pinned
// identity without a network fetch. A stale device ID or missing pin fails closed.
func (m *Manager) VerifyFingerprint(owner string, expected Fingerprint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	owner = bare(owner)
	p, err := m.peer(owner)
	if err != nil {
		return err
	}
	fp := p.Devices[expected.DeviceID]
	if fp == "" {
		return ErrMissingSession
	}
	if !strings.EqualFold(fp, expected.Classical) {
		return ErrIdentityChanged
	}
	status := p.Identities[fp]
	if status.Trust == Compromised {
		return ErrUntrusted
	}
	if len(status.Pin) == 0 {
		return ErrPinConflict
	}
	ik, err := hex.DecodeString(fp)
	if err != nil {
		return ErrStorage
	}
	hybrid, err := HybridFingerprint(ik, status.Pin)
	if err != nil {
		return err
	}
	if !strings.EqualFold(hybrid, expected.Hybrid) {
		return ErrPinConflict
	}
	if status.Trust == Verified || status.Trust == VerifiedX509 {
		return nil
	}
	status.Trust = Verified
	p.Identities[fp] = status
	return m.savePeer(owner, p, changes{})
}

// VerifyHybrid checks a fingerprint obtained via an authenticated channel.
// A matching, dual-signed bundle authorizes replacement of the PQ pin.
// Drop sessions using the previous pin so they cannot inherit verification.
func (m *Manager) VerifyHybrid(jid string, b Bundle, expected string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	jid = bare(jid)
	h, err := b.verifiedFingerprint()
	if err != nil {
		return err
	}
	if !strings.EqualFold(h, expected) {
		return ErrPinConflict
	}
	p, err := m.peer(jid)
	if err != nil {
		return err
	}
	fp := ClassicalFingerprint(b.Identity)
	old := p.Identities[fp]
	if old.Trust == Compromised {
		return ErrUntrusted
	}
	c := changes{}
	samePin := bytes.Equal(old.Pin, b.Auth.Identity)
	if samePin && (old.Trust == Verified || old.Trust == VerifiedX509) {
		return nil
	}
	if !samePin {
		for id, f := range p.Devices {
			if f == fp {
				delete(p.Devices, id)
				c.deleteSession(Address{jid, id})
			}
		}
	}
	p.Identities[fp] = identity{Verified, b.Auth.Identity}
	return m.savePeer(jid, p, c)
}

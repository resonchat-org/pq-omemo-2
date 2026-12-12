// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
)

// Devices returns the last PEP snapshot. Until the first announcement it
// returns devices learned through authenticated sessions.
func (m *Manager) Devices(owner string) ([]uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.peer(bare(owner))
	if err != nil {
		return nil, err
	}
	return p.devices(), nil
}

func (p *peerState) devices() []uint32 {
	if p.Announced != nil {
		return p.Announced
	}
	return p.knownDeviceIDs()
}

func (p *peerState) knownDeviceIDs() []uint32 {
	ids := make([]uint32, 0, len(p.Devices))
	for id := range p.Devices {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// DevicesWithoutSessions repeats discovery after a restart or a failed fetch.
func (m *Manager) DevicesWithoutSessions(owner string) ([]uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	owner = bare(owner)
	p, err := m.peer(owner)
	if err != nil {
		return nil, err
	}
	return m.missing(owner, p, p.devices())
}

func (m *Manager) missing(owner string, p *peerState, ids []uint32) ([]uint32, error) {
	infos, err := m.inspect(owner, p, ids, false)
	if err != nil {
		return nil, err
	}
	var missing []uint32
	for _, id := range ids {
		if (Address{owner, id}) != m.local.Address && !infos[id].Usable {
			missing = append(missing, id)
		}
	}
	return missing, nil
}

type DeviceListUpdate struct {
	NeedSession []uint32
	OwnMissing  bool
}
type sessionInfo struct {
	Identity []byte
	Hybrid   string
	Usable   bool
}

// Inspect records in one native call. Device discovery does not need the
// (much larger) pinned PQ keys or the hybrid fingerprints.
func (m *Manager) inspect(jid string, p *peerState, ids []uint32, hybrid bool) (map[uint32]sessionInfo, error) {
	var records [][2][]byte
	var known []uint32
	for _, id := range ids {
		fp := p.Devices[id]
		if fp == "" {
			continue
		}
		record, err := m.store.Load(Address{jid, id}.record())
		if err != nil {
			return nil, err
		}
		if record == nil {
			continue
		}
		var pin []byte
		if hybrid {
			pin = p.Identities[fp].Pin
		}
		records = append(records, [2][]byte{record, pin})
		known = append(known, id)
	}
	out := make(map[uint32]sessionInfo, len(known))
	if len(known) == 0 {
		return out, nil
	}
	infos, err := invoke[[]sessionInfo]("Info", records, m.now().UnixMilli())
	if err != nil {
		return nil, err
	}
	if len(infos) != len(known) {
		return nil, ErrStorage
	}
	for i, id := range known {
		if ClassicalFingerprint(infos[i].Identity) != p.Devices[id] {
			return nil, ErrStorage
		}
		out[id] = infos[i]
	}
	return out, nil
}

// RegisterDevices applies a complete PEP device list and reports which
// bundles to fetch. Removed devices retain sessions for archived messages.
func (m *Manager) RegisterDevices(jid string, ids []uint32) (DeviceListUpdate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	jid = bare(jid)
	var update DeviceListUpdate
	p, err := m.peer(jid)
	if err != nil {
		return update, err
	}
	if err = validateIDs(ids); err != nil {
		return update, err
	}
	unchanged := p.Announced != nil && slices.Equal(p.Announced, ids)
	p.Announced = append([]uint32{}, ids...)
	update.OwnMissing = jid == m.local.JID && !p.active(m.local.ID)
	update.NeedSession, err = m.missing(jid, p, ids)
	if err != nil {
		return update, err
	}
	if unchanged {
		return update, nil
	}
	return update, m.savePeer(jid, p, changes{})
}

type Session struct {
	Fingerprint
	Active, Usable bool
	Trust          Trust
}

// Sessions returns all known sessions, including inactive devices.
func (m *Manager) Sessions(jid string) ([]Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	jid = bare(jid)
	p, err := m.peer(jid)
	if err != nil {
		return nil, err
	}
	ids := p.knownDeviceIDs()
	infos, err := m.inspect(jid, p, ids, true)
	if err != nil {
		return nil, err
	}
	var out []Session
	for _, id := range ids {
		info, ok := infos[id]
		if !ok {
			return nil, ErrStorage
		}
		fp := p.Devices[id]
		out = append(out, Session{Fingerprint{id, fp, info.Hybrid}, p.active(id), info.Usable, p.Identities[fp].Trust})
	}
	return out, nil
}

// DeleteSession forgets the ratchet but preserves trust and PQ pins.
func (m *Manager) DeleteSession(a Address) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.JID = bare(a.JID)
	p, err := m.peer(a.JID)
	if err != nil {
		return err
	}
	delete(p.Devices, a.ID)
	c := changes{}
	c.deleteSession(a)
	return m.savePeer(a.JID, p, c)
}

// Identity retains the trust decision and pin even after deleting a session.
type Identity struct {
	Classical, Hybrid string
	Trust             Trust
}

func (m *Manager) Identities(owner string) ([]Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.peer(bare(owner))
	if err != nil {
		return nil, err
	}
	if len(p.Identities) == 0 {
		return nil, nil
	}
	result := make([]Identity, 0, len(p.Identities))
	keys := make([]any, 0, len(p.Identities))
	for fp, status := range p.Identities {
		ik, err := hex.DecodeString(fp)
		if err != nil {
			return nil, ErrStorage
		}
		keys = append(keys, [2][]byte{ik, status.Pin})
		result = append(result, Identity{Classical: fp, Trust: status.Trust})
	}
	hybrids, err := invoke[[]string]("Identities", keys...)
	if err != nil {
		return nil, err
	}
	if len(hybrids) != len(result) {
		return nil, ErrStorage
	}
	for i := range result {
		result[i].Hybrid = hybrids[i]
	}
	slices.SortFunc(result, func(a, b Identity) int { return strings.Compare(a.Classical, b.Classical) })
	return result, nil
}

// ReconcilePin authenticates a missing pin without replacing a known key.
func (m *Manager) ReconcilePin(a Address, b Bundle) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.JID = bare(a.JID)
	p, err := m.peer(a.JID)
	if err != nil {
		return err
	}
	fp := p.Devices[a.ID]
	if fp == "" {
		return ErrMissingSession
	}
	if fp != ClassicalFingerprint(b.Identity) {
		return ErrIdentityChanged
	}
	if err = b.Verify(); err != nil {
		return err
	}
	status := p.Identities[fp]
	if status.Pin != nil {
		if !bytes.Equal(status.Pin, b.Auth.Identity) {
			return ErrPinConflict
		}
		return nil
	}
	status.Pin = b.Auth.Identity
	p.Identities[fp] = status
	return m.savePeer(a.JID, p, changes{})
}

// SetGroupMembers replaces a room's complete roster. Pass an explicit
// Recipients list to Encrypt to override the roster for a single message.
func (m *Manager) SetGroupMembers(room string, members []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	room = bare(room)
	if room == "" {
		return errors.New("omemopq: empty room")
	}
	owners := make([]string, 0, len(members))
	for _, member := range members {
		jid := bare(member)
		if jid == "" {
			return errors.New("omemopq: empty group member")
		}
		owners = append(owners, jid)
	}
	slices.Sort(owners)
	c := changes{}
	if err := c.put("group/"+room, slices.Compact(owners)); err != nil {
		return err
	}
	return m.store.Commit(c)
}

func (m *Manager) GroupMembers(room string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	members, err := read[[]string](m.store, "group/"+bare(room))
	if err != nil || members == nil {
		return nil, err
	}
	return *members, nil
}

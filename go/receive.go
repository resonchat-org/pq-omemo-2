// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"bytes"
	"slices"
	"strings"
	"time"
)

// Incoming.From must be the real sender JID. Set To to the room for MUC,
// or the original destination for sent carbons. Stamp is the authenticated
// archive/delay timestamp, or zero for live messages.
type Incoming struct {
	From, To string
	Stamp    time.Time
	Message  EncryptedMessage
}

// Decrypted reports work for the caller after persistence succeeds. Reflected
// marks an echo from this device and carries no authenticated content.
type Decrypted struct {
	Sender      Address
	Content     Content
	Fingerprint string
	Trust       Trust
	PreKey      bool
	// Complete only a newly established session. Multiple messages on the
	// same chain can carry a prekey before our reply reaches the sender.
	CompletionDue   bool
	RepublishBundle bool
	HeartbeatDue    bool
	// PQPinMissing asks the client to fetch the sender bundle for ReconcilePin.
	PQPinMissing bool
	Reflected    bool
	NoPayload    bool // Ignore a header-only stanza without advancing a session.
}

type preKeyInfo struct {
	Identity []byte
	Signed   uint32
	EC, KEM  *uint32
}

type candidate struct {
	key  MessageKey
	info *preKeyInfo
}

func (m *Manager) candidates(sender Address, msg EncryptedMessage) ([]candidate, error) {
	var list []candidate
	var transcript [][3]any
	var indices []int
	for _, block := range msg.Blocks {
		jid, _, _ := strings.Cut(block.JID, "/")
		local := bare(jid) == m.local.JID
		for _, key := range block.Keys {
			if key.KEX {
				transcript = append(transcript, [3]any{jid, key.RID, key.Data})
			}
			if !local || key.RID != m.local.ID || len(list) >= 8 {
				continue
			}
			if key.KEX {
				indices = append(indices, len(transcript)-1)
			}
			list = append(list, candidate{key: key})
		}
		for _, key := range block.overflowKEX {
			transcript = append(transcript, [3]any{jid, key.RID, key.Data})
		}
	}
	if len(indices) != 0 {
		var proof any
		if msg.Auth != nil && msg.Auth.valid() {
			proof = [2]any{msg.Auth.Identity, msg.Auth.Signatures}
		}
		infos, err := invoke[[]*preKeyInfo]("VerifyAuth", sender, proof, transcript, indices)
		if err != nil {
			return nil, err
		}
		if len(infos) != len(indices) {
			return nil, ErrInvalidMessage
		}
		for i := range list {
			if list[i].key.KEX {
				list[i].info = infos[0]
				infos = infos[1:]
			}
		}
		list = slices.DeleteFunc(list, func(c candidate) bool { return c.key.KEX && c.info == nil })
		if len(list) == 0 {
			return nil, ErrInvalidMessage
		}
	}
	return list, nil
}

type keyUse struct {
	KEM, Signed uint32
	Base        []byte
}
type preKeyRecords struct {
	Signed []byte   `cbor:"signed"`
	EC     []byte   `cbor:"ec"`
	KEM    []byte   `cbor:"kem"`
	Uses   [][3]any `cbor:"uses"`
}

func (m *Manager) preKeys(v *preKeyInfo) (*preKeyRecords, error) {
	if v.EC == nil && !m.allowMissing {
		return nil, ErrPreKey
	}
	if v.KEM == nil {
		return nil, ErrKEMPreKey
	}
	var in preKeyRecords
	var err error
	if in.Signed, err = m.store.Load(keyName("signed", v.Signed)); err != nil {
		return nil, err
	}
	if v.EC != nil {
		if in.EC, err = m.store.Load(keyName("ec", *v.EC)); err != nil {
			return nil, err
		}
	}
	if in.KEM, err = m.store.Load(keyName("kem", *v.KEM)); err != nil {
		return nil, err
	}
	uses, err := read[[]keyUse](m.store, keyName("uses", *v.KEM))
	if err != nil {
		return nil, err
	}
	if uses != nil {
		for _, u := range *uses {
			if u.Signed == v.Signed {
				in.Uses = append(in.Uses, [3]any{u.KEM, u.Signed, u.Base})
			}
		}
	}
	return &in, nil
}

type receiveResult struct {
	Session, Plain, Identity, Ratchet []byte
	Counter                           uint32
	Consumed                          *uint32
	Use                               *keyUse
}

// consume stages key deletion or last-resort replay tracking together with
// the ratchet change. An invalid payload never reaches this point.
func (m *Manager) consume(c changes, r receiveResult) (bool, error) {
	if r.Consumed == nil && r.Use == nil {
		return false, nil
	}
	inv, err := read[inventory](m.store, "inventory")
	if err != nil {
		return false, err
	}
	if inv == nil {
		return false, ErrStorage
	}
	b := &inv.Bundle
	changed := false
	if r.Consumed != nil {
		c[keyName("ec", *r.Consumed)] = nil
		b.PreKeys = slices.DeleteFunc(b.PreKeys, func(k PreKey) bool { return k.ID == *r.Consumed })
		changed = true
	}
	if u := r.Use; u != nil {
		if u.KEM == b.KEMSignedPreKey.ID || slices.ContainsFunc(inv.Archive, func(a archived) bool { return a.KEM == u.KEM }) {
			k := keyName("uses", u.KEM)
			seen, err := read[[]keyUse](m.store, k)
			if err != nil {
				return false, err
			}
			var uses []keyUse
			if seen != nil {
				uses = *seen
			}
			if err = c.put(k, append(uses, *u)); err != nil {
				return false, err
			}
		} else {
			b.KEMPreKeys = slices.DeleteFunc(b.KEMPreKeys, func(k PreKey) bool { return k.ID == u.KEM })
			c[keyName("kem", u.KEM)] = nil
			changed = true
		}
	}
	if changed {
		b.Auth.Signatures = Signatures{}
		if err = c.put("inventory", inv); err != nil {
			return false, err
		}
	}
	return changed, nil
}

func (m *Manager) Decrypt(in Incoming) (Decrypted, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var none Decrypted
	msg := in.Message
	if err := msg.validate(false); err != nil {
		return none, err
	}
	sender := Address{bare(in.From), msg.SID}
	if in.To == "" {
		in.To = m.local.JID
	}
	to := bare(in.To)
	if sender.JID == "" || to == "" {
		return none, ErrInvalidMessage
	}
	if msg.Payload == nil {
		return Decrypted{Sender: sender, NoPayload: true}, nil
	}
	candidates, err := m.candidates(sender, msg)
	if err != nil {
		return none, err
	}
	if len(candidates) == 0 {
		if sender == m.local.Address {
			return Decrypted{Sender: sender, Reflected: true}, nil
		}
		return none, ErrNotForDevice
	}
	p, err := m.peer(sender.JID)
	if err != nil {
		return none, err
	}
	// VerifyAuth guarantees that all parseable local KEX keys name one
	// identity. Check its pin even when a signal candidate comes first.
	for _, c := range candidates {
		if c.info != nil {
			if err = p.check(sender.ID, ClassicalFingerprint(c.info.Identity), msg.Auth.Identity); err != nil {
				return none, err
			}
			break
		}
	}
	record, err := m.store.Load(sender.record())
	if err != nil {
		return none, err
	}
	peer := m.input(sender, record)
	var r receiveResult
	var result Decrypted
	for _, candidate := range candidates {
		var keys *preKeyRecords
		if info := candidate.info; info != nil {
			keys, err = m.preKeys(info)
			if err == ErrPreKey || err == ErrKEMPreKey {
				continue
			}
			if err != nil {
				return none, err
			}
		}
		r, err = invoke[receiveResult]("Receive", peer, candidate.key.Data, keys, to, msg.Payload, msg.Commit)
		if err != nil {
			continue
		}
		if candidate.info != nil && !bytes.Equal(candidate.info.Identity, r.Identity) {
			clear(r.Plain)
			return none, ErrIdentityChanged
		}
		result.Content, err = openEnvelope(r.Plain, sender.JID, to, in.Stamp, m.now())
		clear(r.Plain)
		if err == nil {
			result.PreKey = candidate.key.KEX
			break
		}
	}
	if err != nil {
		return none, err
	}
	result.Sender = sender
	fp := ClassicalFingerprint(r.Identity)
	if fp == "" {
		return none, ErrInvalidMessage
	}
	result.Fingerprint = fp
	c := changes{sender.record(): r.Session}
	if result.PreKey {
		p.remember(sender.ID, fp, msg.Auth.Identity, m.tofu)
		result.CompletionDue = r.Use != nil || r.Consumed != nil
		result.RepublishBundle, err = m.consume(c, r)
		if err != nil {
			return none, err
		}
		if err = c.put("peer/"+sender.JID, p); err != nil {
			return none, err
		}
	} else if p.Devices[sender.ID] != fp {
		return none, ErrIdentityChanged
	}
	status := p.Identities[fp]
	result.Trust = status.Trust
	result.PQPinMissing = len(status.Pin) == 0
	if result.Trust == Compromised {
		return none, ErrUntrusted
	}
	if r.Counter >= 53 && result.Trust.CanSend() && p.active(sender.ID) {
		result.HeartbeatDue, err = m.markHeartbeat(c, sender, r.Ratchet)
		if err != nil {
			return none, err
		}
	}
	if err = m.store.Commit(c); err != nil {
		return none, err
	}
	return result, nil
}

// Keep enough history for the current and archived libsignal receiver chains.
// The existing single-key record is also a valid one-entry history.
func (m *Manager) markHeartbeat(c changes, sender Address, ratchet []byte) (bool, error) {
	const keySize = 33
	const historyLimit = 256 * keySize
	if len(ratchet) != keySize {
		return false, ErrInvalidMessage
	}
	k := sender.heartbeatRecord()
	history, err := m.store.Load(k)
	if err != nil {
		return false, err
	}
	if len(history)%keySize != 0 || len(history) > historyLimit {
		return false, ErrStorage
	}
	for i := 0; i < len(history); i += keySize {
		if bytes.Equal(history[i:i+keySize], ratchet) {
			return false, nil
		}
	}
	if len(history) == historyLimit {
		history = history[keySize:]
	}
	c[k] = append(bytes.Clone(history), ratchet...)
	return true, nil
}

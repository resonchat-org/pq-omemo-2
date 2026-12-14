// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"bytes"
	"slices"
)

// Outgoing.To is the bare peer or room JID bound to the payload. Recipients
// defaults to To for direct messages. For rooms supply the members' bare JIDs.
// Other active devices of the local account are included automatically.
type Outgoing struct {
	To         string
	Recipients []string
	Content    Content
	// AllowEmpty permits a room with no members to send using only local
	// devices. An explicitly listed remote recipient still needs a session.
	AllowEmpty bool
}

// Encrypt follows the room roster when no override is supplied. One reachable
// remote member is sufficient there. Explicit recipients are all required.
func (m *Manager) Encrypt(o Outgoing) (EncryptedMessage, error) {
	return m.send(o, nil)
}

// EncryptKeyTransport sends an empty SCE envelope to one device for session
// completion or a heartbeat. An existing session can be completed even if the
// device is unlisted or untrusted. Compromised identities are excluded.
func (m *Manager) EncryptKeyTransport(a Address) (EncryptedMessage, error) {
	a.JID = bare(a.JID)
	return m.send(Outgoing{To: a.JID, Recipients: []string{a.JID}}, &a)
}

type wrappedKey struct {
	Session, Data []byte
	KEX           bool
}
type sendResult struct {
	Payload, Commit []byte
	Messages        []*wrappedKey
	Signature       *Signatures
}

func (m *Manager) send(o Outgoing, only *Address) (EncryptedMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var none EncryptedMessage
	to := bare(o.To)
	fromRoster := false
	if o.Recipients == nil {
		members, err := read[[]string](m.store, "group/"+to)
		if err != nil {
			return none, err
		}
		if members == nil {
			o.Recipients = []string{to}
		} else {
			fromRoster = true
			o.Recipients = *members
		}
	}
	allowEmpty := only == nil && (o.AllowEmpty || to == m.local.JID)
	if fromRoster {
		allowEmpty = len(o.Recipients) == 0
	}
	if to == "" || len(o.Recipients) == 0 && !allowEmpty {
		return none, ErrNoRecipient
	}
	var destinations []Address
	targets := make([][2]any, 0)
	seen := map[string]bool{}
	required := map[string]bool{}
	owners := slices.Clone(o.Recipients)
	if only == nil {
		owners = append(owners, m.local.JID)
	}
	for _, jid := range owners {
		jid = bare(jid)
		if seen[jid] {
			continue
		}
		seen[jid] = true
		p, err := m.peer(jid)
		if err != nil {
			return none, err
		}
		var ids []uint32
		for id, fp := range p.Devices {
			a := Address{jid, id}
			if a == m.local.Address || only == nil && !p.active(id) || only != nil && a != *only {
				continue
			}
			status := p.Identities[fp]
			if status.Trust == Compromised || only == nil && !status.Trust.CanSend() {
				continue
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 && fromRoster {
			continue
		}
		if len(ids) == 0 && (jid != m.local.JID || only != nil) || len(ids) > MaxDevices {
			return none, ErrNoRecipient
		}
		if jid != m.local.JID || only != nil {
			required[jid] = true
		}
		slices.Sort(ids)
		for _, id := range ids {
			a := Address{jid, id}
			record, err := m.store.Load(a.record())
			if err != nil {
				return none, err
			}
			if len(record) == 0 {
				return none, ErrMissingSession
			}
			destinations = append(destinations, a)
			targets = append(targets, [2]any{a, record})
		}
	}
	if len(required) == 0 && !allowEmpty {
		return none, ErrNoRecipient
	}
	now := m.now()
	plain, err := envelope(m.local.JID, to, o.Content, now)
	if err != nil {
		return none, err
	}
	defer clear(plain)
	result, err := invoke[sendResult]("Send", m.local.Address, m.local.Secret.Classical, m.local.Secret.PQ, targets, to, plain, now.UnixMilli())
	if err != nil {
		return none, err
	}
	if len(result.Messages) != len(targets) {
		return none, ErrInvalidMessage
	}
	msg := EncryptedMessage{SID: m.local.ID, Payload: result.Payload, Commit: result.Commit}
	if result.Signature != nil {
		msg.Auth = &Auth{bytes.Clone(m.public.PQ), *result.Signature}
	}
	c := changes{}
	remoteWrapped := false
	for i, k := range result.Messages {
		if k == nil {
			// A stale sender chain has no replacement record to commit.
			continue
		}
		a := destinations[i]
		if a.JID != m.local.JID {
			remoteWrapped = true
		}
		delete(required, a.JID)
		if len(msg.Blocks) == 0 || msg.Blocks[len(msg.Blocks)-1].JID != a.JID {
			msg.Blocks = append(msg.Blocks, KeyBlock{JID: a.JID})
		}
		b := &msg.Blocks[len(msg.Blocks)-1]
		b.Keys = append(b.Keys, MessageKey{a.ID, k.KEX, k.Data})
		c[a.record()] = k.Session
	}
	if len(required) != 0 && !(fromRoster && remoteWrapped) {
		return none, ErrMissingSession
	}
	if err = msg.validate(true); err != nil {
		return none, err
	}
	if len(c) != 0 {
		if err = m.store.Commit(c); err != nil {
			return none, err
		}
	}
	return msg, nil
}

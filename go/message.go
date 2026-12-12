// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import "encoding/xml"

type MessageKey struct {
	RID  uint32
	KEX  bool
	Data []byte
}
type KeyBlock struct {
	JID  string
	Keys []MessageKey
}
type EncryptedMessage struct {
	SID             uint32
	Blocks          []KeyBlock
	Payload, Commit []byte
	Auth            *Auth
}

func (msg EncryptedMessage) validate(outgoing bool) error {
	if msg.SID == 0 || len(msg.Payload) < 16 || len(msg.Commit) != 64 {
		return ErrInvalidMessage
	}
	hasKEX := false
	seen := map[string]bool{}
	for _, b := range msg.Blocks {
		jid := bare(b.JID)
		if jid == "" || seen[jid] || len(b.Keys) == 0 || len(b.Keys) > MaxDevices {
			return ErrInvalidMessage
		}
		seen[jid] = true
		for _, k := range b.Keys {
			if k.RID == 0 || len(k.Data) == 0 {
				return ErrInvalidMessage
			}
			hasKEX = hasKEX || k.KEX
		}
	}
	// On receive only a parseable KEX addressed to this device requires
	// authentication. Other devices may have established sessions.
	if outgoing && (hasKEX && msg.Auth == nil || msg.Auth != nil && !msg.Auth.valid()) {
		return ErrSignature
	}
	return nil
}

func (msg EncryptedMessage) XML() ([]byte, error) { return xml.Marshal(msg) }
func (msg EncryptedMessage) MarshalXML(enc *xml.Encoder, _ xml.StartElement) error {
	if err := msg.validate(true); err != nil {
		return err
	}
	header := el("header").withID("sid", msg.SID)
	if msg.Auth != nil {
		header.Children = append(header.Children, el("pq-auth", msg.Auth.elements()...))
	}
	for _, b := range msg.Blocks {
		keys := el("keys").with("jid", b.JID)
		for _, k := range b.Keys {
			e := binary("key", k.Data).withID("rid", k.RID)
			if k.KEX {
				e = e.with("kex", "true")
			}
			keys.Children = append(keys.Children, e)
		}
		header.Children = append(header.Children, keys)
	}
	return enc.Encode(el("encrypted", header, binary("payload", msg.Payload), binary("commit", msg.Commit)).ns(Namespace))
}

func ParseMessage(data []byte) (EncryptedMessage, error) {
	var msg EncryptedMessage
	err := decodeDocument(data, &msg)
	return msg, err
}
func (msg *EncryptedMessage) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	root, err := readRoot(d, start, "encrypted")
	if err != nil {
		return err
	}
	*msg, err = decodeMessage(root)
	return err
}
func decodeMessage(root element) (EncryptedMessage, error) {
	header := root.child("header")
	sid, err := header.id("sid")
	if err != nil {
		return EncryptedMessage{}, err
	}
	msg := EncryptedMessage{SID: sid, Payload: root.child("payload").data(), Commit: root.child("commit").data()}
	if a, err := parseAuth(header.child("pq-auth")); err == nil {
		msg.Auth = &a
	}
	for _, e := range header.Children {
		if e.XMLName.Local != "keys" {
			continue
		}
		block := KeyBlock{JID: e.attr("jid")}
		for _, v := range e.Children {
			if v.XMLName.Local != "key" {
				return EncryptedMessage{}, ErrInvalidMessage
			}
			id, err := v.id("rid")
			if err != nil {
				return EncryptedMessage{}, err
			}
			block.Keys = append(block.Keys, MessageKey{id, v.attr("kex") == "true", v.data()})
		}
		msg.Blocks = append(msg.Blocks, block)
	}
	if err = msg.validate(false); err != nil {
		return EncryptedMessage{}, err
	}
	return msg, nil
}

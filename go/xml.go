// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"io"
	"strconv"
	"strings"
)

// Use expanded names for parsing. Unqualified children inherit the parent's
// default namespace on output. Sibling order matters for the KEM binding.
type element struct {
	XMLName  xml.Name
	Attr     []xml.Attr `xml:",any,attr"`
	Text     string     `xml:",chardata"`
	Children []element  `xml:",any"`
}

func el(name string, children ...element) element {
	return element{XMLName: xml.Name{Local: name}, Children: children}
}
func (e element) ns(space string) element { return e.with("xmlns", space) }
func (e element) with(name, value string) element {
	e.Attr = append(e.Attr, xml.Attr{Name: xml.Name{Local: name}, Value: value})
	return e
}
func (e element) withID(name string, id uint32) element {
	return e.with(name, strconv.FormatUint(uint64(id), 10))
}
func (e element) attr(name string) string {
	for _, a := range e.Attr {
		if a.Name.Space == "" && a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}
func (e element) id(name string) (uint32, error) {
	v, err := strconv.ParseUint(e.attr(name), 10, 32)
	if err != nil {
		return 0, ErrInvalidMessage
	}
	return uint32(v), nil
}
func (e element) child(name string) element {
	for _, c := range e.Children {
		if c.XMLName.Space == e.XMLName.Space && c.XMLName.Local == name {
			return c
		}
	}
	return element{}
}

const maxXMLDocumentSize = 16 << 20

func decodeDocument(data []byte, dst any) error {
	if len(data) > maxXMLDocumentSize {
		return ErrInvalidMessage
	}
	dec := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})))
	var root xml.StartElement
	for root.Name.Local == "" {
		token, err := dec.Token()
		if err != nil {
			return ErrInvalidMessage
		}
		switch t := token.(type) {
		case xml.StartElement:
			root = t
		case xml.Comment, xml.ProcInst:
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return ErrInvalidMessage
			}
		default:
			return ErrInvalidMessage
		}
	}
	if err := dec.DecodeElement(dst, &root); err != nil {
		if _, ok := err.(ErrorKind); ok {
			return err
		}
		return ErrInvalidMessage
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ErrInvalidMessage
		}
		if ch, ok := tok.(xml.CharData); !ok || len(bytes.TrimSpace(ch)) != 0 {
			return ErrInvalidMessage
		}
	}
	return nil
}

func readRoot(d *xml.Decoder, start xml.StartElement, name string) (element, error) {
	var root element
	if start.Name != (xml.Name{Space: Namespace, Local: name}) || d.DecodeElement(&root, &start) != nil {
		return element{}, ErrInvalidMessage
	}
	if !uniqueFields(root, 0) {
		return element{}, ErrInvalidMessage
	}
	return root, nil
}

func uniqueFields(e element, depth int) bool {
	if depth > 32 {
		return false
	}
	seen := map[xml.Name]bool{}
	for _, a := range e.Attr {
		if seen[a.Name] {
			return false
		}
		seen[a.Name] = true
	}
	clear(seen)
	for _, c := range e.Children {
		if c.XMLName.Space != Namespace {
			return false
		}
		switch c.XMLName.Local {
		case "pk", "kem-pk", "key", "keys", "device":
		default:
			if seen[c.XMLName] {
				return false
			}
			seen[c.XMLName] = true
		}
		if !uniqueFields(c, depth+1) {
			return false
		}
	}
	return true
}

func binary(name string, b []byte) element {
	e := el(name)
	e.Text = base64.StdEncoding.EncodeToString(b)
	return e
}
func (e element) data() []byte {
	if len(e.Children) != 0 {
		return nil
	}
	v, err := decodeBase64(e.Text)
	if err != nil {
		return nil
	}
	return v
}
func decodeBase64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
	if strings.ContainsRune(s, '=') {
		return base64.StdEncoding.DecodeString(s)
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func (a Auth) elements() []element {
	return []element{binary("pq-ik", a.Identity).with("type", "ML-DSA-87"), binary("pq-sig", a.PQ), binary("ik-sig", a.IK)}
}
func parseAuth(e element) (Auth, error) {
	ik := e.child("pq-ik")
	if t := ik.attr("type"); t != "" && t != "ML-DSA-87" {
		return Auth{}, ErrSignature
	}
	a := Auth{ik.data(), Signatures{e.child("pq-sig").data(), e.child("ik-sig").data()}}
	if !a.valid() {
		return Auth{}, ErrSignature
	}
	return a, nil
}

type DeviceList []uint32

func DeviceListXML(ids []uint32) ([]byte, error) { return xml.Marshal(DeviceList(ids)) }
func (ids DeviceList) MarshalXML(enc *xml.Encoder, _ xml.StartElement) error {
	if err := validateIDs(ids); err != nil {
		return err
	}
	root := el("devices").ns(Namespace)
	for _, id := range ids {
		root.Children = append(root.Children, el("device").withID("id", id))
	}
	return enc.Encode(root)
}

func ParseDeviceList(data []byte) ([]uint32, error) {
	var ids DeviceList
	err := decodeDocument(data, &ids)
	return ids, err
}

func (ids *DeviceList) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	root, err := readRoot(d, start, "devices")
	if err != nil {
		return err
	}
	*ids, err = decodeDevices(root)
	return err
}
func decodeDevices(root element) ([]uint32, error) {
	var err error
	var ids []uint32
	for _, e := range root.Children {
		if e.XMLName.Local != "device" {
			continue
		}
		id, err := e.id("id")
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err = validateIDs(ids); err != nil {
		return nil, err
	}
	return ids, nil
}

func (b Bundle) XML() ([]byte, error) { return xml.Marshal(b) }
func (b Bundle) MarshalXML(enc *xml.Encoder, _ xml.StartElement) error {
	if err := b.validate(); err != nil {
		return err
	}
	ec := el("prekeys")
	for _, k := range b.PreKeys {
		ec.Children = append(ec.Children, binary("pk", k.Public[1:]).withID("id", k.ID))
	}
	root := el("bundle", binary("spk", b.SignedPreKey.Public[1:]).withID("id", b.SignedPreKey.ID),
		binary("spks", b.SignedPreKey.Signature), binary("ik", b.Identity[1:]), ec,
		binary("kem-spk", b.KEMSignedPreKey.Public).withID("id", b.KEMSignedPreKey.ID),
		binary("kem-spks", b.KEMSignedPreKey.Signature)).ns(Namespace).with("rev", "4")
	if len(b.KEMPreKeys) > 0 {
		kem := el("kem-prekeys")
		for _, k := range b.KEMPreKeys {
			kem.Children = append(kem.Children, binary("kem-pk", k.Public).withID("id", k.ID).with("sig", base64.StdEncoding.EncodeToString(k.Signature)))
		}
		root.Children = append(root.Children, kem)
	}
	root.Children = append(root.Children, b.Auth.elements()...)
	return enc.Encode(root)
}

func ecPublic(v []byte) []byte {
	if len(v) == 32 {
		return append([]byte{5}, v...)
	}
	return v
}

func parseKey(e element, kem bool) (PreKey, error) {
	id, err := e.id("id")
	if err != nil {
		return PreKey{}, ErrBundle
	}
	k := PreKey{ID: id, Public: e.data()}
	if !kem {
		k.Public = ecPublic(k.Public)
		return k, nil
	}
	if t := e.attr("type"); t != "" && t != "ML-KEM-1024" {
		return PreKey{}, ErrBundle
	}
	if e.XMLName.Local == "kem-pk" {
		k.Signature, err = decodeBase64(e.attr("sig"))
		if err != nil {
			return PreKey{}, ErrBundle
		}
	}
	return k, nil
}

// ParseBundle validates structure. Use Verify or BuildSession before trusting it.
func ParseBundle(data []byte) (Bundle, error) {
	var b Bundle
	err := decodeDocument(data, &b)
	return b, err
}
func (b *Bundle) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	root, err := readRoot(d, start, "bundle")
	if err != nil {
		return err
	}
	*b, err = decodeBundle(root)
	return err
}
func decodeBundle(root element) (Bundle, error) {
	var err error
	if root.attr("rev") != "4" {
		return Bundle{}, ErrBundle
	}
	b := Bundle{Identity: ecPublic(root.child("ik").data())}
	if b.Auth, err = parseAuth(root); err != nil {
		return Bundle{}, err
	}
	if b.SignedPreKey, err = parseKey(root.child("spk"), false); err != nil {
		return Bundle{}, err
	}
	b.SignedPreKey.Signature = root.child("spks").data()
	if b.KEMSignedPreKey, err = parseKey(root.child("kem-spk"), true); err != nil {
		return Bundle{}, err
	}
	b.KEMSignedPreKey.Signature = root.child("kem-spks").data()
	for _, spec := range []struct {
		container, tag string
		keys           *[]PreKey
		kem            bool
	}{
		{"prekeys", "pk", &b.PreKeys, false}, {"kem-prekeys", "kem-pk", &b.KEMPreKeys, true},
	} {
		for _, e := range root.child(spec.container).Children {
			if e.XMLName.Local != spec.tag {
				return Bundle{}, ErrBundle
			}
			k, err := parseKey(e, spec.kem)
			if err != nil {
				return Bundle{}, err
			}
			*spec.keys = append(*spec.keys, k)
		}
	}
	if err = b.validate(); err != nil {
		return Bundle{}, err
	}
	return b, nil
}

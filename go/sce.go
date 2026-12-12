// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"bytes"
	"crypto/rand"
	"encoding/xml"
	"io"
	"math/bits"
	"time"
)

const sceNS = "urn:xmpp:sce:1"

// Content carries an optional body and standalone, namespace-qualified
// extension elements, such as replies, reactions or file sharing metadata.
type Content struct {
	Body     string
	Language string
	Extra    [][]byte
}

func serverElement(n xml.Name) bool {
	switch n.Space {
	case "urn:xmpp:hints", "http://jabber.org/protocol/address":
		return true
	case "urn:xmpp:sid:0":
		return n.Local == "stanza-id" || n.Local == "origin-id"
	case "urn:xmpp:eme:0":
		return n.Local == "encryption"
	}
	return false
}

func isNamespaceDeclaration(a xml.Attr) bool {
	return a.Name.Space == "xmlns" || a.Name.Space == "" && a.Name.Local == "xmlns"
}

func appendNamespaceDeclarations(dst *bytes.Buffer, inherited, local []xml.Attr) {
	if len(inherited) == 0 {
		return
	}
	declared := make(map[xml.Name]bool)
	for _, attr := range local {
		if isNamespaceDeclaration(attr) {
			declared[attr.Name] = true
		}
	}
	for _, a := range inherited {
		if declared[a.Name] {
			continue
		}
		dst.WriteString(" xmlns")
		if a.Name.Space == "xmlns" {
			dst.WriteByte(':')
			dst.WriteString(a.Name.Local)
		}
		dst.WriteString(`="`)
		xml.EscapeText(dst, []byte(a.Value))
		dst.WriteByte('"')
	}
}

// Keep mixed content and namespace declarations intact across the SCE boundary.
func parseContent(raw []byte, scope ...[]xml.Attr) (Content, error) {
	var result Content
	var inherited []xml.Attr
	indices := make(map[xml.Name]int)
	for _, attrs := range scope {
		for _, a := range attrs {
			if !isNamespaceDeclaration(a) {
				continue
			}
			if i, ok := indices[a.Name]; ok {
				inherited[i] = a
			} else {
				indices[a.Name] = len(inherited)
				inherited = append(inherited, a)
			}
		}
	}
	var wrapped bytes.Buffer
	wrapped.WriteString("<fragment")
	appendNamespaceDeclarations(&wrapped, inherited, nil)
	wrapped.WriteByte('>')
	wrapped.Write(raw)
	wrapped.WriteString("</fragment>")
	doc := wrapped.Bytes()
	d := xml.NewDecoder(bytes.NewReader(doc))
	if _, err := d.Token(); err != nil {
		return Content{}, ErrInvalidMessage
	}
	seenBody := false
	detachedBytes := 0
	for {
		start := d.InputOffset()
		tok, err := d.Token()
		if err != nil {
			return Content{}, ErrInvalidMessage
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if _, err := d.Token(); err != io.EOF {
				return Content{}, ErrInvalidMessage
			}
			return result, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return Content{}, ErrInvalidMessage
			}
		case xml.StartElement:
			if t.Name.Space == "jabber:client" && t.Name.Local == "body" {
				for _, attr := range t.Attr {
					if attr.Name.Space == "http://www.w3.org/XML/1998/namespace" && attr.Name.Local == "lang" {
						result.Language = attr.Value
					}
				}
				if seenBody || d.DecodeElement(&result.Body, &t) != nil {
					return Content{}, ErrInvalidMessage
				}
				seenBody = true
				continue
			}
			if d.Skip() != nil || t.Name.Space == "" {
				return Content{}, ErrInvalidMessage
			}
			if !serverElement(t.Name) {
				fragment := doc[start:d.InputOffset()]
				nameEnd := bytes.IndexAny(fragment, " \t\r\n/>")
				var standalone bytes.Buffer
				standalone.Write(fragment[:nameEnd])
				appendNamespaceDeclarations(&standalone, inherited, t.Attr)
				standalone.Write(fragment[nameEnd:])
				detachedBytes += standalone.Len()
				if detachedBytes > maxXMLDocumentSize {
					return Content{}, ErrInvalidMessage
				}
				result.Extra = append(result.Extra, standalone.Bytes())
			}
		default:
			return Content{}, ErrInvalidMessage
		}
	}
}

func envelope(from, to string, content Content, now time.Time) ([]byte, error) {
	var inner []byte
	if content.Body != "" {
		body := el("body").ns("jabber:client")
		body.Text = content.Body
		if content.Language != "" {
			body = body.with("xml:lang", content.Language)
		}
		var err error
		inner, err = xml.Marshal(body)
		if err != nil {
			return nil, err
		}
	}
	for _, x := range content.Extra {
		parsed, err := parseContent(x)
		if err != nil || len(parsed.Extra) != 1 || !bytes.Equal(parsed.Extra[0], bytes.TrimSpace(x)) {
			return nil, ErrInvalidMessage
		}
		inner = append(inner, x...)
	}
	var out bytes.Buffer
	out.WriteString(`<envelope xmlns="` + sceNS + `"><content>`)
	out.Write(inner)
	out.WriteString(`</content><time stamp="`)
	out.WriteString(now.UTC().Format(time.RFC3339))
	out.WriteString(`"/><from jid="`)
	xml.EscapeText(&out, []byte(from))
	out.WriteString(`"/><to jid="`)
	xml.EscapeText(&out, []byte(to))
	out.WriteString(`"/><rpad>`)
	const end = "</rpad></envelope>"
	// Padmé, rounded up to the next 256-byte bucket.
	x := out.Len() + len(end) + 1
	exponent := bits.Len(uint(x)) - 1
	mask := 1<<(exponent-bits.Len(uint(exponent))) - 1
	target := (((x + mask) &^ mask) + 255) &^ 255
	pad := make([]byte, target-x+1)
	if _, err := rand.Read(pad); err != nil {
		return nil, err
	}
	for _, v := range pad {
		out.WriteByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[v&63])
	}
	out.WriteString(end)
	return out.Bytes(), nil
}

func openEnvelope(data []byte, from, to string, stamp, now time.Time) (Content, error) {
	var env struct {
		XMLName xml.Name   `xml:"urn:xmpp:sce:1 envelope"`
		Attr    []xml.Attr `xml:",any,attr"`
		Fields  []struct {
			XMLName xml.Name
			Attr    []xml.Attr `xml:",any,attr"`
			Raw     []byte     `xml:",innerxml"`
		} `xml:",any"`
	}
	if err := decodeDocument(data, &env); err != nil {
		return Content{}, err
	}
	seen := map[string]bool{}
	var raw []byte
	var contentAttrs []xml.Attr
	var ts time.Time
	for _, field := range env.Fields {
		name := field.XMLName.Local
		if field.XMLName.Space != sceNS || seen[name] {
			return Content{}, ErrInvalidMessage
		}
		seen[name] = true
		f := element{Attr: field.Attr}
		if !uniqueFields(f, 0) {
			return Content{}, ErrInvalidMessage
		}
		switch name {
		case "content":
			raw = field.Raw
			contentAttrs = field.Attr
		case "from":
			if bare(f.attr("jid")) != from {
				return Content{}, ErrInvalidMessage
			}
		case "to":
			if bare(f.attr("jid")) != to {
				return Content{}, ErrInvalidMessage
			}
		case "time":
			var err error
			ts, err = time.Parse(time.RFC3339, f.attr("stamp"))
			if err != nil {
				return Content{}, ErrInvalidMessage
			}
		}
	}
	if stamp.IsZero() {
		stamp = now
	}
	const skew = 7 * 24 * time.Hour
	if !seen["content"] || !seen["from"] || !seen["to"] || !seen["time"] || ts.Sub(now) > skew || ts.Sub(stamp).Abs() > skew {
		return Content{}, ErrInvalidMessage
	}
	return parseContent(raw, env.Attr, contentAttrs)
}

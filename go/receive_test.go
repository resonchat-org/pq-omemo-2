// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"testing"
	"time"
)

func TestCandidateLimitAndPayloadRollback(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	link(t, a, b)
	first := send(a, b, "start")
	must(b.Decrypt(first))
	must(a.Decrypt(send(b, a, "ack")))
	x, y := send(a, b, "x"), send(a, b, "y")
	encoded := must(y.Message.XML())
	encoded = bytes.Replace(encoded, []byte("</header>"), []byte("<pq-auth/></header>"), 1)
	y.Message = must(ParseMessage(encoded))
	keys := y.Message.Blocks[0].Keys
	junk := MessageKey{RID: 2, KEX: true, Data: []byte{1}}
	// A malformed prekey must count against the cap and never be attempted
	// as a signal message. A sibling may unwrap the wrong payload key.
	prefix := []MessageKey{x.Message.Blocks[0].Keys[0]}
	for len(prefix) < 8 {
		prefix = append(prefix, junk)
	}
	y.Message.Blocks[0].Keys = append(prefix, keys...)
	if _, err := b.Decrypt(y); err == nil {
		t.Fatal("tried ninth candidate")
	}
	y.Message.Blocks[0].Keys = append(prefix[:7], keys...)
	got, err := b.Decrypt(y)
	check(t, err)
	if got.Content.Body != "y" || must(b.Decrypt(x)).Content.Body != "x" {
		t.Fatal("lost skipped key")
	}
}

func TestHandshakeBindsCandidatesAndSender(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	link(t, a, b)
	in := send(a, b, "hi")
	bad := in
	bad.From = "other@ex"
	if _, err := b.Decrypt(bad); !errors.Is(err, ErrSignature) {
		t.Fatal(err)
	}
	bad = in
	bad.Message.Auth = &Auth{}
	if _, err := b.Decrypt(bad); !errors.Is(err, ErrSignature) {
		t.Fatal(err)
	}
	keys := in.Message.Blocks[0].Keys
	in.Message.Blocks[0].Keys = append([]MessageKey{{RID: 2, KEX: true, Data: []byte{1}}}, keys...)
	if _, err := b.Decrypt(in); !errors.Is(err, ErrSignature) {
		t.Fatalf("modified transcript: %v", err)
	}
	in.Message.Blocks[0].Keys = keys
	must(b.Decrypt(in))
}

func TestMissingOneTimeECRequiresMutualOptIn(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	bundle := must(b.Bundle())
	bundle.PreKeys = nil
	if err := a.BuildSession(b.Address(), bundle); !errors.Is(err, ErrBundle) {
		t.Fatal(err)
	}
	a.allowMissing = true
	check(t, a.BuildSession(b.Address(), bundle))
	in := send(a, b, "hi")
	if _, err := b.Decrypt(in); !errors.Is(err, ErrPreKey) {
		t.Fatal(err)
	}
	b.allowMissing = true
	got := must(b.Decrypt(in))
	if !got.CompletionDue || !got.RepublishBundle || got.Content.Body != "hi" {
		t.Fatal(got)
	}
}

func TestMissingPinReconciliation(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	link(t, a, b)
	must(b.Decrypt(send(a, b, "start")))
	must(a.Decrypt(send(b, a, "ack")))
	peer := must(b.peer(a.Address().JID))
	fp := peer.Devices[a.Address().ID]
	status := peer.Identities[fp]
	status.Pin = []byte{}
	peer.Identities[fp] = status
	check(t, b.savePeer(a.Address().JID, peer, changes{}))
	if identity := must(b.Identities(a.Address().JID))[0]; identity.Hybrid != "" || identity.Trust != Trusted {
		t.Fatal(identity)
	}
	if session := must(b.Sessions(a.Address().JID))[0]; session.Hybrid != "" || session.Trust != Trusted {
		t.Fatal(session)
	}
	if got := must(b.Decrypt(send(a, b, "before"))); !got.PQPinMissing || got.Trust != Trusted {
		t.Fatal(got)
	}
	check(t, b.ReconcilePin(a.Address(), must(a.Bundle())))
	if got := must(b.Decrypt(send(a, b, "after"))); got.PQPinMissing || got.Trust != Trusted {
		t.Fatal(got)
	}
}

func TestXMLBinaryCompatibility(t *testing.T) {
	b := device("b@ex", 2)
	bundle := must(b.Bundle())
	encoded := must(bundle.XML())
	sig := bundle.KEMPreKeys[0].Signature
	canonical := base64.StdEncoding.EncodeToString(sig)
	unpadded := base64.RawStdEncoding.EncodeToString(sig)
	encoded = bytes.Replace(encoded, []byte(canonical), []byte(unpadded[:20]+" \t"+unpadded[20:]), 1)
	parsed := must(ParseBundle(encoded))
	if !bytes.Equal(parsed.KEMPreKeys[0].Signature, sig) {
		t.Fatal("KEM signature was altered")
	}
	check(t, parsed.Verify())
	if _, err := ParseBundle(append([]byte("garbage"), encoded...)); !errors.Is(err, ErrInvalidMessage) {
		t.Fatal(err)
	}
}

func TestInheritedSCENamespaces(t *testing.T) {
	raw := []byte(`<envelope xmlns="urn:xmpp:sce:1" xmlns:c="jabber:client" xmlns:x="urn:xmpp:reply:0">
		<content xmlns:h="urn:xmpp:hints"><c:body xml:lang="en">hello</c:body>
		<h:no-store/><x:reply id="42"><c:body>quoted</c:body></x:reply></content>
		<from jid="a@ex"/><to jid="b@ex"/><time stamp="2026-01-02T03:04:05.123456789+01:00"/>
	</envelope>`)
	stamp := time.Date(2026, 1, 2, 2, 4, 5, 0, time.UTC)
	got := must(openEnvelope(raw, "a@ex", "b@ex", stamp, stamp.AddDate(0, 8, 0)))
	if got.Body != "hello" || got.Language != "en" || len(got.Extra) != 1 {
		t.Fatal(got)
	}
	var reply struct {
		XMLName xml.Name `xml:"urn:xmpp:reply:0 reply"`
		Quote   string   `xml:"jabber:client body"`
	}
	check(t, xml.Unmarshal(got.Extra[0], &reply))
	if reply.Quote != "quoted" {
		t.Fatal(reply)
	}
}

func TestHeaderWithoutPayloadDoesNotConsumeSession(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	link(t, a, b)
	first := send(a, b, "first")
	data := must(first.Message.XML())
	header := append(bytes.Clone(data[:bytes.Index(data, []byte("<payload>"))]), []byte("</encrypted>")...)
	result := must(b.Decrypt(Incoming{From: "a@ex", Message: must(ParseMessage(header))}))
	if !result.NoPayload || result.CompletionDue || result.PreKey {
		t.Fatal(result)
	}
	if must(b.Decrypt(first)).Content.Body != "first" {
		t.Fatal("lost first message")
	}
}

func TestBlockCapPreservesSignedTranscript(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	link(t, a, b)
	first := send(a, b, "first")
	data := must(first.Message.XML())
	filler := bytes.Repeat([]byte(`<key rid="42">AQ==</key>`), MaxDevices)
	beyond := bytes.Replace(data, []byte("<key rid="), append(bytes.Clone(filler), []byte("<key rid=")...), 1)
	first.Message = must(ParseMessage(beyond))
	if len(first.Message.Blocks[0].Keys) != MaxDevices {
		t.Fatal("uncapped block")
	}
	if _, err := b.Decrypt(first); !errors.Is(err, ErrNotForDevice) {
		t.Fatal(err)
	}
	signed := append(bytes.Clone(filler), []byte(`<key rid="42" kex="true">AQ==</key></keys>`)...)
	first.Message = must(ParseMessage(bytes.Replace(data, []byte("</keys>"), signed, 1)))
	if _, err := b.Decrypt(first); !errors.Is(err, ErrSignature) {
		t.Fatal(err)
	}
	first.Message = must(ParseMessage(bytes.Replace(data, []byte("</keys>"), append(filler, []byte("</keys>")...), 1)))
	if must(b.Decrypt(first)).Content.Body != "first" {
		t.Fatal("ignored valid key")
	}
}

// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func device(jid string, id uint32) *Manager {
	return must(Open(&MemoryStore{}, Config{JID: jid, DeviceID: id, TrustOnFirstUse: true, Pool: &PoolSize{4, 2}}))
}
func link(t testing.TB, a, b *Manager) Bundle {
	t.Helper()
	own, err := b.Bundle()
	check(t, err)
	data, err := own.XML()
	check(t, err)
	bundle, err := ParseBundle(data)
	check(t, err)
	check(t, a.BuildSession(b.Address(), bundle))
	return bundle
}
func wire(msg EncryptedMessage) EncryptedMessage { return must(ParseMessage(must(msg.XML()))) }
func send(a, b *Manager, body string) Incoming {
	return Incoming{From: a.Address().JID, Message: wire(must(a.Encrypt(Outgoing{To: b.Address().JID, Content: Content{Body: body}})))}
}

func TestConversation(t *testing.T) {
	a, b := device("Alice@ex/laptop", 1), device("bob@ex", 2)
	original := link(t, a, b)
	check(t, original.Verify())
	first := send(a, b, "hello<&世界")
	result := must(b.Decrypt(first))
	if !result.PreKey || !result.RepublishBundle || result.Content.Body != "hello<&世界" || result.Trust != Trusted {
		t.Fatal(result)
	}
	b = must(Open(b.store, Config{JID: "bob@ex", Pool: &PoolSize{4, 2}}))
	next := must(b.BundleToPublish(&original))
	retry := must(b.BundleToPublish(&original))
	if next == nil || retry == nil || !next.sameMaterial(*retry) || must(b.BundleToPublish(next)) != nil {
		t.Fatal("publication retry or current bundle reconciliation failed")
	}
	reordered := *next
	reordered.KEMPreKeys = slices.Clone(next.KEMPreKeys)
	slices.Reverse(reordered.KEMPreKeys)
	if must(b.BundleToPublish(&reordered)) == nil {
		t.Fatal("KEM order changes the signed transcript")
	}
	check(t, next.Verify())
	for _, pair := range [][2][]PreKey{{original.PreKeys, next.PreKeys}, {original.KEMPreKeys, next.KEMPreKeys}} {
		count := 0
		for _, old := range pair[0] {
			if !slices.ContainsFunc(pair[1], func(k PreKey) bool { return old.ID == k.ID }) {
				count++
			}
		}
		if count != 1 || len(pair[1]) != len(pair[0]) {
			t.Fatal("wrong replenishment", count)
		}
	}
	ack := wire(must(b.EncryptKeyTransport(a.Address())))
	reply := must(a.Decrypt(Incoming{From: "bob@ex/phone", Message: ack}))
	if reply.Content.Body != "" || reply.PreKey || reply.HeartbeatDue {
		t.Fatal(reply)
	}
	nextMessage := send(a, b, "next")
	if must(b.Decrypt(nextMessage)).Content.Body != "next" {
		t.Fatal("session did not advance after completion")
	}
	if _, err := b.Decrypt(nextMessage); !errors.Is(err, ErrDuplicate) {
		t.Fatal(err)
	}
	if _, err := Open(b.store, Config{JID: "mallory@ex"}); !errors.Is(err, ErrStorage) {
		t.Fatal(err)
	}
}

func TestHandshakeAndPayloadAreAtomic(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	link(t, a, b)
	in := send(a, b, "secret")
	for _, buf := range [][]byte{in.Message.Auth.IK, in.Message.Auth.PQ, in.Message.Commit, in.Message.Payload} {
		buf[0] ^= 1
		if _, err := b.Decrypt(in); err == nil {
			t.Fatal("tamper accepted")
		}
		buf[0] ^= 1
	}
	bad := in
	bad.To = "other@ex"
	if _, err := b.Decrypt(bad); !errors.Is(err, ErrPayload) {
		t.Fatal(err)
	}
	bad = in
	bad.Stamp = time.Now().Add(-8 * 24 * time.Hour)
	if _, err := b.Decrypt(bad); !errors.Is(err, ErrInvalidMessage) {
		t.Fatal(err)
	}
	if len(must(b.Sessions("a@ex"))) != 0 {
		t.Fatal("failed message saved session")
	}
	storage := &faultStore{MemoryStore: b.store.(*MemoryStore)}
	b.store = storage
	storage.fail = true
	if _, err := b.Decrypt(in); !errors.Is(err, errWrite) {
		t.Fatal(err)
	}
	storage.fail = false
	if must(b.Decrypt(in)).Content.Body != "secret" {
		t.Fatal("retry failed")
	}
}

var errWrite = errors.New("write failure")

type faultStore struct {
	*MemoryStore
	fail bool
}

func (f *faultStore) Commit(c map[string][]byte) error {
	if f.fail {
		return errWrite
	}
	return f.MemoryStore.Commit(c)
}

func TestRecipientsAndAuth(t *testing.T) {
	a, b, c, other := device("a@ex", 1), device("b@ex", 1), device("c@ex", 1), device("a@ex", 2)
	for _, d := range []*Manager{b, c, other} {
		link(t, a, d)
	}
	extra := []byte(`<reply xmlns="urn:xmpp:reply:0" id="1"/>`)
	msg := wire(must(a.Encrypt(Outgoing{To: "room@muc", Recipients: []string{"b@EX", "c@ex", "b@ex"}, Content: Content{Body: "group", Extra: [][]byte{extra}}})))
	if len(msg.Blocks) != 3 {
		t.Fatal(len(msg.Blocks))
	}
	in := Incoming{From: "a@ex", To: "room@muc", Message: msg}
	msg.Blocks[1].Keys[0].Data[0] ^= 1
	if _, err := b.Decrypt(in); !errors.Is(err, ErrSignature) {
		t.Fatal(err)
	}
	msg.Blocks[1].Keys[0].Data[0] ^= 1
	for _, d := range []*Manager{b, c, other} {
		r := must(d.Decrypt(in))
		if r.Content.Body != "group" || len(r.Content.Extra) != 1 || !bytes.Equal(r.Content.Extra[0], extra) {
			t.Fatal(r)
		}
	}
	if !must(a.Decrypt(in)).Reflected {
		t.Fatal("missing reflection")
	}
}

func TestTrustAndAnnouncements(t *testing.T) {
	a := must(Open(&MemoryStore{}, Config{JID: "alice@ex"}))
	b := device("b@ex", 1)
	bundle := link(t, a, b)
	f := must(b.Fingerprint())
	o := Outgoing{To: "b@ex", Content: Content{Body: "text"}}
	if _, err := a.Encrypt(o); !errors.Is(err, ErrNoRecipient) {
		t.Fatal(err)
	}
	if err := a.VerifyHybrid(o.To, bundle, "invalid"); !errors.Is(err, ErrPinConflict) {
		t.Fatal(err)
	}
	check(t, a.VerifyHybrid(o.To, bundle, f.Hybrid))
	sessions := must(a.Sessions(o.To))
	if len(sessions) != 1 || sessions[0].Trust != Verified || sessions[0].Hybrid != f.Hybrid {
		t.Fatal(sessions)
	}
	ids := must(ParseDeviceList(must(DeviceListXML([]uint32{1, 2}))))
	if !slices.Equal(must(a.RegisterDevices(o.To, ids)).NeedSession, []uint32{2}) {
		t.Fatal("not missing 2")
	}
	must(a.RegisterDevices(o.To, nil))
	if _, err := a.Encrypt(o); !errors.Is(err, ErrNoRecipient) {
		t.Fatal(err)
	}
	must(a.RegisterDevices(o.To, ids))
	must(a.Encrypt(o))
	check(t, a.SetTrust(o.To, f.Classical, Compromised))
	if _, err := a.EncryptKeyTransport(b.Address()); !errors.Is(err, ErrNoRecipient) {
		t.Fatal(err)
	}
}

func TestLastResortReplayAndRotation(t *testing.T) {
	cfg := Config{JID: "b@ex", AllowMissingPreKey: true, Pool: &PoolSize{}}
	a := must(Open(&MemoryStore{}, Config{JID: "a@ex", AllowMissingPreKey: true, TrustOnFirstUse: true}))
	b := must(Open(&MemoryStore{}, cfg))
	old := link(t, a, b)
	msg := send(a, b, "late")
	b.now = func() time.Time { return time.Now().Add(31 * 24 * time.Hour) }
	if must(b.Bundle()).KEMSignedPreKey.ID == old.KEMSignedPreKey.ID {
		t.Fatal("not rotated")
	}
	msg.Stamp = time.Now()
	must(b.Decrypt(msg))
	check(t, b.DeleteSession(a.Address()))
	b = must(Open(b.store, cfg))
	if _, err := b.Decrypt(msg); !errors.Is(err, ErrReusedBaseKey) {
		t.Fatal(err)
	}
}

func TestConcurrentSend(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	link(t, a, b)
	must(b.Decrypt(send(a, b, "start")))
	must(a.Decrypt(send(b, a, "ack")))
	var wg sync.WaitGroup
	ch := make(chan Incoming, 10)
	for i := range cap(ch) {
		wg.Add(1)
		go func() { defer wg.Done(); ch <- send(a, b, fmt.Sprint(i)) }()
	}
	wg.Wait()
	close(ch)
	seen := make(map[string]bool)
	for msg := range ch {
		seen[must(b.Decrypt(msg)).Content.Body] = true
	}
	if len(seen) != cap(ch) {
		t.Fatal(seen)
	}
}

func BenchmarkRoundTrip(b *testing.B) {
	for _, n := range []int{1, 4} {
		b.Run(fmt.Sprintf("%d-devices", n), func(b *testing.B) {
			a := device("a@ex", 1)
			var targets []*Manager
			for i := range n {
				d := device("b@ex", uint32(i+2))
				targets = append(targets, d)
				link(b, a, d)
			}
			first := send(a, targets[0], "start")
			for _, d := range targets {
				must(d.Decrypt(first))
				must(a.Decrypt(send(d, a, "ack")))
			}
			b.ResetTimer()
			for range b.N {
				in := send(a, targets[0], "hello")
				for _, d := range targets {
					must(d.Decrypt(in))
				}
			}
		})
	}
}

func TestVerifiedFingerprintRequiresBothSignatures(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	bundle := must(b.Bundle())
	fp := must(b.Fingerprint())
	for _, sig := range [][]byte{bundle.Auth.IK, bundle.Auth.PQ} {
		sig[0] ^= 1
		if err := a.VerifyHybrid(b.Address().JID, bundle, fp.Hybrid); !errors.Is(err, ErrSignature) {
			t.Fatal(err)
		}
		sig[0] ^= 1
	}
	check(t, a.BuildSession(b.Address(), bundle))
	if got := must(a.Sessions(b.Address().JID))[0].Trust; got != Trusted {
		t.Fatalf("failed verification changed trust to %v", got)
	}
}

func TestHeartbeatOncePerRatchet(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	link(t, a, b)
	must(b.Decrypt(send(a, b, "hello")))
	must(a.Decrypt(send(b, a, "ack")))
	var delayed Incoming
	for chain := range 2 {
		for i := 0; i <= 53; i++ {
			result := must(b.Decrypt(send(a, b, "body")))
			if result.HeartbeatDue != (i == 53) {
				t.Fatalf("chain %d counter %d, heartbeat due %v", chain, i, result.HeartbeatDue)
			}
		}
		if chain == 0 {
			delayed = send(a, b, "delayed")
			b = must(Open(b.store, Config{JID: b.Address().JID, TrustOnFirstUse: true}))
			// The reply moves the next message onto a new sending chain.
			must(a.Decrypt(send(b, a, "heartbeat")))
		}
	}
	if got := must(b.Decrypt(delayed)); got.HeartbeatDue || got.Content.Body != "delayed" {
		t.Fatal(got)
	}
}

func TestPersistentRosterAndInFlightSession(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	const room = "r@muc.ex"
	cfg := Config{JID: a.Address().JID, TrustOnFirstUse: true}
	must(a.RegisterDevices("b@ex", []uint32{2, 3}))
	check(t, a.SetGroupMembers(room, []string{"b@EX/mobile", "b@ex"}))
	bundle := link(t, a, b)
	a = must(Open(a.store, cfg))
	if !slices.Equal(must(a.GroupMembers(room)), []string{"b@ex"}) || !slices.Equal(must(a.Devices("b@ex")), []uint32{2, 3}) || !slices.Equal(must(a.DevicesWithoutSessions("b@ex")), []uint32{3}) {
		t.Fatal("roster lost")
	}
	before := must(a.store.Load(b.Address().record()))
	check(t, a.EnsureSession(b.Address(), bundle))
	if !bytes.Equal(before, must(a.store.Load(b.Address().record()))) {
		t.Fatal("ratchet overwritten by delayed bundle")
	}
	check(t, a.ReconcilePin(b.Address(), bundle))
	for i := 0; i < 2; i++ {
		msg := must(a.Encrypt(Outgoing{To: room, Content: Content{Body: "hi", Language: "en"}}))
		got := must(b.Decrypt(Incoming{From: "a@ex", To: room, Message: msg}))
		if !got.PreKey || got.CompletionDue != (i == 0) || got.Content.Language != "en" {
			t.Fatal(got)
		}
	}
	check(t, a.DeleteSession(b.Address()))
	infos := must(a.Identities("b@ex"))
	if len(infos) != 1 || infos[0].Hybrid != must(b.Fingerprint()).Hybrid || infos[0].Trust != Trusted {
		t.Fatal(infos)
	}
	check(t, a.SetGroupMembers(room, nil))
	if len(must(a.Encrypt(Outgoing{To: room})).Blocks) != 0 {
		t.Fatal("empty roster")
	}
}

func TestEmptyAudience(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	for _, to := range []string{a.Address().JID, "room@muc"} {
		msg := wire(must(a.Encrypt(Outgoing{To: to, Recipients: []string{}, AllowEmpty: to != a.Address().JID})))
		in := Incoming{From: a.Address().JID, To: to, Message: msg}
		if len(msg.Blocks) != 0 || !must(a.Decrypt(in)).Reflected {
			t.Fatal("expected a keyless reflection")
		}
		if _, err := b.Decrypt(in); !errors.Is(err, ErrNotForDevice) {
			t.Fatal(err)
		}
	}
	if _, err := a.Encrypt(Outgoing{To: "room@muc", Recipients: []string{"b@ex"}, AllowEmpty: true}); !errors.Is(err, ErrNoRecipient) {
		t.Fatal(err)
	}
}

func TestCompletionForUnlistedDevice(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	link(t, a, b)
	must(b.RegisterDevices(a.Address().JID, nil))
	received := must(b.Decrypt(send(a, b, "first")))
	if !received.CompletionDue {
		t.Fatal(received)
	}
	check(t, b.SetTrust(a.Address().JID, received.Fingerprint, Untrusted))
	reply := wire(must(b.EncryptKeyTransport(received.Sender)))
	got := must(a.Decrypt(Incoming{From: b.Address().JID, Message: reply}))
	if got.PreKey || got.Content.Body != "" {
		t.Fatal(got)
	}
}

func TestNewDeviceAvoidsOccupiedID(t *testing.T) {
	store := &MemoryStore{}
	cfg := Config{JID: "a@ex", DeviceID: 7, ReservedDeviceIDs: []uint32{7, 8}}
	if _, err := Open(store, cfg); !errors.Is(err, ErrDeviceIDInUse) {
		t.Fatal(err)
	}
	cfg.DeviceID = 0
	device := must(Open(store, cfg))
	if slices.Contains(cfg.ReservedDeviceIDs, device.Address().ID) {
		t.Fatal(device.Address())
	}
	cfg.ReservedDeviceIDs = append(cfg.ReservedDeviceIDs, device.Address().ID)
	if reopened := must(Open(store, cfg)); reopened.Address() != device.Address() {
		t.Fatal(reopened.Address())
	}
}

func TestGroupSendCommitFailure(t *testing.T) {
	a, b, c := device("a@ex", 1), device("b@ex", 2), device("c@ex", 3)
	link(t, a, b)
	link(t, a, c)
	storage := &faultStore{MemoryStore: a.store.(*MemoryStore)}
	a.store = storage
	bRecord, cRecord := b.Address().record(), c.Address().record()
	beforeB := must(storage.Load(bRecord))
	beforeC := must(storage.Load(cRecord))
	out := Outgoing{To: "room@muc", Recipients: []string{"b@ex", "c@ex"}, Content: Content{Body: "retry"}}
	storage.fail = true
	msg, err := a.Encrypt(out)
	if !errors.Is(err, errWrite) || msg.SID != 0 {
		t.Fatal("failed send exposed a stanza", err)
	}
	if !bytes.Equal(beforeB, must(storage.Load(bRecord))) || !bytes.Equal(beforeC, must(storage.Load(cRecord))) {
		t.Fatal("failed send advanced a ratchet")
	}
	storage.fail = false
	msg = wire(must(a.Encrypt(out)))
	for _, receiver := range []*Manager{b, c} {
		got := must(receiver.Decrypt(Incoming{From: a.Address().JID, To: out.To, Message: msg}))
		if got.Content.Body != out.Content.Body {
			t.Fatal(got)
		}
	}
}

func TestStaleSiblingSessionDoesNotBlockSend(t *testing.T) {
	a := device("a@ex", 1)
	oldPeer, freshPeer := device("b@ex", 2), device("b@ex", 3)
	oldOwn := device("a@ex", 4)
	start := time.Now()
	a.now = func() time.Time { return start }
	link(t, a, oldPeer)
	link(t, a, oldOwn)
	a.now = func() time.Time { return start.Add(31 * 24 * time.Hour) }
	if _, err := a.Encrypt(Outgoing{To: oldPeer.Address().JID}); !errors.Is(err, ErrMissingSession) {
		t.Fatalf("peer with only a stale session: %v", err)
	}
	other := device("c@ex", 5)
	link(t, a, other)
	before := must(a.store.Load(other.Address().record()))
	group := Outgoing{To: "room@muc", Recipients: []string{other.Address().JID, oldPeer.Address().JID}}
	if _, err := a.Encrypt(group); !errors.Is(err, ErrMissingSession) {
		t.Fatalf("room send omitted a peer: %v", err)
	}
	if after := must(a.store.Load(other.Address().record())); !bytes.Equal(before, after) {
		t.Fatal("failed room send advanced a ratchet")
	}
	link(t, a, freshPeer)
	freshPeer.now = a.now
	msg := wire(must(a.Encrypt(Outgoing{To: freshPeer.Address().JID, Content: Content{Body: "fresh"}})))
	if len(msg.Blocks) != 1 || len(msg.Blocks[0].Keys) != 1 || msg.Blocks[0].Keys[0].RID != freshPeer.Address().ID {
		t.Fatal("expected only the usable device in the header")
	}
	got := must(freshPeer.Decrypt(Incoming{From: a.Address().JID, Message: msg}))
	if got.Content.Body != "fresh" {
		t.Fatal(got.Content)
	}
}

func TestExplicitSelfOnlyAudienceRequiresAllowEmpty(t *testing.T) {
	a, own := device("a@ex", 1), device("a@ex", 2)
	link(t, a, own)
	out := Outgoing{To: "room@muc", Recipients: []string{a.Address().JID}}
	if _, err := a.Encrypt(out); !errors.Is(err, ErrNoRecipient) {
		t.Fatalf("self-only room send: %v", err)
	}
	out.AllowEmpty = true
	msg := wire(must(a.Encrypt(out)))
	got := must(own.Decrypt(Incoming{From: a.Address().JID, To: out.To, Message: msg}))
	if got.Reflected || !got.PreKey {
		t.Fatal(got)
	}
}

func TestVerifyHybridPreservesCertificateTrust(t *testing.T) {
	a, b := device("a@ex", 1), device("b@ex", 2)
	bundle := link(t, a, b)
	fp := must(b.Fingerprint())
	check(t, a.SetTrust(b.Address().JID, fp.Classical, VerifiedX509))
	check(t, a.VerifyHybrid(b.Address().JID, bundle, fp.Hybrid))
	if got := must(a.Sessions(b.Address().JID))[0].Trust; got != VerifiedX509 {
		t.Fatalf("same-pin verification changed certificate trust to %v", got)
	}
}

func TestRoomRosterAndExplicitAudience(t *testing.T) {
	a, b, own := device("a@ex", 1), device("b@ex", 2), device("a@ex", 3)
	link(t, a, own)
	out := Outgoing{To: "room@muc", Content: Content{Body: "room"}}
	members := []string{"b@ex", "missing@ex"}
	check(t, a.SetGroupMembers(out.To, members))
	out.AllowEmpty = true
	if _, err := a.Encrypt(out); !errors.Is(err, ErrNoRecipient) {
		t.Fatal(err)
	}
	link(t, a, b)
	msg := must(a.Encrypt(out))
	if must(b.Decrypt(Incoming{From: "a@ex", To: out.To, Message: msg})).Content.Body != "room" {
		t.Fatal("missing remote key")
	}
	out.Recipients = members
	if _, err := a.Encrypt(out); !errors.Is(err, ErrNoRecipient) {
		t.Fatal(err)
	}
}

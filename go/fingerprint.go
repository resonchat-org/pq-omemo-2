// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ClassicalFingerprint returns the 05-prefixed trust key used by monocles.
func ClassicalFingerprint(ik []byte) string {
	if len(ik) == 32 {
		return "05" + hex.EncodeToString(ik)
	}
	if len(ik) != 33 || ik[0] != 5 {
		return ""
	}
	return hex.EncodeToString(ik)
}

func HybridFingerprint(ik, pq []byte) (string, error) {
	return invoke[string]("Hybrid", ik, pq)
}

type Fingerprint struct {
	DeviceID  uint32
	Classical string
	Hybrid    string
}

// URIParams returns XMPP URI parameters for this identity. Set dual when
// omemo-sid- is reserved for a separate classic OMEMO identity.
func (f Fingerprint) URIParams(dual bool) string {
	prefix := "omemo-sid-"
	if dual {
		prefix = "omemo-pq-sid-"
	}
	params := fmt.Sprintf("%s%d=%s", prefix, f.DeviceID, strings.TrimPrefix(f.Classical, "05"))
	if f.Hybrid != "" {
		params += fmt.Sprintf(";omemo-pq-hfp-%d=%s", f.DeviceID, f.Hybrid)
	}
	return params
}

// ParseFingerprints accepts an XMPP URI or its parameter string. An explicit
// PQ fingerprint takes precedence over a classic one for the same device.
func ParseFingerprints(uri string) []Fingerprint {
	if _, q, found := strings.Cut(uri, "?"); found {
		uri = q
	}
	const limit = 64
	type identityParam struct {
		classical  string
		explicitPQ bool
	}
	identities := make(map[uint32]identityParam)
	hybrids := make(map[uint32]string)
	for _, pair := range strings.FieldsFunc(uri, func(c rune) bool { return c == ';' || c == '&' }) {
		k, v, _ := strings.Cut(pair, "=")
		split := strings.LastIndexByte(k, '-') + 1
		prefix, i := k[:split], k[split:]
		id, err := strconv.ParseUint(i, 10, 32)
		if err != nil || id == 0 {
			continue
		}
		device := uint32(id)
		if prefix == "omemo-pq-hfp-" {
			if len(v) == 128 && len(hybrids) < limit {
				if _, err = hex.DecodeString(v); err == nil {
					hybrids[device] = strings.ToLower(v)
				}
			}
			continue
		}
		explicit := prefix == "omemo-pq-sid-"
		if !explicit && prefix != "omemo-sid-" {
			continue
		}
		old, ok := identities[device]
		if ok && (old.explicitPQ || !explicit) || !ok && len(identities) >= limit {
			continue
		}
		// Even a malformed explicit PQ parameter reserves this device's
		// hybrid. Never attach it to the separate classic identity.
		if len(v) == 64 {
			if _, err = hex.DecodeString(v); err == nil {
				identities[device] = identityParam{"05" + strings.ToLower(v), explicit}
				continue
			}
		}
		if explicit {
			identities[device] = identityParam{explicitPQ: true}
		}
	}
	var out []Fingerprint
	for id, f := range identities {
		if f.classical != "" {
			out = append(out, Fingerprint{id, f.classical, hybrids[id]})
		}
	}
	slices.SortFunc(out, func(a, b Fingerprint) int {
		return cmp.Compare(a.DeviceID, b.DeviceID)
	})
	return out
}

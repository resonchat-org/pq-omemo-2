// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import (
	"fmt"
	"strings"
	"testing"
)

func TestURIIndependentLimits(t *testing.T) {
	var uri strings.Builder
	uri.WriteString("xmpp:a@ex?")
	for i := 1; i <= 65; i++ {
		fmt.Fprintf(&uri, "omemo-pq-hfp-%d=%0128x;", i, i)
	}
	for i := 1; i <= 65; i++ {
		fmt.Fprintf(&uri, "omemo-sid-%d=%064x;", i, i)
	}
	got := ParseFingerprints(uri.String())
	if len(got) != 64 || got[63].DeviceID != 64 || got[63].Hybrid != fmt.Sprintf("%0128x", 64) {
		t.Fatalf("decoded %d complete pairs", len(got))
	}
}

func TestMalformedPQParameterCannotPairWithClassic(t *testing.T) {
	f := Fingerprint{42, "05" + strings.Repeat("11", 32), strings.Repeat("22", 64)}
	for _, uri := range []string{"omemo-pq-sid-42=bad;" + f.URIParams(false), f.URIParams(false) + "&omemo-pq-sid-42=bad"} {
		for _, v := range ParseFingerprints(uri) {
			if v.Hybrid != "" {
				t.Fatal("misattributed hybrid fingerprint")
			}
		}
	}
}

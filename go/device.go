// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

const (
	Namespace    = "urn:monocles:omemo-pq:1"
	DevicesNode  = Namespace + ":devices"
	BundlesNode  = Namespace + ":bundles"
	EMEName      = "PQ-OMEMO2"
	FallbackBody = "This message is PQ OMEMO2 encrypted."
	MaxDevices   = 128
)

func validateIDs(ids []uint32) error {
	if len(ids) > MaxDevices {
		return ErrInvalidMessage
	}
	seen := map[uint32]bool{}
	for _, id := range ids {
		if id == 0 || seen[id] {
			return ErrInvalidMessage
		}
		seen[id] = true
	}
	return nil
}

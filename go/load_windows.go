// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package omemopq

import "syscall"

func symbols(path string) (uintptr, uintptr, error) {
	h, err := syscall.LoadLibrary(path)
	if err != nil {
		return 0, 0, err
	}
	call, err := syscall.GetProcAddress(h, "pq_go_call_v1")
	if err == nil {
		var free uintptr
		free, err = syscall.GetProcAddress(h, "pq_go_free")
		if err == nil {
			return call, free, nil
		}
	}
	syscall.FreeLibrary(h)
	return 0, 0, err
}

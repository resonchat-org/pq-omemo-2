// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux || darwin || freebsd || netbsd

package omemopq

import "github.com/ebitengine/purego"

func symbols(path string) (uintptr, uintptr, error) {
	h, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return 0, 0, err
	}
	call, err := purego.Dlsym(h, "pq_go_call_v1")
	if err == nil {
		var free uintptr
		free, err = purego.Dlsym(h, "pq_go_free")
		if err == nil {
			return call, free, nil
		}
	}
	purego.Dlclose(h)
	return 0, 0, err
}

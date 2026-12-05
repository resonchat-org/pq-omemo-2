# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from typing import Any


class Observable:
    def __init__(self) -> None:
        self._signals: dict[str, list[Callable[..., Any]]] = defaultdict(list)

    def register_signal(self, name: str, callback: Callable[..., Any]) -> None:
        self._signals[name].append(callback)

    def _notify(self, name: str, *args: Any) -> None:
        for cb in self._signals.get(name, []):
            cb(self, name, *args)

    def _unregister_signals(self) -> None:
        self._signals.clear()

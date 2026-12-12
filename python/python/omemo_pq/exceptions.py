# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only


class OMEMOPQError(Exception):
    pass


class DecryptionFailed(OMEMOPQError):
    pass


class BrokenSession(DecryptionFailed):
    """The ratchet itself failed (stale/lost session); a heal can repair it."""


class DuplicateMessage(OMEMOPQError):
    pass


class KeyExchangeMessage(OMEMOPQError):
    """Empty message (heal / heartbeat / session setup); nothing to display."""

    def __init__(self, *, reply_with_key_transport: bool = False) -> None:
        super().__init__()
        self.reply_with_key_transport = reply_with_key_transport


class MessageNotForDevice(OMEMOPQError):
    pass


class SelfMessage(OMEMOPQError):
    pass


class NoDevicesFound(OMEMOPQError):
    pass


class InvalidBundle(OMEMOPQError):
    pass


class PqAuthFailed(OMEMOPQError):
    pass


class PqIdentityChanged(PqAuthFailed):
    """A valid pq-auth whose pq-ik differs from the pinned one (§4.5)."""

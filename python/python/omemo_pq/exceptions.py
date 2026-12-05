# Copyright (C) 2026 ResonChat contributors.
# SPDX-License-Identifier: AGPL-3.0-only


class OMEMOPQError(Exception):
    pass


class DecryptionFailed(OMEMOPQError):
    pass


class DuplicateMessage(OMEMOPQError):
    pass


class KeyExchangeMessage(OMEMOPQError):
    pass


class MessageNotForDevice(OMEMOPQError):
    pass


class SelfMessage(OMEMOPQError):
    pass


class NoDevicesFound(OMEMOPQError):
    pass


class UntrustedIdentity(OMEMOPQError):
    pass


class InvalidBundle(OMEMOPQError):
    pass


class PqAuthFailed(OMEMOPQError):
    pass

//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.protocol.pqid;

import static org.signal.libsignal.internal.FilterExceptions.filterExceptions;

import org.signal.libsignal.internal.Native;
import org.signal.libsignal.internal.NativeHandleGuard;
import org.signal.libsignal.protocol.IdentityKey;
import org.signal.libsignal.protocol.ecc.ECPublicKey;

/** Helpers for the monocles PQ-OMEMO2 hybrid-identity bundle signature. */
public final class PqBundle {
  private PqBundle() {}

  /**
   * Build the canonical transcript that a device's {@link PqIdentityKeyPair} signs (and that {@code
   * process_prekey_bundle} verifies). It binds the post-quantum identity key to the classical
   * {@link IdentityKey} and the EC signed pre-key, so a holder of the pinned PQ identity cannot have
   * its classical identity or signed pre-key substituted without breaking ML-DSA-87.
   *
   * @param identityKey the device's classical identity key
   * @param pqIdentityKey the serialized ML-DSA-87 public key
   * @param signedPreKeyId the EC signed pre-key id published in the bundle
   * @param signedPreKey the EC signed pre-key public key published in the bundle
   */
  public static byte[] transcript(
      IdentityKey identityKey, byte[] pqIdentityKey, int signedPreKeyId, ECPublicKey signedPreKey) {
    try (NativeHandleGuard ikGuard = new NativeHandleGuard(identityKey.getPublicKey());
        NativeHandleGuard spkGuard = new NativeHandleGuard(signedPreKey)) {
      return filterExceptions(
          () ->
              Native.PqBundle_Transcript(
                  ikGuard.nativeHandle(), pqIdentityKey, signedPreKeyId, spkGuard.nativeHandle()));
    }
  }
}

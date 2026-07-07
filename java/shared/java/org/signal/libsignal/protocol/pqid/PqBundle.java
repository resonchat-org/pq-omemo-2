//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

package org.signal.libsignal.protocol.pqid;

import static org.signal.libsignal.internal.FilterExceptions.filterExceptions;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import org.signal.libsignal.internal.Native;
import org.signal.libsignal.internal.NativeHandleGuard;
import org.signal.libsignal.protocol.IdentityKey;
import org.signal.libsignal.protocol.ecc.ECPublicKey;

/** Helpers for the monocles PQ-OMEMO2 hybrid-identity bundle signature. */
public final class PqBundle {
  private PqBundle() {}

  private static final byte[] KEM_BINDING_LABEL =
      "monocles:omemo2:kem-binding:v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

  /** One published one-time ML-KEM pre-key: its id and serialized public key. */
  public static final class KemOneTimeKey {
    public final int id;
    public final byte[] publicKey;

    public KemOneTimeKey(int id, byte[] publicKey) {
      this.id = id;
      this.publicKey = publicKey;
    }
  }

  /**
   * Build the canonical v2 transcript that a device's {@link PqIdentityKeyPair} signs (and that
   * {@code process_prekey_bundle} verifies). It binds the post-quantum identity key to the classical
   * {@link IdentityKey}, the EC signed pre-key, and — via {@code kemBinding} ({@link #kemBinding}) —
   * all of the bundle's ML-KEM pre-keys, so a holder of the pinned PQ identity cannot have any of
   * those substituted without breaking ML-DSA-87.
   *
   * @param identityKey the device's classical identity key
   * @param pqIdentityKey the serialized ML-DSA-87 public key
   * @param signedPreKeyId the EC signed pre-key id published in the bundle
   * @param signedPreKey the EC signed pre-key public key published in the bundle
   * @param kemBinding the 32-byte ML-KEM binding digest from {@link #kemBinding}
   */
  public static byte[] transcript(
      IdentityKey identityKey,
      byte[] pqIdentityKey,
      int signedPreKeyId,
      ECPublicKey signedPreKey,
      byte[] kemBinding) {
    try (NativeHandleGuard ikGuard = new NativeHandleGuard(identityKey.getPublicKey());
        NativeHandleGuard spkGuard = new NativeHandleGuard(signedPreKey)) {
      return filterExceptions(
          () ->
              Native.PqBundle_Transcript(
                  ikGuard.nativeHandle(),
                  pqIdentityKey,
                  signedPreKeyId,
                  spkGuard.nativeHandle(),
                  kemBinding));
    }
  }

  /**
   * Compute the 32-byte ML-KEM binding digest that ties a bundle's post-quantum signature to all of
   * its ML-KEM pre-keys. This MUST stay byte-for-byte identical to the Rust {@code pq_kem_binding}
   * (see {@code rust/protocol/src/state/bundle.rs}); the two are locked together by a shared test
   * vector.
   *
   * <p>The last-resort {@code <kem-spk>} is bound directly; the one-time {@code <kem-pk>} set is
   * folded into a manifest hash (an empty set yields an all-zero manifest). {@code oneTime} MUST be
   * in bundle document order.
   *
   * @param kemSignedPreKeyId the id of the signed ("last-resort") KEM pre-key
   * @param kemSignedPreKeyPublic the serialized public key of the signed KEM pre-key
   * @param oneTime every published one-time KEM pre-key, in bundle document order
   */
  public static byte[] kemBinding(
      int kemSignedPreKeyId, byte[] kemSignedPreKeyPublic, List<KemOneTimeKey> oneTime) {
    final MessageDigest sha256;
    try {
      sha256 = MessageDigest.getInstance("SHA-256");
    } catch (final NoSuchAlgorithmException e) {
      throw new AssertionError("SHA-256 unavailable", e);
    }
    final byte[] manifest;
    if (oneTime.isEmpty()) {
      manifest = new byte[32];
    } else {
      final MessageDigest m;
      try {
        m = MessageDigest.getInstance("SHA-256");
      } catch (final NoSuchAlgorithmException e) {
        throw new AssertionError("SHA-256 unavailable", e);
      }
      for (final KemOneTimeKey k : oneTime) {
        m.update(u32be(k.id));
        m.update(u32be(k.publicKey.length));
        m.update(k.publicKey);
      }
      manifest = m.digest();
    }
    sha256.update(KEM_BINDING_LABEL);
    sha256.update(u32be(kemSignedPreKeyId));
    sha256.update(u32be(kemSignedPreKeyPublic.length));
    sha256.update(kemSignedPreKeyPublic);
    sha256.update(u32be(manifest.length));
    sha256.update(manifest);
    return sha256.digest();
  }

  private static byte[] u32be(int value) {
    return ByteBuffer.allocate(4).putInt(value).array();
  }
}

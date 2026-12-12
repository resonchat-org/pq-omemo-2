// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

pub mod api;
mod frb_generated;

// FRB reads these annotations only during generation. Signatures and
// implementations come directly from libsignal-omemo-bridge.
#[cfg(frb_expand)]
mod third_party {
    pub mod libsignal_omemo_bridge {
        macro_rules! sync {
            ($($func:ident),+ $(,)?) => {
                $(#[flutter_rust_bridge::frb(sync)] pub fn $func() {})+
            };
        }
        macro_rules! ignore {
            ($($func:ident),+ $(,)?) => {
                $(#[flutter_rust_bridge::frb(ignore)] pub fn $func() {})+
            };
        }
        pub mod auth {
            ignore!(sign_bundle, sign_kex_auth, verify_bundle, verify_kex_auth);
            sync!(compute_kem_binding);
        }
        pub mod keys {
            ignore!(
                generate_identity_key_pair,
                generate_kem_pre_keys,
                generate_pq_identity_key_pair,
                generate_pre_keys,
                generate_signed_pre_key,
                generate_pre_keys_for_ids,
                generate_kem_pre_keys_for_ids,
            );
            sync!(
                identity_key_pair_public,
                pq_identity_key_pair_public,
                pre_key_info,
                signed_pre_key_info,
                kem_pre_key_info,
            );
        }
        pub mod fingerprint {
            sync!(hybrid_fingerprint);
        }
        pub mod payload {
            sync!(encrypt_sce_payload, decrypt_sce_payload);
        }
        pub mod session {
            ignore!(
                session_decrypt_prekey,
                session_decrypt_signal,
                session_encrypt,
                session_process_bundle
            );
            sync!(parse_prekey_message, session_info);

            struct PreKeyBundleData;
            impl PreKeyBundleData {
                #[flutter_rust_bridge::frb(ignore)]
                pub fn into_bundle() {}
            }
        }
        pub mod error {
            struct OmemoPqError;
            impl OmemoPqError {
                #[flutter_rust_bridge::frb(ignore)]
                pub fn new() {}
                #[flutter_rust_bridge::frb(ignore)]
                pub fn invalid_argument() {}
            }
        }
    }
}

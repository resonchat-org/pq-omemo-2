// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    // `dart test` / `flutter test` rewrite the dylib install name to an absolute
    // path; reserve header room so that rewrite cannot fail on long paths.
    if std::env::var("CARGO_CFG_TARGET_VENDOR").as_deref() == Ok("apple") {
        println!("cargo::rustc-link-arg-cdylib=-Wl,-headerpad_max_install_names");
    }
}

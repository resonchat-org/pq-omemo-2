// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

mod operations;

use operations::dispatch;

#[cfg(not(target_arch = "wasm32"))]
#[napi_derive::napi]
pub fn invoke<'env>(
    env: &'env napi::Env,
    input: napi::Unknown<'env>,
) -> napi::Result<napi::Unknown<'env>> {
    env.to_js_value(&dispatch(env.from_js_value(input)?))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn invoke(
    input: wasm_bindgen::JsValue,
) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> {
    use serde::Serialize;
    use serde_wasm_bindgen::{Serializer, from_value};

    let request = from_value(input)?;
    let serializer = Serializer::new().serialize_missing_as_null(true);
    Ok(dispatch(request).serialize(&serializer)?)
}

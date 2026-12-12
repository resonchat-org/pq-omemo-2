// Copyright (C) 2026 ResonChat contributors.
// SPDX-License-Identifier: AGPL-3.0-only

use ciborium::Value;

// Move byte strings (including session records) into the reply without
// converting them to arrays of integers or intermediate strings.
macro_rules! fields {
    ($($name:literal: $value:expr),* $(,)?) => {
        Value::Map(vec![$((Value::from($name), Value::from($value))),*])
    }
}
mod operations;

use std::panic::catch_unwind;

use zeroize::Zeroize;

/// # Safety
/// The caller lends a non-null input slice and an output pointer for this
/// call only. Return the result and its length exactly once to pq_go_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_go_call_v1(data: *const u8, len: usize, out: *mut *mut u8) -> usize {
    let reply = catch_unwind(|| {
        let input = unsafe { std::slice::from_raw_parts(data, len) };
        match operations::run(input) {
            Ok(value) => fields!("Value": value),
            Err(e) => fields!("Kind": format!("{:?}", e.kind), "Detail": e.message),
        }
    })
    .unwrap_or_else(|_| fields!("Kind": "InvalidState", "Detail": "native panic"));
    let mut bytes = Vec::new();
    ciborium::into_writer(&reply, &mut bytes).expect("buffer encoding");
    let len = bytes.len();
    unsafe { out.write(Box::into_raw(bytes.into_boxed_slice()).cast()) };
    len
}

/// # Safety
/// Only accepts the original pointer and length returned by pq_go_call_v1.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pq_go_free(data: *mut u8, len: usize) {
    let raw = std::ptr::slice_from_raw_parts_mut(data, len);
    let mut bytes = unsafe { Box::from_raw(raw) };
    bytes.zeroize();
}

#![no_main]

use dodomls_domain::{MAX_KEY_PACKAGE_BYTES, decode_b64};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = std::str::from_utf8(data) {
        let _ = decode_b64(value, "fuzz", MAX_KEY_PACKAGE_BYTES);
    }
});

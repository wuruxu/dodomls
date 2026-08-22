#![no_main]

use libfuzzer_sys::fuzz_target;
use openmls::prelude::MlsMessageIn;
use tls_codec::Deserialize as _;

fuzz_target!(|data: &[u8]| {
    let _ = MlsMessageIn::tls_deserialize_exact(data);
});

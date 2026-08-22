#![no_main]

use libfuzzer_sys::fuzz_target;
use openmls::prelude::KeyPackageIn;
use tls_codec::Deserialize as _;

fuzz_target!(|data: &[u8]| {
    let _ = KeyPackageIn::tls_deserialize_exact(data);
});

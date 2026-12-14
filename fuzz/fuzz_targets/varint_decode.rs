#![no_main]

use libfuzzer_sys::fuzz_target;
use qg_engine::varint;

fuzz_target!(|data: &[u8]| {
    if let Ok((val, _consumed)) = varint::decode(data) {
        let mut out = [0u8; 8];
        if let Ok(written) = varint::encode(val, &mut out) {
            if let Ok((roundtrip, rt_len)) = varint::decode(&out[..written]) {
                assert_eq!(roundtrip, val);
                assert_eq!(rt_len, written);
            }
        }
    }
});

#![no_main]

use libfuzzer_sys::fuzz_target;
use qg_engine::header::ShortHeader;

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let dcid_len = usize::from(first % 21);

    if let Ok((hdr, len)) = ShortHeader::parse(rest, dcid_len) {
        let mut out = [0u8; 32];
        if let Ok(written) = hdr.build(&mut out) {
            assert_eq!(written, len);
            if let Ok((reparsed, reparsed_len)) = ShortHeader::parse(&out[..written], dcid_len) {
                assert_eq!(reparsed_len, len);
                assert_eq!(reparsed, hdr);
            }
        }
    }
});

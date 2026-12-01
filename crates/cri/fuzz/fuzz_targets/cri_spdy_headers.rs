#![no_main]
// SPDX-License-Identifier: Apache-2.0
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    velarx_cri::fuzzing::run("cri_spdy_headers", data);
});

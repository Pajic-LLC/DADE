#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    dade_provider::fuzz_wire_and_deed(data);
});

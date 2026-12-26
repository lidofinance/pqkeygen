//! The first sector of a stick's partition: never a panic, and a label that can go to the screen.
#![no_main]

use libfuzzer_sys::fuzz_target;

// The CLI is a binary without a library, so the module is included here.
#[allow(dead_code)]
#[path = "../../crates/cli/src/station/bootsector.rs"]
mod bootsector;

fuzz_target!(|data: &[u8]| {
    if let Some(f) = bootsector::identify(data) {
        assert!(data.len() >= 512 && data[510..512] == [0x55, 0xaa]);
        assert!(f.label.len() <= 11 && f.label.bytes().all(|b| b == b' ' || b.is_ascii_graphic()));
    }
});

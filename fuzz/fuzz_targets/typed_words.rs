//! Words typed at the station: everything `Mnemonic::parse` accepts still works with other spacing, and
//! `differences` is empty exactly when the words are the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeygen_core::derive::Mnemonic;

// The CLI is a binary without a library, so the module is included here.
#[allow(dead_code)]
#[path = "../../crates/cli/src/station/words.rs"]
mod words;

fuzz_target!(|s: &str| {
    // Mapping words without accents folds all ten word lists for each word: slow, so few words.
    if s.split_whitespace().count() > 24 || s.len() > 400 {
        return;
    }
    let typed = words::parse_typed(s);
    let lower = s.to_lowercase();
    if let Ok(m) = Mnemonic::parse(&lower.split_whitespace().collect::<Vec<_>>().join(" "), None) {
        let t = typed.as_ref().expect("valid as typed");
        assert_eq!(t.languages(), m.languages());
    }
    if let Ok(m) = &typed {
        assert!(!m.languages().is_empty());
        let spaced = s.split_whitespace().collect::<Vec<_>>().join(" \t ");
        assert_eq!(words::parse_typed(&spaced).expect("only the spacing changed").languages(), m.languages());
    }

    let (want, other) = s.split_once('\n').unwrap_or((s, s));
    let want = want.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>().join(" ");
    if !want.is_empty() {
        let same = other.split_whitespace().map(str::to_lowercase).eq(want.split(' ').map(String::from));
        assert_eq!(words::differences(&want, other).is_empty(), same);
        let _ = words::grid(&want);
    }
});

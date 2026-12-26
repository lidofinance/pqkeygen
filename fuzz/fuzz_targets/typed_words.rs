//! Words typed at the station: everything `Mnemonic::parse` accepts still works with other spacing, and a word that
//! `resolve` completes stays the same when it is typed in full.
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

    let lists = typed.as_ref().map_or_else(|_| words::lists_with(&[]), |m| m.languages().to_vec());
    let mut full = Vec::new();
    // Slow with every list, so text that is no mnemonic gets one word.
    let n = if typed.is_ok() { usize::MAX } else { 1 };
    for w in s.split_whitespace().take(n) {
        let Some(r) = words::resolve(w, &lists) else {
            assert!(typed.is_err(), "a word of a valid mnemonic must resolve");
            continue;
        };
        assert_eq!(words::resolve(&r, &lists).as_ref(), Some(&r));
        full.push(r.to_string());
    }
    if !full.is_empty() {
        let _ = words::grid(&full.join(" "));
    }
    if let Ok(m) = &typed {
        assert_eq!(words::parse_typed(&full.join(" ")).expect("the same words").languages(), m.languages());
    }
});

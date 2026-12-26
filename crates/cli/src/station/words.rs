//! Mnemonic input on the station console: words split on any whitespace, lower case, and words typed without
//! their accents mapped to the list's spelling. A US console keymap cannot type the accents of the French and
//! Spanish lists; BIP-39 made those lists unique without accents, so the mapping is exact.

use pqkeygen_core::derive::{Mnemonic, MnemonicLanguage};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// `word` in NFKD, lower case, without combining marks.
fn fold(word: &str) -> String {
    word.nfkd().filter(|c| !('\u{300}'..='\u{36f}').contains(c)).flat_map(char::to_lowercase).collect()
}

/// Parses typed words. First as typed (re-joined with single spaces), which detects the language; if that fails,
/// once per word list with every word mapped to the list word of the same folded spelling. A phrase valid in more
/// than one list after mapping is refused: the mapped strings differ, so the seeds would too.
pub fn parse_typed(typed: &str) -> Result<Mnemonic, String> {
    let words: Vec<&str> = typed.split_whitespace().collect();
    let joined = Zeroizing::new(words.join(" ").to_lowercase());
    let first = match Mnemonic::parse(&joined, None) {
        Ok(m) => return Ok(m),
        Err(e) => e.to_string(),
    };
    let mut found: Vec<Mnemonic> = Vec::new();
    for lang in MnemonicLanguage::ALL {
        let list = lang.word_list();
        let mut mapped = Zeroizing::new(String::new());
        let mut ok = true;
        for (i, w) in words.iter().enumerate() {
            let f = fold(w);
            let hits: Vec<&&str> = list.iter().filter(|l| fold(l) == f).collect();
            let [hit] = hits.as_slice() else {
                ok = false;
                break;
            };
            if i > 0 {
                mapped.push(' ');
            }
            mapped.push_str(hit);
        }
        if ok && let Ok(m) = Mnemonic::parse(&mapped, Some(lang)) {
            found.push(m);
        }
    }
    match found.len() {
        1 => Ok(found.pop().expect("one")),
        0 => Err(first),
        _ => Err("the words without accents fit more than one word list; type the accents".into()),
    }
}

/// The word lists that hold every one of `words` (accents may be left out).
pub fn lists_with(words: &[Zeroizing<String>]) -> Vec<MnemonicLanguage> {
    let folded: Vec<String> = words.iter().map(|w| fold(w)).collect();
    MnemonicLanguage::ALL
        .into_iter()
        .filter(|l| {
            let list: std::collections::HashSet<String> = l.word_list().iter().map(|w| fold(w)).collect();
            folded.iter().all(|w| list.contains(w))
        })
        .collect()
}

/// `typed` as a word of one of `lists`: the word itself in lower case, or, for four letters or more that begin only
/// one word, that word. `None` if there is no such word or more than one.
pub fn resolve(typed: &str, lists: &[MnemonicLanguage]) -> Option<Zeroizing<String>> {
    let f = fold(typed);
    let mut hits = std::collections::BTreeSet::new();
    for w in lists.iter().flat_map(|l| l.word_list().iter()) {
        let g = fold(w);
        if g == f {
            return Some(Zeroizing::new(typed.to_lowercase()));
        }
        if f.chars().count() >= 4 && g.starts_with(&f) {
            hits.insert(*w);
        }
    }
    match hits.into_iter().collect::<Vec<_>>().as_slice() {
        [one] => Some(Zeroizing::new(one.to_string())),
        _ => None,
    }
}

/// The words in numbered columns, read down then across: 24 words as 4 columns of 6.
pub fn grid(phrase: &str) -> Zeroizing<String> {
    let words: Vec<&str> = phrase.split(' ').collect();
    let rows = words.len().div_ceil(4);
    let mut out = Zeroizing::new(String::new());
    for r in 0..rows {
        out.push_str("   ");
        for c in 0..4 {
            if let Some(w) = words.get(c * rows + r) {
                out.push_str(&format!("{:>2}. {w:<12}", c * rows + r + 1));
            }
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn typed_words() {
        let m = parse_typed(&format!("  {}\t", EN.replace(' ', "   ").to_uppercase())).unwrap();
        assert_eq!(m.languages(), [MnemonicLanguage::English]);
        // The Trezor French vector of 16 zero bytes, typed without accents.
        let fr = "abaisser abaisser abaisser abaisser abaisser abaisser abaisser abaisser abaisser abaisser abaisser abeille";
        let m = parse_typed(fr).unwrap();
        assert_eq!(m.languages(), [MnemonicLanguage::French]);
        // Spanish: 16 zero bytes is "ábaco" x11 + "abierto".
        let es_plain = format!("{} abierto", ["abaco"; 11].join(" "));
        let es = format!("{} abierto", ["ábaco"; 11].join(" "));
        let seed = |m: &Mnemonic| m.to_seed("")[..].to_vec();
        assert_eq!(seed(&parse_typed(&es_plain).unwrap()), seed(&Mnemonic::parse(&es, None).unwrap()));
        assert!(parse_typed("abandon abandon").is_err());
    }

    #[test]
    fn single_words() {
        let all = MnemonicLanguage::ALL;
        let en = [MnemonicLanguage::English];
        let r = |t: &str, l: &[MnemonicLanguage]| resolve(t, l).map(|w| w.to_string());
        assert_eq!(r("ABOUT", &en).as_deref(), Some("about"));
        assert_eq!(r("abou", &en).as_deref(), Some("about"));
        assert_eq!(r("abo", &en), None, "three letters are not enough");
        assert_eq!(r("abandn", &en), None);
        assert_eq!(r("act", &en).as_deref(), Some("act"), "a whole word that also begins others");
        // Four letters name one word in each list that has no accents in the way.
        for w in MnemonicLanguage::English.word_list().iter().filter(|w| w.len() > 4) {
            assert_eq!(r(&w[..4], &en).as_deref(), Some(*w));
        }
        let words = |s: &str| s.split(' ').map(|w| Zeroizing::new(w.to_string())).collect::<Vec<_>>();
        assert_eq!(lists_with(&words("abandon about")), en);
        assert_eq!(lists_with(&words("abaco abierto")), [MnemonicLanguage::Spanish]);
        assert_eq!(lists_with(&[]).len(), all.len());
        assert_eq!(lists_with(&words("abandon")), [MnemonicLanguage::English, MnemonicLanguage::French]);
        assert!(lists_with(&words("about abaisser")).is_empty());
    }

    #[test]
    fn grid_layout() {
        let g = grid(&(1..=24).map(|i| format!("w{i}")).collect::<Vec<_>>().join(" "));
        let first = g.lines().next().unwrap();
        assert!(first.contains(" 1. w1 ") && first.contains(" 7. w7 ") && first.contains("19. w19"), "{first}");
        assert_eq!(g.lines().count(), 6);
    }
}

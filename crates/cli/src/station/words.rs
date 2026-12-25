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

/// The 1-based positions where `typed` differs from `want`, word by word (missing or extra words count).
pub fn differences(want: &str, typed: &str) -> Vec<usize> {
    let a: Vec<&str> = want.split(' ').collect();
    let b: Vec<String> = typed.split_whitespace().map(str::to_lowercase).collect();
    (0..a.len().max(b.len())).filter(|&i| a.get(i).copied() != b.get(i).map(String::as_str)).map(|i| i + 1).collect()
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
    fn retype_differences() {
        assert!(differences(EN, EN).is_empty());
        assert_eq!(differences(EN, &EN.replacen("abandon", "ability", 1)), [1]);
        assert_eq!(differences(EN, &EN.replace(" about", "")), [12]);
        assert_eq!(differences(EN, &format!(" {}  ", EN.to_uppercase())), Vec::<usize>::new());
    }

    #[test]
    fn grid_layout() {
        let g = grid(&(1..=24).map(|i| format!("w{i}")).collect::<Vec<_>>().join(" "));
        let first = g.lines().next().unwrap();
        assert!(first.contains(" 1. w1 ") && first.contains(" 7. w7 ") && first.contains("19. w19"), "{first}");
        assert_eq!(g.lines().count(), 6);
    }
}

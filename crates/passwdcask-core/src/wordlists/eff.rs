//! EFF Large Wordlist (7,776 words, diceware-style) for passphrase generation.
//!
//! Embedded verbatim from the Electronic Frontier Foundation (CC BY 3.0 US);
//! see `EFF-LICENSE.md` in this directory for attribution and checksum.

use std::sync::OnceLock;

/// Number of words in the EFF Large Wordlist.
pub const EFF_LARGE_WORD_COUNT: usize = 7776;

static RAW: &str = include_str!("eff_large_wordlist.txt");
static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();

fn parse_words(raw: &'static str) -> Vec<&'static str> {
    raw.lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(_dice, word)| word.trim())
        .filter(|word| !word.is_empty())
        .collect()
}

/// The 7,776 EFF Large Words in original file (dice code) order.
///
/// The list is parsed once on first use and cached. Words are lowercase ASCII
/// (`a-z`, with a few hyphenated compounds) and unique.
pub fn eff_large_words() -> &'static [&'static str] {
    WORDS.get_or_init(|| parse_words(RAW))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn eff_large_wordlist_has_7776_unique_words() {
        let words = eff_large_words();
        assert_eq!(words.len(), EFF_LARGE_WORD_COUNT);
        let unique: HashSet<&str> = words.iter().copied().collect();
        assert_eq!(unique.len(), EFF_LARGE_WORD_COUNT, "duplicate words found");
        assert_eq!(words.first().copied(), Some("abacus"));
        assert_eq!(words.last().copied(), Some("zoom"));
        for word in words {
            assert!(!word.is_empty());
            assert!(
                word.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "unexpected character in word {word:?}"
            );
            assert!((3..=9).contains(&word.len()), "odd length word {word:?}");
        }
    }

    #[test]
    fn eff_large_raw_has_no_unparsed_lines() {
        assert_eq!(RAW.lines().count(), EFF_LARGE_WORD_COUNT);
        for line in RAW.lines() {
            let (dice, word) = line
                .split_once('\t')
                .unwrap_or_else(|| panic!("line without tab: {line:?}"));
            assert_eq!(dice.len(), 5, "bad dice code {dice:?}");
            assert!(
                dice.bytes().all(|b| (b'1'..=b'6').contains(&b)),
                "bad dice digits {dice:?}"
            );
            assert!(!word.trim().is_empty(), "empty word for {dice}");
        }
        assert_eq!(parse_words(RAW).len(), EFF_LARGE_WORD_COUNT);
    }

    #[test]
    fn eff_large_words_are_cached() {
        let a = eff_large_words();
        let b = eff_large_words();
        assert!(std::ptr::eq(a, b), "wordlist must be cached");
        assert_eq!(a.as_ptr(), b.as_ptr());
    }
}

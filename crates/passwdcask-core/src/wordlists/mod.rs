//! Embedded word lists for passphrase generation (E4).
//!
//! T4.2a embeds the EFF Large Wordlist (CC BY 3.0 US) verbatim and reserves
//! the optional Chinese wordlist interface until a compatible source is
//! confirmed. See `docs/DEPENDENCIES.md` and `EFF-LICENSE.md`.

pub mod eff;
pub mod zh;

pub use eff::{eff_large_words, EFF_LARGE_WORD_COUNT};
pub use zh::{zh_words, ZH_WORDLIST_AVAILABLE};

/// Wordlist selection for passphrase generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordlistKind {
    /// EFF Large Wordlist (English, 7,776 words, embedded).
    EffLarge,
    /// Optional Chinese wordlist (interface reserved; not bundled yet).
    Chinese,
}

/// Look up the words for a wordlist kind.
///
/// Returns `None` when the requested list is not bundled/available yet
/// (currently [`WordlistKind::Chinese`]).
pub fn words(kind: WordlistKind) -> Option<&'static [&'static str]> {
    match kind {
        WordlistKind::EffLarge => Some(eff_large_words()),
        WordlistKind::Chinese => zh_words(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_lookup_reserves_chinese_interface() {
        let eff = words(WordlistKind::EffLarge).expect("EFF wordlist embedded");
        assert_eq!(eff.len(), EFF_LARGE_WORD_COUNT);
        assert_eq!(words(WordlistKind::Chinese), None);
        let available: bool = ZH_WORDLIST_AVAILABLE;
        assert!(!available);
        assert!(zh_words().is_none());
    }
}

//! Optional Chinese wordlist interface (source/license pending).
//!
//! T4.2a reserves the interface only: no Chinese wordlist is bundled yet
//! because a vetted list with a compatible license and provenance has not been
//! confirmed. Callers must treat `None` as "Chinese wordlist not available".

/// Whether a bundled Chinese wordlist is currently available.
pub const ZH_WORDLIST_AVAILABLE: bool = false;

/// Return the bundled Chinese wordlist when available, otherwise `None`.
///
/// Currently always `None`. A future implementation must document the source,
/// license, attribution and checksum in `docs/DEPENDENCIES.md` and alongside
/// the embedded asset before changing this to `Some`.
pub fn zh_words() -> Option<&'static [&'static str]> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zh_wordlist_is_not_available_yet() {
        let available: bool = ZH_WORDLIST_AVAILABLE;
        assert!(!available);
        assert!(zh_words().is_none());
    }
}

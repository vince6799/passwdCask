//! Password and passphrase generator policies (E4).
//!
//! T4.1a implements [`PasswordPolicy`], [`Charsets`] and the three built-in
//! presets. Random generation itself arrives in T4.1b.

use crate::wordlists::{eff_large_words, EFF_LARGE_WORD_COUNT};
use thiserror::Error;

/// Minimum allowed password length.
pub const MIN_PASSWORD_LEN: usize = 1;
/// Maximum allowed password length.
pub const MAX_PASSWORD_LEN: usize = 1024;

/// Lowercase ASCII letters.
pub const LOWERCASE_CHARS: &str = "abcdefghijklmnopqrstuvwxyz";
/// Uppercase ASCII letters.
pub const UPPERCASE_CHARS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// Decimal digits.
pub const DIGIT_CHARS: &str = "0123456789";
/// Symbol characters (ASCII symbols that are safe in common shells/CSV fields;
/// excludes quotes, backslash, backtick and whitespace).
pub const SYMBOL_CHARS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
/// Characters considered visually ambiguous and removed when
/// `exclude_ambiguous` is enabled (`I`, `l`, `1`, `O`, `0`).
pub const AMBIGUOUS_CHARS: &str = "Il1O0";

/// Minimum PIN length.
pub const MIN_PIN_LEN: usize = 4;
/// Maximum PIN length.
pub const MAX_PIN_LEN: usize = 12;

/// Minimum passphrase word count.
pub const MIN_PASSPHRASE_WORDS: usize = 1;
/// Maximum passphrase word count.
pub const MAX_PASSPHRASE_WORDS: usize = 64;
/// Maximum passphrase separator length in bytes.
pub const MAX_SEPARATOR_LEN: usize = 8;

/// Default password length for the standard preset.
pub const DEFAULT_LENGTH: usize = 20;
/// PIN preset length.
pub const PIN_LENGTH: usize = 6;
/// Compatibility preset length (letters + digits, no symbols).
pub const COMPATIBLE_LENGTH: usize = 16;

/// Which character classes are enabled for generated passwords.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Charsets {
    /// Include lowercase letters (`a-z`).
    pub lowercase: bool,
    /// Include uppercase letters (`A-Z`).
    pub uppercase: bool,
    /// Include decimal digits (`0-9`).
    pub digits: bool,
    /// Include symbol characters (`SYMBOL_CHARS`).
    pub symbols: bool,
}

impl Charsets {
    /// All four character sets enabled.
    pub const ALL: Self = Self {
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
    };
    /// Lowercase + uppercase + digits (no symbols).
    pub const ALPHANUMERIC: Self = Self {
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: false,
    };
    /// Digits only.
    pub const DIGITS_ONLY: Self = Self {
        lowercase: false,
        uppercase: false,
        digits: true,
        symbols: false,
    };

    /// Construct an arbitrary combination of character sets.
    pub const fn new(lowercase: bool, uppercase: bool, digits: bool, symbols: bool) -> Self {
        Self {
            lowercase,
            uppercase,
            digits,
            symbols,
        }
    }

    /// Returns `true` if at least one character set is enabled.
    pub const fn any(&self) -> bool {
        self.lowercase || self.uppercase || self.digits || self.symbols
    }

    /// Number of enabled character sets (0..=4).
    pub const fn count(&self) -> usize {
        self.lowercase as usize
            + self.uppercase as usize
            + self.digits as usize
            + self.symbols as usize
    }

    /// Returns the effective character sets for generation, filtering out
    /// ambiguous characters when `exclude_ambiguous` is true.
    pub(crate) fn effective_sets(&self, exclude_ambiguous: bool) -> Vec<Vec<u8>> {
        let mut sets = Vec::with_capacity(4);
        if self.lowercase {
            sets.push(filter_chars(LOWERCASE_CHARS, exclude_ambiguous));
        }
        if self.uppercase {
            sets.push(filter_chars(UPPERCASE_CHARS, exclude_ambiguous));
        }
        if self.digits {
            sets.push(filter_chars(DIGIT_CHARS, exclude_ambiguous));
        }
        if self.symbols {
            sets.push(filter_chars(SYMBOL_CHARS, exclude_ambiguous));
        }
        sets
    }
}

impl Default for Charsets {
    fn default() -> Self {
        Self::ALL
    }
}

fn filter_chars(set: &str, exclude_ambiguous: bool) -> Vec<u8> {
    set.bytes()
        .filter(|b| !exclude_ambiguous || !AMBIGUOUS_CHARS.as_bytes().contains(b))
        .collect()
}

/// Policy describing how a random password is generated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordPolicy {
    /// Requested password length in characters.
    pub len: usize,
    /// Enabled character classes.
    pub charsets: Charsets,
    /// Remove visually ambiguous characters (`AMBIGUOUS_CHARS`) when true.
    pub exclude_ambiguous: bool,
    /// Ensure at least one character from every effective enabled charset.
    pub require_each: bool,
}

impl PasswordPolicy {
    /// Standard preset: 20 characters, all character sets, ambiguous characters
    /// excluded, at least one character from each set.
    pub fn default_preset() -> Self {
        Self {
            len: DEFAULT_LENGTH,
            charsets: Charsets::ALL,
            exclude_ambiguous: true,
            require_each: true,
        }
    }

    /// Policy for PIN mode with the requested length.
    ///
    /// Switching the generator to PIN mode overrides password-only toggles:
    /// digits only, keeps `0`/`1` (`exclude_ambiguous = false`), and clears
    /// `require_each` (single charset, so the requirement is trivial and must
    /// not conflict with the exclusion option). Use [`pin`] to generate.
    pub fn pin_policy(len: usize) -> Self {
        Self {
            len,
            charsets: Charsets::DIGITS_ONLY,
            exclude_ambiguous: false,
            require_each: false,
        }
    }

    /// PIN preset: 6 digits, digits only, keeps `0`/`1` (no ambiguous filtering),
    /// no per-class requirement.
    pub fn pin_preset() -> Self {
        Self::pin_policy(PIN_LENGTH)
    }

    /// Compatibility preset: 16 characters, lowercase + uppercase + digits, no
    /// symbols, ambiguous characters excluded, at least one character from
    /// each set. Suitable for sites that reject special characters.
    pub fn compatible_preset() -> Self {
        Self {
            len: COMPATIBLE_LENGTH,
            charsets: Charsets::ALPHANUMERIC,
            exclude_ambiguous: true,
            require_each: true,
        }
    }

    /// Validate this policy before generation.
    ///
    /// Checks, in order: length bounds (`MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN`),
    /// at least one enabled charset, every enabled charset non-empty after
    /// ambiguous filtering, and (when `require_each` is true) that `len` is at
    /// least the number of effective enabled charsets.
    pub fn validate(&self) -> Result<(), GeneratorError> {
        if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&self.len) {
            return Err(GeneratorError::LengthOutOfRange {
                len: self.len,
                min: MIN_PASSWORD_LEN,
                max: MAX_PASSWORD_LEN,
            });
        }
        if !self.charsets.any() {
            return Err(GeneratorError::NoCharsets);
        }

        let effective_sets = self.charsets.effective_sets(self.exclude_ambiguous);
        if effective_sets.iter().any(Vec::is_empty) {
            return Err(GeneratorError::EmptyCharset);
        }
        if self.require_each && self.len < effective_sets.len() {
            return Err(GeneratorError::LengthTooShortForRequiredCharsets {
                len: self.len,
                required: effective_sets.len(),
            });
        }
        Ok(())
    }
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self::default_preset()
    }
}

/// Generate a random password according to `policy`.
///
/// Uses rejection sampling over OS CSPRNG bytes (`getrandom`) so that every
/// character index is drawn with no modulo bias. When `require_each` is true,
/// candidate passwords missing any effective enabled charset are rejected and
/// redrawn; every returned password therefore contains at least one character
/// from each enabled charset (after ambiguous-character filtering).
pub fn random_password(policy: &PasswordPolicy) -> Result<String, GeneratorError> {
    policy.validate()?;
    let sets = policy.charsets.effective_sets(policy.exclude_ambiguous);
    debug_assert!(!sets.is_empty() && sets.iter().all(|set| !set.is_empty()));
    let combined: Vec<u8> = sets.iter().flatten().copied().collect();
    debug_assert!(combined.len() <= 256, "charset must fit in one byte");

    let mut rng = RandomStream::new();
    loop {
        let mut candidate = Vec::with_capacity(policy.len);
        for _ in 0..policy.len {
            let index = rng.uniform_index(combined.len())?;
            candidate.push(combined[index]);
        }
        if policy.require_each
            && !sets
                .iter()
                .all(|set| candidate.iter().any(|byte| set.contains(byte)))
        {
            continue;
        }
        return Ok(candidate.into_iter().map(char::from).collect());
    }
}

/// Generate a random passphrase using the embedded EFF Large Wordlist.
///
/// - `count`: number of words (`MIN_PASSPHRASE_WORDS..=MAX_PASSPHRASE_WORDS`).
/// - `sep`: separator inserted between words (non-empty, <= 8 bytes, no
///   control characters); e.g. `"-"`, `" "`, `"."`.
/// - `capitalize`: uppercase the first ASCII letter of every word.
/// - `add_number`: append one uniformly random decimal digit (`0-9`) to the end
///   of the passphrase (no separator before the digit).
///
/// Words are drawn independently and uniformly with replacement using OS
/// CSPRNG rejection sampling (no modulo bias). Each word contributes
/// `log2(7776) ≈ 12.9` bits; `add_number` adds `log2(10) ≈ 3.3` bits.
pub fn passphrase(
    count: usize,
    sep: &str,
    capitalize: bool,
    add_number: bool,
) -> Result<String, GeneratorError> {
    if !(MIN_PASSPHRASE_WORDS..=MAX_PASSPHRASE_WORDS).contains(&count) {
        return Err(GeneratorError::PassphraseWordCountOutOfRange {
            count,
            min: MIN_PASSPHRASE_WORDS,
            max: MAX_PASSPHRASE_WORDS,
        });
    }
    if sep.is_empty() || sep.len() > MAX_SEPARATOR_LEN || sep.chars().any(char::is_control) {
        return Err(GeneratorError::InvalidSeparator {
            max: MAX_SEPARATOR_LEN,
        });
    }

    let words = eff_large_words();
    debug_assert_eq!(words.len(), EFF_LARGE_WORD_COUNT);
    let mut rng = RandomStream::new();
    let mut output = String::new();
    for i in 0..count {
        if i > 0 {
            output.push_str(sep);
        }
        let index = rng.uniform_index_u16(EFF_LARGE_WORD_COUNT)?;
        let word = words[index];
        if capitalize {
            output.push_str(&capitalize_word(word));
        } else {
            output.push_str(word);
        }
    }
    if add_number {
        let digit = rng.uniform_index(10)?;
        output.push(char::from(b'0' + digit as u8));
    }
    Ok(output)
}

fn capitalize_word(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::with_capacity(word.len());
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

/// Estimate the entropy in bits of a password produced by [`random_password`]
/// under `policy`.
///
/// - Returns `0.0` when the policy is invalid or no valid password exists.
/// - Without `require_each`: `len * log2(A)`, where `A` is the size of the union
///   of effective enabled charsets.
/// - With `require_each`: `log2(N)` where `N` is the exact number of length-`len`
///   passwords over that alphabet containing at least one character from every
///   effective charset (inclusion-exclusion, evaluated in the log domain to
///   avoid overflow). This is exact for the distribution of
///   [`random_password`] (uniform over valid passwords).
///
/// Intended for UI strength meters and documentation; it measures the entropy
/// of the generator output, not of a user-chosen password (see
/// `crate::crypto::policy::assess_password` for the latter).
pub fn estimate_entropy_bits(policy: &PasswordPolicy) -> f64 {
    if policy.validate().is_err() {
        return 0.0;
    }
    let sets = policy.charsets.effective_sets(policy.exclude_ambiguous);
    let sizes: Vec<f64> = sets.iter().map(|set| set.len() as f64).collect();
    let alphabet: f64 = sizes.iter().sum();
    let len = policy.len as f64;
    if alphabet <= 0.0 || len <= 0.0 {
        return 0.0;
    }
    if !policy.require_each {
        return len * alphabet.log2();
    }

    let k = sizes.len();
    let max_ln = len * alphabet.ln();
    let mut scaled = 0.0f64;
    for mask in 0u32..(1u32 << k) {
        let mut excluded = 0.0f64;
        let mut bits = 0u32;
        for (index, size) in sizes.iter().enumerate() {
            if mask & (1 << index) != 0 {
                excluded += *size;
                bits += 1;
            }
        }
        let base = alphabet - excluded;
        if base <= 0.0 {
            continue;
        }
        let term = (len * base.ln() - max_ln).exp();
        if bits.is_multiple_of(2) {
            scaled += term;
        } else {
            scaled -= term;
        }
    }
    if scaled <= 0.0 || !scaled.is_finite() {
        return 0.0;
    }
    (max_ln + scaled.ln()) / std::f64::consts::LN_2
}

/// Estimate the entropy in bits of a passphrase produced by [`passphrase`].
///
/// `count * log2(7776)` plus `log2(10)` when `add_number` is true. Returns
/// `0.0` for `count == 0` (invalid).
pub fn estimate_passphrase_entropy_bits(count: usize, add_number: bool) -> f64 {
    if count == 0 {
        return 0.0;
    }
    let mut bits = count as f64 * (EFF_LARGE_WORD_COUNT as f64).log2();
    if add_number {
        bits += 10f64.log2();
    }
    bits
}

/// Generate a random numeric PIN of `len` digits (`0-9`).
///
/// Length must be in `MIN_PIN_LEN..=MAX_PIN_LEN`. Digits are sampled uniformly
/// with OS CSPRNG rejection sampling (no modulo bias) and include `0`/`1`
/// (ambiguous filtering is intentionally disabled for PIN mode; see
/// [`PasswordPolicy::pin_policy`]).
pub fn pin(len: usize) -> Result<String, GeneratorError> {
    if !(MIN_PIN_LEN..=MAX_PIN_LEN).contains(&len) {
        return Err(GeneratorError::PinLengthOutOfRange {
            len,
            min: MIN_PIN_LEN,
            max: MAX_PIN_LEN,
        });
    }
    random_password(&PasswordPolicy::pin_policy(len))
}

/// Buffered OS-CSPRNG byte stream to avoid one syscall per random byte.
struct RandomStream {
    buf: [u8; 256],
    pos: usize,
}

impl RandomStream {
    fn new() -> Self {
        Self {
            buf: [0u8; 256],
            pos: 256,
        }
    }

    fn next_byte(&mut self) -> Result<u8, GeneratorError> {
        if self.pos >= self.buf.len() {
            getrandom::fill(&mut self.buf).map_err(|e| GeneratorError::Random(e.to_string()))?;
            self.pos = 0;
        }
        let byte = self.buf[self.pos];
        self.pos += 1;
        Ok(byte)
    }

    /// Uniform integer in `0..n` using rejection sampling (no modulo bias).
    /// Requires `1 <= n <= 256`.
    fn uniform_index(&mut self, n: usize) -> Result<usize, GeneratorError> {
        debug_assert!((1..=256).contains(&n));
        let n_u16 = n as u16;
        let accept_limit = 256u16 - (256u16 % n_u16);
        loop {
            let value = u16::from(self.next_byte()?);
            if value < accept_limit {
                return Ok(usize::from(value % n_u16));
            }
        }
    }

    fn next_u16(&mut self) -> Result<u16, GeneratorError> {
        let hi = self.next_byte()?;
        let lo = self.next_byte()?;
        Ok(u16::from_be_bytes([hi, lo]))
    }

    /// Uniform integer in `0..n` for `1 <= n <= 65536` using two-byte
    /// rejection sampling (no modulo bias).
    fn uniform_index_u16(&mut self, n: usize) -> Result<usize, GeneratorError> {
        debug_assert!((1..=65536).contains(&n));
        let n_u32 = n as u32;
        let accept_limit = 65536u32 - (65536u32 % n_u32);
        loop {
            let value = u32::from(self.next_u16()?);
            if value < accept_limit {
                return Ok((value % n_u32) as usize);
            }
        }
    }
}

/// Errors produced by password policy validation and generation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GeneratorError {
    /// OS CSPRNG failed while generating randomness (never falls back to weak RNG).
    #[error("random source failure: {0}")]
    Random(String),
    /// Requested length is outside the supported bounds.
    #[error("password length {len} is outside [{min}, {max}]")]
    LengthOutOfRange {
        /// Actual requested length.
        len: usize,
        /// Minimum allowed length.
        min: usize,
        /// Maximum allowed length.
        max: usize,
    },
    /// No character set was enabled.
    #[error("at least one character set must be enabled")]
    NoCharsets,
    /// An enabled character set became empty after excluding ambiguous chars.
    #[error("an enabled character set is empty after excluding ambiguous characters")]
    EmptyCharset,
    /// `require_each` needs at least one character per effective charset.
    #[error("password length {len} is shorter than the {required} required character sets")]
    LengthTooShortForRequiredCharsets {
        /// Requested length.
        len: usize,
        /// Number of effective enabled character sets.
        required: usize,
    },
    /// Passphrase word count is outside the supported bounds.
    #[error("passphrase word count {count} is outside [{min}, {max}]")]
    PassphraseWordCountOutOfRange {
        /// Requested word count.
        count: usize,
        /// Minimum allowed word count.
        min: usize,
        /// Maximum allowed word count.
        max: usize,
    },
    /// Passphrase separator is empty, too long, or contains control characters.
    #[error("invalid passphrase separator (must be non-empty, no control chars, max {max} bytes)")]
    InvalidSeparator {
        /// Maximum allowed separator length in bytes.
        max: usize,
    },
    /// PIN length is outside the supported bounds.
    #[error("PIN length {len} is outside [{min}, {max}]")]
    PinLengthOutOfRange {
        /// Requested PIN length.
        len: usize,
        /// Minimum allowed PIN length.
        min: usize,
        /// Maximum allowed PIN length.
        max: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_default_values_and_validation() {
        let policy = PasswordPolicy::default_preset();
        assert_eq!(policy.len, 20);
        assert_eq!(policy.charsets, Charsets::ALL);
        assert!(policy.charsets.lowercase);
        assert!(policy.charsets.uppercase);
        assert!(policy.charsets.digits);
        assert!(policy.charsets.symbols);
        assert!(policy.exclude_ambiguous);
        assert!(policy.require_each);
        assert_eq!(policy.validate(), Ok(()));
        assert_eq!(PasswordPolicy::default(), policy);
        assert_eq!(Charsets::default(), Charsets::ALL);
    }

    #[test]
    fn preset_pin_values_and_validation() {
        let policy = PasswordPolicy::pin_preset();
        assert_eq!(policy.len, 6);
        assert_eq!(policy.charsets, Charsets::DIGITS_ONLY);
        assert!(!policy.charsets.lowercase);
        assert!(!policy.charsets.uppercase);
        assert!(policy.charsets.digits);
        assert!(!policy.charsets.symbols);
        assert!(!policy.exclude_ambiguous, "PIN must keep 0 and 1");
        assert!(!policy.require_each);
        assert_eq!(policy.validate(), Ok(()));
    }

    #[test]
    fn preset_compatible_values_and_validation() {
        let policy = PasswordPolicy::compatible_preset();
        assert_eq!(policy.len, 16);
        assert_eq!(policy.charsets, Charsets::ALPHANUMERIC);
        assert!(policy.charsets.lowercase);
        assert!(policy.charsets.uppercase);
        assert!(policy.charsets.digits);
        assert!(!policy.charsets.symbols, "compatible preset avoids symbols");
        assert!(policy.exclude_ambiguous);
        assert!(policy.require_each);
        assert_eq!(policy.validate(), Ok(()));
    }

    #[test]
    fn charsets_helpers() {
        assert_eq!(Charsets::ALL.count(), 4);
        assert_eq!(Charsets::ALPHANUMERIC.count(), 3);
        assert_eq!(Charsets::DIGITS_ONLY.count(), 1);
        assert_eq!(Charsets::new(false, false, false, false).count(), 0);
        assert!(Charsets::ALL.any());
        assert!(!Charsets::new(false, false, false, false).any());

        let custom = Charsets::new(true, false, true, false);
        assert!(custom.lowercase && !custom.uppercase && custom.digits && !custom.symbols);
        assert_eq!(custom.count(), 2);
    }

    #[test]
    fn validate_rejects_length_out_of_range() {
        let mut policy = PasswordPolicy::default_preset();
        policy.len = 0;
        assert_eq!(
            policy.validate(),
            Err(GeneratorError::LengthOutOfRange {
                len: 0,
                min: MIN_PASSWORD_LEN,
                max: MAX_PASSWORD_LEN,
            })
        );

        policy.len = MAX_PASSWORD_LEN + 1;
        assert_eq!(
            policy.validate(),
            Err(GeneratorError::LengthOutOfRange {
                len: MAX_PASSWORD_LEN + 1,
                min: MIN_PASSWORD_LEN,
                max: MAX_PASSWORD_LEN,
            })
        );

        policy.len = MAX_PASSWORD_LEN;
        assert_eq!(policy.validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_no_charsets() {
        let mut policy = PasswordPolicy::default_preset();
        policy.charsets = Charsets::new(false, false, false, false);
        assert_eq!(policy.validate(), Err(GeneratorError::NoCharsets));

        policy.len = 1;
        policy.require_each = false;
        assert_eq!(policy.validate(), Err(GeneratorError::NoCharsets));
    }

    #[test]
    fn validate_checks_require_each_feasibility() {
        let policy = PasswordPolicy {
            len: 4,
            charsets: Charsets::ALL,
            exclude_ambiguous: false,
            require_each: true,
        };
        assert_eq!(policy.validate(), Ok(()));

        let too_short = PasswordPolicy {
            len: 3,
            ..policy.clone()
        };
        assert_eq!(
            too_short.validate(),
            Err(GeneratorError::LengthTooShortForRequiredCharsets {
                len: 3,
                required: 4,
            })
        );

        let compatible = PasswordPolicy {
            len: 2,
            charsets: Charsets::ALPHANUMERIC,
            exclude_ambiguous: false,
            require_each: true,
        };
        assert_eq!(
            compatible.validate(),
            Err(GeneratorError::LengthTooShortForRequiredCharsets {
                len: 2,
                required: 3,
            })
        );

        // Without require_each, short lengths are allowed.
        let single = PasswordPolicy {
            len: 1,
            charsets: Charsets::ALPHANUMERIC,
            exclude_ambiguous: false,
            require_each: false,
        };
        assert_eq!(single.validate(), Ok(()));
        assert_eq!(
            single,
            PasswordPolicy {
                len: 1,
                charsets: Charsets::ALPHANUMERIC,
                exclude_ambiguous: false,
                require_each: false,
            }
        );
    }

    #[test]
    fn effective_charsets_exclude_ambiguous_chars() {
        let sets = Charsets::ALL.effective_sets(true);
        assert_eq!(sets.len(), 4);
        for set in &sets {
            for ambiguous in AMBIGUOUS_CHARS.bytes() {
                assert!(
                    !set.contains(&ambiguous),
                    "ambiguous char {:?} must be excluded",
                    ambiguous as char
                );
            }
            assert!(!set.is_empty());
        }
        // digits after exclusion: 2..=9
        assert_eq!(sets[2], b"23456789".to_vec());
        // lowercase 'l' removed
        assert!(!sets[0].contains(&b'l'));
        // uppercase 'I' and 'O' removed
        assert!(!sets[1].contains(&b'I'));
        assert!(!sets[1].contains(&b'O'));

        let sets = Charsets::ALL.effective_sets(false);
        assert_eq!(sets.len(), 4);
        assert_eq!(sets[0].len(), 26);
        assert_eq!(sets[1].len(), 26);
        assert_eq!(sets[2].len(), 10);
        assert_eq!(sets[3].len(), SYMBOL_CHARS.len());
        assert!(sets[3].contains(&b'!'));
    }

    #[test]
    fn validate_accepts_digits_only_with_ambiguous_excluded() {
        let policy = PasswordPolicy {
            len: 1,
            charsets: Charsets::DIGITS_ONLY,
            exclude_ambiguous: true,
            require_each: true,
        };
        assert_eq!(policy.validate(), Ok(()));
    }

    #[test]
    fn error_messages_describe_limits_only() {
        let err = GeneratorError::LengthTooShortForRequiredCharsets {
            len: 2,
            required: 4,
        };
        let msg = err.to_string();
        assert!(msg.contains("2") && msg.contains("4"), "{msg}");
    }

    #[test]
    fn random_password_default_preset_satisfies_policy() {
        let policy = PasswordPolicy::default_preset();
        let sets = policy.charsets.effective_sets(policy.exclude_ambiguous);
        let all_allowed: Vec<u8> = sets.iter().flatten().copied().collect();
        let ambiguous = AMBIGUOUS_CHARS.as_bytes();

        for _ in 0..50 {
            let password = random_password(&policy).unwrap();
            assert_eq!(password.len(), 20);
            assert!(password.bytes().all(|b| all_allowed.contains(&b)));
            assert!(password.bytes().all(|b| !ambiguous.contains(&b)));
            assert!(
                password.bytes().any(|b| sets[0].contains(&b)),
                "needs lowercase"
            );
            assert!(
                password.bytes().any(|b| sets[1].contains(&b)),
                "needs uppercase"
            );
            assert!(
                password.bytes().any(|b| sets[2].contains(&b)),
                "needs digit"
            );
            assert!(
                password.bytes().any(|b| sets[3].contains(&b)),
                "needs symbol"
            );
        }
    }

    #[test]
    fn random_password_respects_exclude_ambiguous_flag() {
        let policy = PasswordPolicy {
            len: 512,
            charsets: Charsets::DIGITS_ONLY,
            exclude_ambiguous: true,
            require_each: false,
        };
        let password = random_password(&policy).unwrap();
        assert_eq!(password.len(), 512);
        assert!(password.bytes().all(|b| (b'2'..=b'9').contains(&b)));
        assert!(!password.contains('0') && !password.contains('1'));

        let policy = PasswordPolicy {
            exclude_ambiguous: false,
            ..policy
        };
        let password = random_password(&policy).unwrap();
        assert_eq!(password.len(), 512);
        assert!(password.bytes().all(|b| b.is_ascii_digit()));
        // With 512 digits from 0..=9, at least one of 0/1 must appear (p ≈ 1 - 0.8^512).
        assert!(password.contains('0') || password.contains('1'));
    }

    #[test]
    fn random_password_require_each_at_minimal_length() {
        let policy = PasswordPolicy {
            len: 4,
            charsets: Charsets::ALL,
            exclude_ambiguous: true,
            require_each: true,
        };
        let sets = policy.charsets.effective_sets(true);
        for _ in 0..30 {
            let password = random_password(&policy).unwrap();
            assert_eq!(password.len(), 4);
            for set in &sets {
                assert!(password.bytes().any(|b| set.contains(&b)));
            }
            assert!(password
                .bytes()
                .all(|b| !AMBIGUOUS_CHARS.as_bytes().contains(&b)));
        }
    }

    #[test]
    fn random_password_without_require_each_can_be_short() {
        let policy = PasswordPolicy {
            len: 1,
            charsets: Charsets::ALPHANUMERIC,
            exclude_ambiguous: false,
            require_each: false,
        };
        let allowed: Vec<u8> = [
            LOWERCASE_CHARS.as_bytes(),
            UPPERCASE_CHARS.as_bytes(),
            DIGIT_CHARS.as_bytes(),
        ]
        .concat();
        for _ in 0..30 {
            let password = random_password(&policy).unwrap();
            assert_eq!(password.len(), 1);
            assert!(allowed.contains(&password.as_bytes()[0]));
        }
    }

    #[test]
    fn random_password_single_charset_and_pin_like() {
        let policy = PasswordPolicy::pin_preset();
        for _ in 0..30 {
            let pin = random_password(&policy).unwrap();
            assert_eq!(pin.len(), 6);
            assert!(pin.bytes().all(|b| b.is_ascii_digit()));
        }
    }

    #[test]
    fn random_password_handles_boundary_lengths_and_is_fresh() {
        let policy = PasswordPolicy {
            len: MAX_PASSWORD_LEN,
            charsets: Charsets::ALL,
            exclude_ambiguous: true,
            require_each: true,
        };
        let long = random_password(&policy).unwrap();
        assert_eq!(long.len(), MAX_PASSWORD_LEN);

        let policy = PasswordPolicy::default_preset();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..100 {
            assert!(seen.insert(random_password(&policy).unwrap()));
        }
    }

    #[test]
    fn random_password_rejects_invalid_policy() {
        let mut policy = PasswordPolicy::default_preset();
        policy.len = 0;
        assert!(matches!(
            random_password(&policy),
            Err(GeneratorError::LengthOutOfRange { len: 0, .. })
        ));

        policy.len = 20;
        policy.charsets = Charsets::new(false, false, false, false);
        assert_eq!(random_password(&policy), Err(GeneratorError::NoCharsets));

        policy.charsets = Charsets::ALL;
        policy.len = 2;
        policy.require_each = true;
        assert_eq!(
            random_password(&policy),
            Err(GeneratorError::LengthTooShortForRequiredCharsets {
                len: 2,
                required: 4,
            })
        );
    }

    #[test]
    fn passphrase_formats_words_and_separator() {
        let words = eff_large_words();
        let pw = passphrase(4, ".", false, false).unwrap();
        let parts: Vec<&str> = pw.split('.').collect();
        assert_eq!(parts.len(), 4);
        for part in parts {
            assert!(words.contains(&part), "unexpected word {part:?}");
            assert_eq!(part, part.to_lowercase());
        }
        assert!(!pw.ends_with('.'));
        assert!(!pw.starts_with('.'));

        // Space separator works even for hyphenated words.
        let pw = passphrase(6, " ", false, false).unwrap();
        let parts: Vec<&str> = pw.split(' ').collect();
        assert_eq!(parts.len(), 6);
        assert!(parts.iter().all(|p| words.contains(p)));
    }

    #[test]
    fn passphrase_capitalize_and_add_number() {
        let words = eff_large_words();
        let pw = passphrase(5, ".", true, false).unwrap();
        let parts: Vec<&str> = pw.split('.').collect();
        assert_eq!(parts.len(), 5);
        for part in parts {
            let first = part.chars().next().unwrap();
            assert!(first.is_ascii_uppercase(), "not capitalized: {part:?}");
            let lower = part.to_lowercase();
            assert!(words.contains(&lower.as_str()), "unknown word {part:?}");
        }

        let pw = passphrase(4, ".", false, true).unwrap();
        let last = pw.chars().last().unwrap();
        assert!(last.is_ascii_digit(), "number not appended: {pw:?}");
        let without_digit = &pw[..pw.len() - 1];
        let parts: Vec<&str> = without_digit.split('.').collect();
        assert_eq!(parts.len(), 4);
        assert!(parts.iter().all(|p| words.contains(p)));

        let pw = passphrase(2, "-", true, true).unwrap();
        let last = pw.chars().last().unwrap();
        assert!(last.is_ascii_digit());
        // Words may contain '-', so just verify the prefix before the appended digit:
        let prefix = &pw[..pw.len() - 1];
        assert!(prefix.chars().next().unwrap().is_ascii_uppercase());
    }

    #[test]
    fn passphrase_validates_count_and_separator() {
        assert_eq!(
            passphrase(0, "-", false, false),
            Err(GeneratorError::PassphraseWordCountOutOfRange {
                count: 0,
                min: MIN_PASSPHRASE_WORDS,
                max: MAX_PASSPHRASE_WORDS,
            })
        );
        assert_eq!(
            passphrase(MAX_PASSPHRASE_WORDS + 1, "-", false, false),
            Err(GeneratorError::PassphraseWordCountOutOfRange {
                count: MAX_PASSPHRASE_WORDS + 1,
                min: MIN_PASSPHRASE_WORDS,
                max: MAX_PASSPHRASE_WORDS,
            })
        );
        assert!(passphrase(MAX_PASSPHRASE_WORDS, "-", false, false).is_ok());
        assert!(passphrase(MIN_PASSPHRASE_WORDS, "-", false, false).is_ok());

        for bad in ["", "123456789", "\n", "a\tb"] {
            assert!(
                matches!(
                    passphrase(4, bad, false, false),
                    Err(GeneratorError::InvalidSeparator { .. })
                ),
                "separator {bad:?} must be rejected"
            );
        }
        assert!(passphrase(4, "::", false, false).is_ok());
        assert!(passphrase(4, "12345678", false, false).is_ok());
    }

    #[test]
    fn passphrase_is_random_and_digits_are_varied() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..100 {
            let pw = passphrase(4, "-", false, true).unwrap();
            assert!(seen.insert(pw));
        }

        let mut digits = std::collections::HashMap::new();
        for _ in 0..1_000 {
            let pw = passphrase(1, "-", false, true).unwrap();
            let digit = pw.chars().last().unwrap();
            *digits.entry(digit).or_insert(0u32) += 1;
        }
        for d in '0'..='9' {
            let count = digits.get(&d).copied().unwrap_or(0);
            assert!(count > 0, "digit {d} never generated");
            assert!(
                (50..=200).contains(&count),
                "digit {d} count {count} suspicious"
            );
        }
    }

    #[test]
    fn capitalize_word_handles_hyphenated_words() {
        assert_eq!(capitalize_word("abacus"), "Abacus");
        assert_eq!(capitalize_word("drop-down"), "Drop-down");
        assert_eq!(capitalize_word(""), "");
    }

    #[test]
    fn estimate_entropy_bits_matches_known_cases() {
        // No per-class requirement: len * log2(alphabet size).
        let policy = PasswordPolicy {
            len: 10,
            charsets: Charsets::ALL,
            exclude_ambiguous: false,
            require_each: false,
        };
        let expected = 10.0 * 90f64.log2();
        let got = estimate_entropy_bits(&policy);
        assert!(
            (got - expected).abs() < 1e-9,
            "got {got}, expected {expected}"
        );

        // Single charset: requirement adds no information.
        let policy = PasswordPolicy {
            len: 4,
            charsets: Charsets::DIGITS_ONLY,
            exclude_ambiguous: true,
            require_each: true,
        };
        assert!((estimate_entropy_bits(&policy) - 12.0).abs() < 1e-9);

        // Two sets, len 2, require both: valid strings count = 36^2 - 10^2 - 26^2 = 520.
        let policy = PasswordPolicy {
            len: 2,
            charsets: Charsets::new(true, false, true, false),
            exclude_ambiguous: false,
            require_each: true,
        };
        let expected = 520f64.log2();
        let got = estimate_entropy_bits(&policy);
        assert!(
            (got - expected).abs() < 1e-9,
            "got {got}, expected {expected}"
        );

        // Four sets, len 4, require all: 4! * 26 * 26 * 10 * 28 valid strings.
        let policy = PasswordPolicy {
            len: 4,
            charsets: Charsets::ALL,
            exclude_ambiguous: false,
            require_each: true,
        };
        let valid: f64 = 24.0 * 26.0 * 26.0 * 10.0 * 28.0;
        let expected = valid.log2();
        let got = estimate_entropy_bits(&policy);
        assert!(
            (got - expected).abs() < 1e-9,
            "got {got}, expected {expected}"
        );

        // Default preset (20 chars, require all, ambiguous excluded).
        let got = estimate_entropy_bits(&PasswordPolicy::default_preset());
        assert!(
            (got - 127.968_648_485_142_24).abs() < 1e-6,
            "default preset entropy {got}"
        );
    }

    #[test]
    fn estimate_entropy_bits_invalid_policies_and_relations() {
        let invalid_no_sets = PasswordPolicy {
            len: 10,
            charsets: Charsets::new(false, false, false, false),
            exclude_ambiguous: false,
            require_each: false,
        };
        assert_eq!(estimate_entropy_bits(&invalid_no_sets), 0.0);

        let invalid_len = PasswordPolicy {
            len: 0,
            charsets: Charsets::ALL,
            exclude_ambiguous: false,
            require_each: false,
        };
        assert_eq!(estimate_entropy_bits(&invalid_len), 0.0);

        let invalid_require = PasswordPolicy {
            len: 2,
            charsets: Charsets::ALL,
            exclude_ambiguous: false,
            require_each: true,
        };
        assert_eq!(estimate_entropy_bits(&invalid_require), 0.0);

        // require_each cannot increase entropy; longer passwords increase it;
        // excluding ambiguous chars cannot increase entropy.
        let base = PasswordPolicy {
            len: 12,
            charsets: Charsets::ALL,
            exclude_ambiguous: false,
            require_each: false,
        };
        let constrained = PasswordPolicy {
            require_each: true,
            ..base.clone()
        };
        let longer = PasswordPolicy {
            len: 16,
            ..base.clone()
        };
        let excluded = PasswordPolicy {
            exclude_ambiguous: true,
            ..base.clone()
        };
        assert!(estimate_entropy_bits(&constrained) <= estimate_entropy_bits(&base));
        assert!(estimate_entropy_bits(&longer) > estimate_entropy_bits(&base));
        assert!(estimate_entropy_bits(&excluded) < estimate_entropy_bits(&base));
        // Constraint at long length is still close to the unconstrained bound.
        assert!(estimate_entropy_bits(&constrained) > 0.9 * estimate_entropy_bits(&base));
    }

    #[test]
    fn estimate_passphrase_entropy_bits_values() {
        assert_eq!(estimate_passphrase_entropy_bits(0, false), 0.0);
        let four = estimate_passphrase_entropy_bits(4, false);
        let expected = 4.0 * 7776f64.log2();
        assert!((four - expected).abs() < 1e-9, "four={four}");
        let four_number = estimate_passphrase_entropy_bits(4, true);
        assert!((four_number - (expected + 10f64.log2())).abs() < 1e-9);
        assert!(estimate_passphrase_entropy_bits(6, false) > four);
        assert!(four_number > four);
    }

    #[test]
    fn pin_generates_digits_and_validates_length_bounds() {
        for len in [MIN_PIN_LEN, 6, 8, MAX_PIN_LEN] {
            let p = pin(len).unwrap();
            assert_eq!(p.len(), len);
            assert!(p.bytes().all(|b| b.is_ascii_digit()));
        }
        assert_eq!(
            pin(0),
            Err(GeneratorError::PinLengthOutOfRange {
                len: 0,
                min: MIN_PIN_LEN,
                max: MAX_PIN_LEN,
            })
        );
        assert_eq!(
            pin(MIN_PIN_LEN - 1),
            Err(GeneratorError::PinLengthOutOfRange {
                len: MIN_PIN_LEN - 1,
                min: MIN_PIN_LEN,
                max: MAX_PIN_LEN,
            })
        );
        assert_eq!(
            pin(MAX_PIN_LEN + 1),
            Err(GeneratorError::PinLengthOutOfRange {
                len: MAX_PIN_LEN + 1,
                min: MIN_PIN_LEN,
                max: MAX_PIN_LEN,
            })
        );
    }

    #[test]
    fn pin_keeps_zero_and_one_and_is_varied() {
        let mut seen_0 = false;
        let mut seen_1 = false;
        let mut outputs = std::collections::HashSet::new();
        for _ in 0..500 {
            let p = pin(6).unwrap();
            assert_eq!(p.len(), 6);
            for b in p.bytes() {
                assert!(b.is_ascii_digit());
                if b == b'0' {
                    seen_0 = true;
                }
                if b == b'1' {
                    seen_1 = true;
                }
            }
            outputs.insert(p);
        }
        assert!(seen_0, "digit 0 must not be excluded by PIN mode");
        assert!(seen_1, "digit 1 must not be excluded by PIN mode");
        assert!(outputs.len() > 400, "PIN generation not varied enough");
    }

    #[test]
    fn pin_policy_overrides_password_toggles() {
        let policy = PasswordPolicy::pin_policy(8);
        assert_eq!(policy.len, 8);
        assert_eq!(policy.charsets, Charsets::DIGITS_ONLY);
        assert!(!policy.exclude_ambiguous);
        assert!(!policy.require_each);
        assert_eq!(policy.validate(), Ok(()));
        assert_eq!(
            PasswordPolicy::pin_preset(),
            PasswordPolicy::pin_policy(PIN_LENGTH)
        );

        // Even if a PIN policy would be combined with exclusion/require_each by
        // a caller, digits 2..=9 remain non-empty and validation is clean.
        let combined = PasswordPolicy {
            exclude_ambiguous: true,
            require_each: true,
            ..policy.clone()
        };
        assert_eq!(combined.validate(), Ok(()));
        let p = random_password(&combined).unwrap();
        assert_eq!(p.len(), 8);
        assert!(p.bytes().all(|b| (b'2'..=b'9').contains(&b)));
    }

    #[test]
    fn generator_switch_conflicts_are_reported_not_panicked() {
        // require_each with too-short length is rejected.
        let conflict = PasswordPolicy {
            len: 3,
            charsets: Charsets::ALL,
            exclude_ambiguous: true,
            require_each: true,
        };
        assert_eq!(
            conflict.validate(),
            Err(GeneratorError::LengthTooShortForRequiredCharsets {
                len: 3,
                required: 4,
            })
        );
        assert!(random_password(&conflict).is_err());

        // require_each length exactly equal to active sets succeeds.
        let ok = PasswordPolicy {
            len: 4,
            ..conflict.clone()
        };
        assert_eq!(ok.validate(), Ok(()));
        let pw = random_password(&ok).unwrap();
        assert_eq!(pw.len(), 4);

        // No charsets is rejected regardless of require_each/exclude.
        for require_each in [false, true] {
            for exclude_ambiguous in [false, true] {
                let policy = PasswordPolicy {
                    len: 24,
                    charsets: Charsets::new(false, false, false, false),
                    exclude_ambiguous,
                    require_each,
                };
                assert_eq!(policy.validate(), Err(GeneratorError::NoCharsets));
            }
        }
    }
}

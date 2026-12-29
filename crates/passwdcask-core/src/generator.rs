//! Password and passphrase generator policies (E4).
//!
//! T4.1a implements [`PasswordPolicy`], [`Charsets`] and the three built-in
//! presets. Random generation itself arrives in T4.1b.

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

    /// PIN preset: 6 digits, digits only, keeps `0`/`1` (no ambiguous filtering),
    /// no per-class requirement.
    pub fn pin_preset() -> Self {
        Self {
            len: PIN_LENGTH,
            charsets: Charsets::DIGITS_ONLY,
            exclude_ambiguous: false,
            require_each: false,
        }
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

/// Errors produced by password policy validation and generation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GeneratorError {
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
}

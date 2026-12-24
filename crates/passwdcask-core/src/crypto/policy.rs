//! Master password strength policy (T1.6).
//!
//! Deliberately simple and offline: length, character classes, repetition and a
//! small embedded common-password blacklist. Not a replacement for zxcvbn.

use std::fmt;

/// Hard minimum length for a master password.
pub const MIN_PASSWORD_LEN: usize = 12;
/// Recommended length (score bonus saturates beyond this).
pub const RECOMMENDED_PASSWORD_LEN: usize = 16;

/// Embedded blacklist of very common passwords / variants (lowercased).
const COMMON_PASSWORDS: &[&str] = &[
    "password",
    "password1",
    "password123",
    "passw0rd",
    "passwd",
    "passwdcask",
    "passcask",
    "123456",
    "1234567",
    "12345678",
    "123456789",
    "1234567890",
    "12345",
    "1234",
    "111111",
    "000000",
    "00000000",
    "121212",
    "123123",
    "654321",
    "666666",
    "7777777",
    "888888",
    "999999",
    "1q2w3e4r",
    "1q2w3e4r5t",
    "1qaz2wsx",
    "qwerty",
    "qwertyuiop",
    "qwerty123",
    "qwerty1",
    "asdfghjkl",
    "zxcvbnm",
    "qazwsx",
    "iloveyou",
    "admin",
    "administrator",
    "root",
    "toor",
    "letmein",
    "welcome",
    "welcome1",
    "monkey",
    "dragon",
    "sunshine",
    "princess",
    "football",
    "baseball",
    "shadow",
    "master",
    "superman",
    "batman",
    "trustno1",
    "secret",
    "abc123",
    "abcd1234",
    "a123456",
    "aa123456",
    "11111111",
    "123qwe",
    "1qazxsw2",
    "zaq12wsx",
    "q1w2e3r4",
    "pass",
    "guest",
    "login",
    "starwars",
    "whatever",
    "freedom",
    "hello",
    "changeme",
    "changeme123",
    "default",
    "test",
    "test123",
    "temp",
    "temp123",
    "michael",
    "jennifer",
    "jordan",
    "hunter",
    "buster",
    "soccer",
    "hockey",
    "killer",
    "george",
    "charlie",
    "andrew",
    "michelle",
    "love",
    "lovely",
    "loveme",
    "angel",
    "flower",
    "pepper",
    "cookie",
    "cheese",
    "orange",
    "banana",
    "apple",
    "computer",
    "internet",
    "security",
    "system",
    "manager",
    "vault",
    "cask",
    "encryption",
    "vpn",
    "wifi",
    "home",
    "work",
    "money",
    "bank",
    "qwertyuiop123",
    "asdf1234",
    "asdfgh",
    "zxcvbn",
    "123321",
    "112233",
    "159753",
    "147258369",
    "258456",
    "789456",
    "6543210",
    "111222",
    "777777",
    "12121212",
    "88888888",
    "66666666",
    "pass1234",
    "pass123",
    "p@ssw0rd",
    "p@ssword",
    "p@ssword1",
    "pa$$word",
    "iloveu",
    "mother",
    "father",
    "baby",
    "sweet",
    "sweetheart",
    "friend",
    "fuckyou",
    "fuckme",
    "asshole",
    "bitch",
    "hello123",
    "welcome123",
    "admin123",
    "root123",
    "user",
    "user123",
    "demo",
    "demo123",
    "sample",
    "example",
    "google",
    "facebook",
    "linkedin",
    "github",
    "gitlab",
    "nexus",
    "oracle",
    "matrix",
    "neo",
];

/// Coarse strength bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strength {
    /// Fails policy (too weak to be accepted).
    Weak,
    /// Acceptable but improvable.
    Fair,
    /// Recommended.
    Strong,
}

/// Result of assessing a password. Never contains the password itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordAssessment {
    /// Coarse bucket.
    pub strength: Strength,
    /// 0–100 score.
    pub score: u8,
    /// Human-readable warnings (static strings, no secrets).
    pub warnings: Vec<&'static str>,
}

/// Reasons a master password is rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    /// Shorter than [`MIN_PASSWORD_LEN`].
    #[error("master password must be at least {min} characters")]
    TooShort {
        /// Required minimum length.
        min: usize,
    },
    /// Present in the embedded common-password blacklist (or a trivial variant).
    #[error("master password is too common")]
    TooCommon,
    /// Assessment score below the acceptance threshold.
    #[error("master password is too weak (score {score}/100)")]
    TooWeak {
        /// Computed score.
        score: u8,
    },
}

/// Assess password strength without rejecting it.
pub fn assess_password(password: &str) -> PasswordAssessment {
    let lowercase = password.to_lowercase();
    let trimmed: String = lowercase
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let len = password.chars().count();
    let mut warnings: Vec<&'static str> = Vec::new();

    let is_common = COMMON_PASSWORDS.contains(&lowercase.as_str())
        || COMMON_PASSWORDS.contains(&trimmed.as_str())
        || COMMON_PASSWORDS
            .iter()
            .any(|c| c.len() >= 6 && lowercase.contains(c))
        || looks_like_common_variant(&lowercase);

    if is_common {
        warnings.push("this password (or a variant) is in the common-password blacklist");
    }
    if len < MIN_PASSWORD_LEN {
        warnings.push("shorter than the 12-character minimum");
    } else if len < RECOMMENDED_PASSWORD_LEN {
        warnings.push("shorter than the recommended 16 characters");
    }

    let classes = count_classes(password);
    if classes <= 1 && password.chars().any(|c| c.is_alphabetic()) {
        warnings.push("uses only one character class");
    }
    if has_run(password, 3) {
        warnings.push("contains a repeated run of 3+ characters");
    }
    if has_sequence(password) {
        warnings.push("contains a sequential run (e.g. abcd / 1234)");
    }

    let mut score: i32 = (len as i32 * 2).min(48);
    score += classes as i32 * 8;
    // Bonus for mixing length and classes, capped at 100.
    if len >= RECOMMENDED_PASSWORD_LEN && classes >= 3 {
        score += 12;
    }
    if is_common {
        score -= 40;
    }
    if has_run(password, 3) {
        score -= 8;
    }
    if has_sequence(password) {
        score -= 8;
    }
    let score = score.clamp(0, 100) as u8;

    let strength = if is_common || len < MIN_PASSWORD_LEN || score < 40 {
        Strength::Weak
    } else if score < 70 {
        Strength::Fair
    } else {
        Strength::Strong
    };

    PasswordAssessment {
        strength,
        score,
        warnings,
    }
}

/// Enforce the master password policy. Returns the assessment when accepted.
pub fn check_password(password: &str) -> Result<PasswordAssessment, PasswordError> {
    let len = password.chars().count();
    if len < MIN_PASSWORD_LEN {
        return Err(PasswordError::TooShort {
            min: MIN_PASSWORD_LEN,
        });
    }
    let assessment = assess_password(password);
    if assessment
        .warnings
        .iter()
        .any(|w| w.contains("common-password blacklist"))
    {
        return Err(PasswordError::TooCommon);
    }
    if assessment.strength == Strength::Weak {
        return Err(PasswordError::TooWeak {
            score: assessment.score,
        });
    }
    Ok(assessment)
}

fn count_classes(password: &str) -> usize {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut other = false;
    for c in password.chars() {
        if c.is_lowercase() {
            lower = true;
        } else if c.is_uppercase() {
            upper = true;
        } else if c.is_ascii_digit() {
            digit = true;
        } else {
            other = true;
        }
    }
    usize::from(lower) + usize::from(upper) + usize::from(digit) + usize::from(other)
}

fn has_run(password: &str, run_len: usize) -> bool {
    let chars: Vec<char> = password.to_lowercase().chars().collect();
    if chars.len() < run_len {
        return false;
    }
    chars.windows(run_len).any(|w| w.iter().all(|c| *c == w[0]))
}

fn has_sequence(password: &str) -> bool {
    let chars: Vec<char> = password.to_lowercase().chars().collect();
    if chars.len() < 4 {
        return false;
    }
    for w in chars.windows(4) {
        let all_letters = w.iter().all(|c| c.is_ascii_lowercase());
        let all_digits = w.iter().all(|c| c.is_ascii_digit());
        if all_letters || all_digits {
            let mut up = true;
            let mut down = true;
            for pair in w.windows(2) {
                let d = pair[1] as i32 - pair[0] as i32;
                if d != 1 {
                    up = false;
                }
                if d != -1 {
                    down = false;
                }
            }
            if up || down {
                return true;
            }
        }
    }
    false
}

fn looks_like_common_variant(lowercase: &str) -> bool {
    // Common leetspeak / trailing-digit variants of "password", "qwerty", "admin", etc.
    let squashed: String = lowercase
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '@' => 'a',
            '$' => 's',
            '!' => 'i',
            other => other,
        })
        .collect();
    let core: String = squashed.chars().filter(|c| c.is_alphabetic()).collect();
    let cores = [
        "password", "qwerty", "admin", "letmein", "welcome", "iloveyou", "monkey", "dragon",
        "secret", "passwd", "changeme", "iloveu",
    ];
    cores
        .iter()
        .any(|c| core == *c || (c.len() >= 6 && core.contains(c)))
        && lowercase.chars().all(|c| !c.is_whitespace())
}

impl fmt::Display for Strength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Strength::Weak => "weak",
            Strength::Fair => "fair",
            Strength::Strong => "strong",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_short_and_common() {
        assert_eq!(
            check_password("Ab3!x"),
            Err(PasswordError::TooShort {
                min: MIN_PASSWORD_LEN
            })
        );
        assert_eq!(
            check_password("password"),
            Err(PasswordError::TooShort {
                min: MIN_PASSWORD_LEN
            })
        );
        assert_eq!(
            check_password("password1234"),
            Err(PasswordError::TooCommon)
        );
        assert_eq!(
            check_password("P@ssw0rd12345"),
            Err(PasswordError::TooCommon)
        );
        assert_eq!(
            check_password("qwertyuiop12"),
            Err(PasswordError::TooCommon)
        );
        assert_eq!(
            check_password("admin1234567"),
            Err(PasswordError::TooCommon)
        );
    }

    #[test]
    fn common_password_is_weak_even_if_long() {
        let a = assess_password("password");
        assert_eq!(a.strength, Strength::Weak);
    }

    #[test]
    fn accepts_and_scores_typical_passwords() {
        let fair = check_password("correct horse battery staple").unwrap();
        assert!(fair.score >= 40);
        assert!(!fair.warnings.iter().any(|w| w.contains("class")));

        let strong = check_password("k9#Lm2$Qz7!Vt4@Xw").unwrap();
        assert_eq!(strong.strength, Strength::Strong);
        assert!(strong.score >= 70);

        let mixed = check_password("Abcdefgh12345").unwrap();
        assert!(matches!(mixed.strength, Strength::Fair | Strength::Strong));
    }

    #[test]
    fn sequence_and_run_warn() {
        let a = assess_password("aaabcdefgh1234");
        assert!(a.warnings.iter().any(|w| w.contains("repeated")));
        assert!(a.warnings.iter().any(|w| w.contains("sequential")));
    }

    #[test]
    fn unicode_passwords_supported() {
        let a = check_password("我的密码很长的1234!a").unwrap();
        assert!(a.score > 0);
    }
}

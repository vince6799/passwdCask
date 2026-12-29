//! T4.1c: property and statistical tests for the password generator.

use passwdcask_core::generator::{
    random_password, Charsets, PasswordPolicy, AMBIGUOUS_CHARS, DIGIT_CHARS, LOWERCASE_CHARS,
    SYMBOL_CHARS, UPPERCASE_CHARS,
};
use proptest::prelude::*;
use std::collections::HashMap;

fn filter_chars(set: &str, exclude_ambiguous: bool) -> Vec<u8> {
    let ambiguous = AMBIGUOUS_CHARS.as_bytes();
    set.bytes()
        .filter(|b| !exclude_ambiguous || !ambiguous.contains(b))
        .collect()
}

fn effective_sets(charsets: Charsets, exclude_ambiguous: bool) -> Vec<Vec<u8>> {
    let mut sets = Vec::new();
    if charsets.lowercase {
        sets.push(filter_chars(LOWERCASE_CHARS, exclude_ambiguous));
    }
    if charsets.uppercase {
        sets.push(filter_chars(UPPERCASE_CHARS, exclude_ambiguous));
    }
    if charsets.digits {
        sets.push(filter_chars(DIGIT_CHARS, exclude_ambiguous));
    }
    if charsets.symbols {
        sets.push(filter_chars(SYMBOL_CHARS, exclude_ambiguous));
    }
    sets
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    #[test]
    fn generator_prop_policy_and_output_invariants(
        len in 0usize..=96,
        lowercase in any::<bool>(),
        uppercase in any::<bool>(),
        digits in any::<bool>(),
        symbols in any::<bool>(),
        exclude_ambiguous in any::<bool>(),
        require_each in any::<bool>(),
    ) {
        let policy = PasswordPolicy {
            len,
            charsets: Charsets::new(lowercase, uppercase, digits, symbols),
            exclude_ambiguous,
            require_each,
        };
        let validation = policy.validate();
        let result = random_password(&policy);

        if validation.is_err() {
            prop_assert!(result.is_err(), "invalid policy must not generate");
            return Ok(());
        }

        let password = result.unwrap();
        prop_assert_eq!(password.len(), len);
        let bytes = password.as_bytes();
        let sets = effective_sets(policy.charsets, exclude_ambiguous);
        let allowed: Vec<u8> = sets.iter().flatten().copied().collect();

        prop_assert!(bytes.iter().all(|b| allowed.contains(b)),
            "unexpected character in {:?}", password);
        if exclude_ambiguous {
            let ambiguous = AMBIGUOUS_CHARS.as_bytes();
            prop_assert!(bytes.iter().all(|b| !ambiguous.contains(b)),
                "ambiguous character leaked into {:?}", password);
        }
        if require_each {
            for set in &sets {
                prop_assert!(bytes.iter().any(|b| set.contains(b)),
                    "required charset missing in {:?}", password);
            }
        }
    }
}

#[test]
fn generator_statistical_char_distribution_is_uniform() {
    // 10,000 passwords × 10 chars = 100,000 sampled characters.
    // require_each=false so every character in the union is equally likely.
    let policy = PasswordPolicy {
        len: 10,
        charsets: Charsets::ALL,
        exclude_ambiguous: false,
        require_each: false,
    };
    policy.validate().unwrap();

    let allowed: Vec<u8> = [
        LOWERCASE_CHARS.as_bytes(),
        UPPERCASE_CHARS.as_bytes(),
        DIGIT_CHARS.as_bytes(),
        SYMBOL_CHARS.as_bytes(),
    ]
    .concat();
    let alphabet_size = allowed.len();
    assert_eq!(alphabet_size, 90);

    let mut counts: HashMap<u8, u64> = HashMap::new();
    let mut total: u64 = 0;
    for _ in 0..10_000 {
        let password = random_password(&policy).unwrap();
        assert_eq!(password.len(), 10);
        for byte in password.bytes() {
            *counts.entry(byte).or_insert(0) += 1;
            total += 1;
        }
    }
    assert_eq!(total, 100_000);

    // Every allowed character must appear and no other character may appear.
    let observed_total: u64 = counts.values().sum();
    assert_eq!(observed_total, total);
    for byte in &allowed {
        let count = counts.get(byte).copied().unwrap_or(0);
        assert!(count > 0, "character {:?} never appeared", *byte as char);
        let expected = total as f64 / alphabet_size as f64; // ≈ 1111.1
        let deviation_ratio = (count as f64 - expected).abs() / expected;
        assert!(
            deviation_ratio < 0.25,
            "character {:?} count {count} deviates from expected {expected:.1}",
            *byte as char
        );
    }
    for byte in counts.keys() {
        assert!(
            allowed.contains(byte),
            "disallowed char {:?}",
            *byte as char
        );
    }

    // Pearson chi-square with 89 degrees of freedom: expected 89, std ≈ 13.3.
    // Threshold 180 is >6σ away from the mean (failure probability negligible).
    let expected = total as f64 / alphabet_size as f64;
    let chi_square: f64 = allowed
        .iter()
        .map(|byte| {
            let observed = counts.get(byte).copied().unwrap_or(0) as f64;
            let diff = observed - expected;
            diff * diff / expected
        })
        .sum();
    assert!(
        chi_square < 180.0,
        "chi-square {chi_square:.1} suggests non-uniform distribution (df=89)"
    );
}

#[test]
fn generator_statistical_require_each_and_exclusions_hold_for_presets() {
    // Default preset: 20 chars, all sets, no ambiguous chars, each set present.
    let default = PasswordPolicy::default_preset();
    let sets = effective_sets(default.charsets, default.exclude_ambiguous);
    let allowed: Vec<u8> = sets.iter().flatten().copied().collect();
    let ambiguous = AMBIGUOUS_CHARS.as_bytes();
    for _ in 0..2_000 {
        let pw = random_password(&default).unwrap();
        assert_eq!(pw.len(), 20);
        assert!(pw.bytes().all(|b| allowed.contains(&b)));
        assert!(pw.bytes().all(|b| !ambiguous.contains(&b)));
        for set in &sets {
            assert!(pw.bytes().any(|b| set.contains(&b)));
        }
    }

    // Compatible preset: letters + digits, no symbols, each set present.
    let compatible = PasswordPolicy::compatible_preset();
    let sets = effective_sets(compatible.charsets, compatible.exclude_ambiguous);
    let allowed: Vec<u8> = sets.iter().flatten().copied().collect();
    for _ in 0..1_000 {
        let pw = random_password(&compatible).unwrap();
        assert_eq!(pw.len(), 16);
        assert!(pw.bytes().all(|b| allowed.contains(&b)));
        assert!(pw.bytes().all(|b| !b.is_ascii_punctuation()));
        assert!(pw.bytes().all(|b| !ambiguous.contains(&b)));
        for set in &sets {
            assert!(pw.bytes().any(|b| set.contains(&b)));
        }
    }

    // PIN preset: 6 digits, keeps 0 and 1.
    let pin = PasswordPolicy::pin_preset();
    let mut counts: HashMap<u8, u64> = HashMap::new();
    for _ in 0..2_000 {
        let p = random_password(&pin).unwrap();
        assert_eq!(p.len(), 6);
        assert!(p.bytes().all(|b| b.is_ascii_digit()));
        for b in p.bytes() {
            *counts.entry(b).or_insert(0) += 1;
        }
    }
    for digit in b'0'..=b'9' {
        let count = counts.get(&digit).copied().unwrap_or(0);
        // Expected 1200 per digit (12,000 total); ±30% is >10σ.
        assert!(count > 0, "digit {:?} never appeared", digit as char);
        assert!(
            (840..=1560).contains(&count),
            "digit {:?} count {count} out of expected range",
            digit as char
        );
    }
}

#[test]
fn generator_statistical_short_policy_edge_cases() {
    // require_each at minimal length still respects classes and stays varied.
    let policy = PasswordPolicy {
        len: 4,
        charsets: Charsets::ALL,
        exclude_ambiguous: true,
        require_each: true,
    };
    let sets = effective_sets(policy.charsets, true);
    let allowed: Vec<u8> = sets.iter().flatten().copied().collect();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..500 {
        let pw = random_password(&policy).unwrap();
        assert_eq!(pw.len(), 4);
        assert!(pw.bytes().all(|b| allowed.contains(&b)));
        for set in &sets {
            assert!(pw.bytes().any(|b| set.contains(&b)));
        }
        seen.insert(pw);
    }
    // 94^? space is large; at least many distinct outputs expected (not constant).
    assert!(seen.len() > 100, "only {} distinct passwords", seen.len());
}

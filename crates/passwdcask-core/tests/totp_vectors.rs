//! T3.2b: RFC 4226 / RFC 6238 known-answer vectors and truncation checks.

use passwdcask_core::totp::{
    hotp_code, parse_otpauth_uri, TotpAlgorithm, TotpConfig, DEFAULT_PERIOD,
};

const SECRET_SHA1: &[u8] = b"12345678901234567890";
const SECRET_SHA256: &[u8] = b"12345678901234567890123456789012";
const SECRET_SHA512: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

const B32_SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const B32_SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====";
const B32_SHA512: &str =
    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=";

#[test]
fn totp_rfc4226_hotp_vectors() {
    // RFC 4226 Appendix D: 6-digit HOTP values for counters 0..=9.
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    for (counter, want) in expected.iter().enumerate() {
        let got = hotp_code(SECRET_SHA1, counter as u64, 6, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(&got, want, "HOTP counter {counter}");
    }
}

#[test]
fn totp_rfc6238_appendix_b_vectors() {
    // RFC 6238 Appendix B: TOTP values (8 digits, period 30) for SHA1/SHA256/SHA512.
    let cfg1 = TotpConfig::new(SECRET_SHA1.to_vec(), 8, 30, TotpAlgorithm::Sha1).unwrap();
    let cfg256 = TotpConfig::new(SECRET_SHA256.to_vec(), 8, 30, TotpAlgorithm::Sha256).unwrap();
    let cfg512 = TotpConfig::new(SECRET_SHA512.to_vec(), 8, 30, TotpAlgorithm::Sha512).unwrap();

    let vectors: [(u64, &str, &str, &str); 6] = [
        (59, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ];

    for (time, want1, want256, want512) in vectors {
        let got1 = cfg1.totp_code(time);
        let got256 = cfg256.totp_code(time);
        let got512 = cfg512.totp_code(time);
        assert_eq!(got1, want1, "SHA1 T={time}");
        assert_eq!(got256, want256, "SHA256 T={time}");
        assert_eq!(got512, want512, "SHA512 T={time}");
        for code in [&got1, &got256, &got512] {
            assert_eq!(code.len(), 8, "8-digit code must be zero-padded");
            assert!(code.bytes().all(|b| b.is_ascii_digit()));
        }
    }
}

#[test]
fn totp_truncation_modulo_10_pow_digits() {
    let cfg8 = TotpConfig::new(SECRET_SHA1.to_vec(), 8, 30, TotpAlgorithm::Sha1).unwrap();
    let cfg6 = TotpConfig::new(SECRET_SHA1.to_vec(), 6, 30, TotpAlgorithm::Sha1).unwrap();

    let times = [
        0u64,
        59,
        1_111_111_109,
        1_111_111_111,
        1_234_567_890,
        2_000_000_000,
        20_000_000_000,
    ];
    for t in times {
        let code8 = cfg8.totp_code(t);
        let code6 = cfg6.totp_code(t);
        // Binary truncation uses the same 31-bit value, then modulo 10^digits.
        let full: u32 = code8.parse().unwrap();
        assert!(full < 100_000_000);
        assert_eq!(
            code6,
            format!("{:06}", full % 1_000_000),
            "6-digit code must be the 8-digit value mod 10^6 at t={t}"
        );
        assert_eq!(code6.len(), 6);
        assert!(code6.parse::<u32>().unwrap() < 1_000_000);
    }

    // Explicit known examples at T=59.
    assert_eq!(cfg8.totp_code(59), "94287082");
    assert_eq!(cfg6.totp_code(59), "287082");
    // Leading zero is preserved at T=1111111109.
    assert_eq!(cfg8.totp_code(1_111_111_109), "07081804");
    assert_eq!(cfg6.totp_code(1_111_111_109), "081804");
}

#[test]
fn totp_uri_parsed_vectors_round_trip_through_base32() {
    let cfg1 = parse_otpauth_uri(&format!(
        "otpauth://totp/RFC:SHA1?secret={B32_SHA1}&digits=8&period=30&algorithm=SHA1"
    ))
    .unwrap();
    let cfg256 = parse_otpauth_uri(&format!(
        "otpauth://totp/RFC:SHA256?secret={B32_SHA256}&digits=8&algorithm=SHA256"
    ))
    .unwrap();
    let cfg512 = parse_otpauth_uri(&format!(
        "otpauth://totp/RFC:SHA512?secret={B32_SHA512}&digits=8&algorithm=SHA512"
    ))
    .unwrap();

    assert_eq!(cfg1.config.secret(), SECRET_SHA1);
    assert_eq!(cfg256.config.secret(), SECRET_SHA256);
    assert_eq!(cfg512.config.secret(), SECRET_SHA512);

    assert_eq!(cfg1.config.totp_code(59), "94287082");
    assert_eq!(cfg256.config.totp_code(59), "46119246");
    assert_eq!(cfg512.config.totp_code(59), "90693936");
    assert_eq!(cfg1.config.period(), DEFAULT_PERIOD);

    // Unpadded/lowercase Base32 variants decode to the same secret.
    let unpadded_sha256 = B32_SHA256.trim_end_matches('=').to_lowercase();
    let parsed = parse_otpauth_uri(&format!(
        "otpauth://totp/alice?secret={unpadded_sha256}&algorithm=sha256&digits=8"
    ))
    .unwrap();
    assert_eq!(parsed.config.secret(), SECRET_SHA256);
    assert_eq!(parsed.config.totp_code(59), "46119246");
}

#[test]
fn totp_period_60_and_algorithm_dispatch() {
    let cfg60 = TotpConfig::new(SECRET_SHA1.to_vec(), 8, 60, TotpAlgorithm::Sha1).unwrap();
    // T=59 is still counter 0 for period 60; T=60 moves to counter 1.
    assert_eq!(cfg60.totp_code(59), "84755224");
    assert_eq!(cfg60.totp_code(60), "94287082");
    assert_eq!(
        cfg60.totp_code(59),
        hotp_code(SECRET_SHA1, 0, 8, TotpAlgorithm::Sha1).unwrap()
    );
    assert_eq!(
        cfg60.totp_code(60),
        hotp_code(SECRET_SHA1, 1, 8, TotpAlgorithm::Sha1).unwrap()
    );

    // All three algorithms dispatch correctly at T=59 (6-digit variants computed
    // independently with Python hmac/hashlib during vector preparation).
    assert_eq!(
        hotp_code(SECRET_SHA1, 1, 6, TotpAlgorithm::Sha1).unwrap(),
        "287082"
    );
    assert_eq!(
        hotp_code(SECRET_SHA256, 1, 6, TotpAlgorithm::Sha256).unwrap(),
        "119246"
    );
    assert_eq!(
        hotp_code(SECRET_SHA512, 1, 6, TotpAlgorithm::Sha512).unwrap(),
        "693936"
    );
    assert_ne!(
        hotp_code(SECRET_SHA1, 1, 6, TotpAlgorithm::Sha1).unwrap(),
        hotp_code(SECRET_SHA1, 1, 6, TotpAlgorithm::Sha256).unwrap()
    );
    assert_ne!(
        hotp_code(SECRET_SHA1, 1, 6, TotpAlgorithm::Sha256).unwrap(),
        hotp_code(SECRET_SHA1, 1, 6, TotpAlgorithm::Sha512).unwrap()
    );
}

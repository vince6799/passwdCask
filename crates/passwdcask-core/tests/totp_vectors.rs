//! T3.2b: RFC 4226 / RFC 6238 known-answer vectors and truncation checks.

use passwdcask_core::totp::{
    from_field_value, hotp_code, parse_otpauth_uri, TotpAlgorithm, TotpConfig, TotpError,
    DEFAULT_PERIOD,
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

#[test]
fn totp_period_boundary_code_switches_exactly_at_boundary() {
    let cfg = TotpConfig::new(SECRET_SHA1.to_vec(), 6, 30, TotpAlgorithm::Sha1).unwrap();
    for k in [1u64, 2, 10, 1000] {
        let boundary = k * 30;
        let before = cfg.totp_code(boundary - 1);
        let at = cfg.totp_code(boundary);
        let after = cfg.totp_code(boundary + 1);
        assert_eq!(
            before,
            hotp_code(SECRET_SHA1, k - 1, 6, TotpAlgorithm::Sha1).unwrap(),
            "counter {} before boundary {boundary}",
            k - 1
        );
        assert_eq!(
            at,
            hotp_code(SECRET_SHA1, k, 6, TotpAlgorithm::Sha1).unwrap(),
            "counter {k} at boundary {boundary}"
        );
        assert_eq!(after, at, "code must stay stable after boundary {boundary}");
    }

    // Known SHA1 counter-0 -> counter-1 boundary at t=30 (period 30, 6 digits).
    assert_eq!(cfg.totp_code(29), "755224");
    assert_eq!(cfg.totp_code(30), "287082");
    assert_eq!(cfg.totp_code(31), "287082");
    assert_ne!(cfg.totp_code(29), cfg.totp_code(30));

    // Period 60 boundary at t=60 (8 digits).
    let cfg60 = TotpConfig::new(SECRET_SHA1.to_vec(), 8, 60, TotpAlgorithm::Sha1).unwrap();
    assert_eq!(cfg60.totp_code(59), "84755224");
    assert_eq!(cfg60.totp_code(60), "94287082");
    assert_eq!(cfg60.totp_code(119), "94287082");
    assert_eq!(
        cfg60.totp_code(120),
        hotp_code(SECRET_SHA1, 2, 8, TotpAlgorithm::Sha1).unwrap()
    );
}

#[test]
fn totp_remaining_countdown_and_bounds() {
    for (period, digits) in [(30u64, 6u8), (60u64, 8u8)] {
        let cfg =
            TotpConfig::new(SECRET_SHA1.to_vec(), digits, period, TotpAlgorithm::Sha1).unwrap();
        for t in 0..=(period * 3 + 5) {
            let view = cfg.totp_view(t);
            assert_eq!(view.period, period, "t={t}");
            assert_eq!(view.code, cfg.totp_code(t), "t={t}");
            assert!(
                (1..=period).contains(&view.remaining),
                "remaining {} out of 1..={period} at t={t}",
                view.remaining
            );
            assert_eq!(view.remaining, period - (t % period), "t={t}");
            assert_eq!((t % period) + view.remaining, period, "t={t}");
        }

        let before = cfg.totp_view(period - 1);
        assert_eq!(before.remaining, 1, "period={period}");
        let boundary = cfg.totp_view(period);
        assert_eq!(boundary.remaining, period, "period={period}");
        assert_ne!(before.code, boundary.code, "period={period}");
        let after = cfg.totp_view(period + 1);
        assert_eq!(after.remaining, period - 1, "period={period}");
        assert_eq!(after.code, boundary.code, "period={period}");
    }
}

#[test]
fn totp_invalid_input_error_cases() {
    let errors: [TotpError; 8] = [
        from_field_value("").unwrap_err(),
        from_field_value("https://example.invalid/x?secret=JBSWY3DPEHPK3PXP").unwrap_err(),
        from_field_value("secret=").unwrap_err(),
        parse_otpauth_uri("otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP").unwrap_err(),
        parse_otpauth_uri("otpauth://totp/alice?secret=!!!").unwrap_err(),
        parse_otpauth_uri("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=7").unwrap_err(),
        parse_otpauth_uri("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&period=0").unwrap_err(),
        parse_otpauth_uri("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5")
            .unwrap_err(),
    ];
    let checks: [fn(&TotpError) -> bool; 8] = [
        |e| matches!(e, TotpError::InvalidParameter(_)),
        |e| matches!(e, TotpError::InvalidUri(_)),
        |e| matches!(e, TotpError::InvalidSecret(_)),
        |e| matches!(e, TotpError::InvalidUri(_)),
        |e| matches!(e, TotpError::InvalidBase32(_)),
        |e| matches!(e, TotpError::InvalidDigits(7)),
        |e| matches!(e, TotpError::InvalidPeriod(0)),
        |e| matches!(e, TotpError::InvalidAlgorithm(_)),
    ];
    for (err, check) in errors.iter().zip(checks) {
        assert!(check(err), "unexpected error: {err:?}");
    }

    // Duplicate parameter and malformed numeric parameters.
    assert!(matches!(
        from_field_value("secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP"),
        Err(TotpError::InvalidParameter(_))
    ));
    assert!(matches!(
        from_field_value("secret=JBSWY3DPEHPK3PXP&digits=abc"),
        Err(TotpError::InvalidParameter(_))
    ));
    assert!(matches!(
        from_field_value("secret=JBSWY3DPEHPK3PXP&period=-5"),
        Err(TotpError::InvalidParameter(_))
    ));

    // Error messages never echo the secret material.
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let err = from_field_value(&format!("secret={secret}&digits=7")).unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains(secret), "{msg}");
    let err = parse_otpauth_uri(&format!(
        "otpauth://totp/alice?secret={secret}&period=999999"
    ))
    .unwrap_err();
    assert!(!err.to_string().contains(secret), "{err}");
}

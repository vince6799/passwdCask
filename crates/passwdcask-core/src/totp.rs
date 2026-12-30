//! TOTP (RFC 6238) helpers: `otpauth://` URI parsing and Base32 secret decoding (E3).
//!
//! T3.1a implements URI parsing (`parse_otpauth_uri`) and tolerant RFC 4648
//! Base32 decoding. Code generation arrives in T3.2a.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::fmt;
use thiserror::Error;

/// Default TOTP code length in digits.
pub const DEFAULT_DIGITS: u8 = 6;
/// Default TOTP time period in seconds.
pub const DEFAULT_PERIOD: u64 = 30;
/// Maximum decoded TOTP secret length in bytes.
pub const MAX_SECRET_BYTES: usize = 128;
/// Minimum supported TOTP period in seconds.
pub const MIN_PERIOD: u64 = 1;
/// Maximum supported TOTP period in seconds.
pub const MAX_PERIOD: u64 = 3600;
/// Supported TOTP code lengths.
pub const SUPPORTED_DIGITS: [u8; 2] = [6, 8];

/// Supported HMAC algorithms for TOTP (RFC 6238).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TotpAlgorithm {
    /// HMAC-SHA-1 (default in RFC 6238 and `otpauth://`).
    #[default]
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl TotpAlgorithm {
    /// Canonical `otpauth://` parameter spelling (`SHA1`, `SHA256`, `SHA512`).
    pub fn as_otpauth_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    fn parse_otpauth(value: &str) -> Result<Self, TotpError> {
        match value.trim().to_ascii_uppercase().as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(TotpError::InvalidAlgorithm(value.to_string())),
        }
    }
}

/// TOTP configuration (secret bytes + code length + period + HMAC algorithm).
///
/// `Debug` redacts the secret. The secret bytes are not zeroized in this MVP
/// (see `docs/LIMITATIONS.md`).
#[derive(Clone, PartialEq, Eq)]
pub struct TotpConfig {
    secret: Vec<u8>,
    digits: u8,
    period: u64,
    algorithm: TotpAlgorithm,
}

impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &"[REDACTED]")
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl TotpConfig {
    /// Decoded secret bytes (do not log or persist outside the encrypted vault).
    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    /// Number of code digits (6 or 8).
    pub fn digits(&self) -> u8 {
        self.digits
    }

    /// Time step in seconds.
    pub fn period(&self) -> u64 {
        self.period
    }

    /// HMAC algorithm used for code generation.
    pub fn algorithm(&self) -> TotpAlgorithm {
        self.algorithm
    }

    /// Build a config from explicit parameters and validate them immediately.
    ///
    /// Validation rules (see [`Self::validate`]): secret must be non-empty and
    /// at most [`MAX_SECRET_BYTES`]; digits must be 6 or 8; period must be in
    /// [`MIN_PERIOD`]..=[`MAX_PERIOD`].
    pub fn new(
        secret: Vec<u8>,
        digits: u8,
        period: u64,
        algorithm: TotpAlgorithm,
    ) -> Result<Self, TotpError> {
        Self::from_parts(secret, digits, period, algorithm)
    }

    /// Validate secret length, digit count and period bounds.
    pub fn validate(&self) -> Result<(), TotpError> {
        validate_parts(&self.secret, self.digits, self.period)
    }

    /// Time-step counter for `now_secs` (Unix seconds): `now_secs / period`.
    pub fn counter_at(&self, now_secs: u64) -> u64 {
        now_secs / self.period
    }

    /// Compute the TOTP code for `now_secs` (Unix seconds).
    ///
    /// The config was validated at construction (digits 6/8, period >= 1), so
    /// this cannot fail. The returned code is zero-padded to `digits` length.
    pub fn totp_code(&self, now_secs: u64) -> String {
        hotp_raw(
            &self.secret,
            self.counter_at(now_secs),
            self.digits,
            self.algorithm,
        )
    }

    /// Snapshot the current code and countdown at `now_secs` (Unix seconds).
    ///
    /// `remaining` is in `1..=period` (at an exact period boundary a full new
    /// period remains).
    pub fn totp_view(&self, now_secs: u64) -> TotpView {
        let elapsed = now_secs % self.period;
        TotpView {
            code: self.totp_code(now_secs),
            remaining: self.period - elapsed,
            period: self.period,
        }
    }

    fn from_parts(
        secret: Vec<u8>,
        digits: u8,
        period: u64,
        algorithm: TotpAlgorithm,
    ) -> Result<Self, TotpError> {
        validate_parts(&secret, digits, period)?;
        Ok(Self {
            secret,
            digits,
            period,
            algorithm,
        })
    }
}

/// Parsed `otpauth://totp/...` URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpauthUri {
    /// Issuer/service name. The query `issuer` parameter takes precedence over
    /// the label prefix (`Issuer:account`).
    pub issuer: Option<String>,
    /// Account name (the part after `:` in the label, or the whole label).
    pub account: String,
    /// Parsed TOTP parameters.
    pub config: TotpConfig,
}

/// Snapshot of a TOTP code and countdown at a given time.
///
/// `Debug` redacts `code` because a TOTP code is a short-lived credential.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpView {
    /// Zero-padded current code (`digits` characters).
    pub code: String,
    /// Seconds remaining until the code rolls over (`1..=period`).
    pub remaining: u64,
    /// Period in seconds.
    pub period: u64,
}

impl fmt::Debug for TotpView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpView")
            .field("code", &"[REDACTED]")
            .field("remaining", &self.remaining)
            .field("period", &self.period)
            .finish()
    }
}

/// Errors from TOTP URI parsing, Base32 decoding and config validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TotpError {
    /// The URI scheme, host, label or required parameter is structurally invalid.
    #[error("invalid otpauth URI: {0}")]
    InvalidUri(String),
    /// The Base32 secret contains invalid characters/length/padding bits.
    #[error("invalid Base32 secret: {0}")]
    InvalidBase32(String),
    /// A TOTP query parameter is malformed or duplicated.
    #[error("invalid TOTP parameter: {0}")]
    InvalidParameter(String),
    /// The decoded secret is empty or longer than [`MAX_SECRET_BYTES`].
    #[error("invalid TOTP secret: {0}")]
    InvalidSecret(String),
    /// The digit count is not 6 or 8.
    #[error("unsupported TOTP digits: {0} (supported: 6, 8)")]
    InvalidDigits(u8),
    /// The period is outside [`MIN_PERIOD`]..=[`MAX_PERIOD`].
    #[error("unsupported TOTP period: {0} seconds")]
    InvalidPeriod(u64),
    /// The HMAC algorithm is not SHA1, SHA256 or SHA512.
    #[error("unsupported TOTP algorithm: {0}")]
    InvalidAlgorithm(String),
}

fn validate_secret(secret: &[u8]) -> Result<(), TotpError> {
    if secret.is_empty() {
        return Err(TotpError::InvalidSecret("secret is empty".into()));
    }
    if secret.len() > MAX_SECRET_BYTES {
        return Err(TotpError::InvalidSecret(format!(
            "secret is {} bytes, max {MAX_SECRET_BYTES}",
            secret.len()
        )));
    }
    Ok(())
}

fn validate_digits(digits: u8) -> Result<(), TotpError> {
    if !SUPPORTED_DIGITS.contains(&digits) {
        return Err(TotpError::InvalidDigits(digits));
    }
    Ok(())
}

fn validate_period(period: u64) -> Result<(), TotpError> {
    if !(MIN_PERIOD..=MAX_PERIOD).contains(&period) {
        return Err(TotpError::InvalidPeriod(period));
    }
    Ok(())
}

fn validate_parts(secret: &[u8], digits: u8, period: u64) -> Result<(), TotpError> {
    validate_secret(secret)?;
    validate_digits(digits)?;
    validate_period(period)?;
    Ok(())
}

/// Compute an HOTP code (RFC 4226) for `counter` using HMAC-SHA1/256/512.
///
/// Returns the zero-padded decimal code (`digits` must be 6 or 8). The secret
/// must be non-empty and at most [`MAX_SECRET_BYTES`].
pub fn hotp_code(
    secret: &[u8],
    counter: u64,
    digits: u8,
    algorithm: TotpAlgorithm,
) -> Result<String, TotpError> {
    validate_secret(secret)?;
    validate_digits(digits)?;
    Ok(hotp_raw(secret, counter, digits, algorithm))
}

fn hotp_raw(secret: &[u8], counter: u64, digits: u8, algorithm: TotpAlgorithm) -> String {
    let counter_bytes = counter.to_be_bytes();
    let mac: Vec<u8> = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut h =
                Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts keys of any length");
            h.update(&counter_bytes);
            h.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut h =
                Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts keys of any length");
            h.update(&counter_bytes);
            h.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut h =
                Hmac::<Sha512>::new_from_slice(secret).expect("HMAC accepts keys of any length");
            h.update(&counter_bytes);
            h.finalize().into_bytes().to_vec()
        }
    };
    dynamic_truncate(&mac, digits)
}

fn dynamic_truncate(mac: &[u8], digits: u8) -> String {
    debug_assert!(mac.len() >= 20, "HMAC output is at least 20 bytes");
    debug_assert!(digits == 6 || digits == 8, "digits validated by caller");
    let offset = usize::from(mac[mac.len() - 1] & 0x0f);
    let binary = u32::from_be_bytes([
        mac[offset],
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]) & 0x7fff_ffff;
    let modulus = 10u32.pow(u32::from(digits));
    let code = binary % modulus;
    format!("{:0width$}", code, width = usize::from(digits))
}

/// Decode an RFC 4648 Base32 string into raw bytes.
///
/// Tolerates missing `=` padding, lowercase letters, and whitespace (spaces,
/// tabs, newlines). Rejects non-alphabet characters, `=` not at the end,
/// invalid data lengths (length mod 8 in 1, 3 or 6), and non-zero trailing
/// padding bits.
pub fn base32_decode(input: &str) -> Result<Vec<u8>, TotpError> {
    let mut data: Vec<u8> = Vec::new();
    let mut seen_padding = false;
    for (index, ch) in input.chars().enumerate() {
        if ch.is_whitespace() {
            continue;
        }
        if ch == '=' {
            seen_padding = true;
            continue;
        }
        if seen_padding {
            return Err(TotpError::InvalidBase32(format!(
                "data character at index {index} after padding"
            )));
        }
        let value = match ch.to_ascii_uppercase() {
            'A'..='Z' => ch.to_ascii_uppercase() as u8 - b'A',
            '2'..='7' => 26 + (ch as u8 - b'2'),
            _ => {
                return Err(TotpError::InvalidBase32(format!(
                    "invalid character at index {index}"
                )))
            }
        };
        data.push(value);
    }

    match data.len() % 8 {
        1 | 3 | 6 => {
            return Err(TotpError::InvalidBase32(format!(
                "invalid Base32 length {}",
                data.len()
            )))
        }
        _ => {}
    }

    let mut out = Vec::with_capacity(data.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for value in data {
        acc = (acc << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
            if bits == 0 {
                acc = 0;
            } else {
                acc &= (1u32 << bits) - 1;
            }
        }
    }
    if acc != 0 {
        return Err(TotpError::InvalidBase32(
            "non-zero trailing padding bits".into(),
        ));
    }
    Ok(out)
}

/// Parse an `otpauth://totp/...` URI.
///
/// Required parameter: `secret` (Base32). Optional: `issuer`, `digits` (6/8,
/// default 6), `period` (default 30), `algorithm` (`SHA1`/`SHA256`/`SHA512`,
/// default `SHA1`). Unknown query parameters are ignored for compatibility;
/// duplicate known parameters are rejected. Percent-encoding is decoded in the
/// label and query values (`+` means space in query values).
pub fn parse_otpauth_uri(input: &str) -> Result<OtpauthUri, TotpError> {
    let s = input.trim();
    let rest = strip_prefix_ignore_ascii_case(s, "otpauth://")
        .ok_or_else(|| TotpError::InvalidUri("expected otpauth:// scheme".into()))?;

    let (before_query, query) = match rest.split_once('?') {
        Some((before, query)) => (before, Some(query)),
        None => (rest, None),
    };
    let (host, label_raw) = match before_query.split_once('/') {
        Some((host, label)) => (host, label),
        None => (before_query, ""),
    };
    if !host.eq_ignore_ascii_case("totp") {
        return Err(TotpError::InvalidUri(format!(
            "unsupported type {host:?}; expected totp"
        )));
    }
    if label_raw.is_empty() {
        return Err(TotpError::InvalidUri("missing label".into()));
    }
    let label_decoded = percent_decode(label_raw, false)
        .map_err(|e| TotpError::InvalidUri(format!("invalid label encoding: {e}")))?;
    let label = label_decoded.trim();
    if label.is_empty() {
        return Err(TotpError::InvalidUri("missing label".into()));
    }
    let (label_issuer, account) = match label.split_once(':') {
        Some((issuer, account)) => (
            Some(issuer.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            account.trim().to_string(),
        ),
        None => (None, label.to_string()),
    };
    if account.is_empty() {
        return Err(TotpError::InvalidUri("missing account in label".into()));
    }

    let params = match query {
        Some(query) => parse_query_params(query)?,
        None => {
            return Err(TotpError::InvalidUri(
                "missing required secret parameter".into(),
            ))
        }
    };
    let issuer = params.issuer.or(label_issuer);

    Ok(OtpauthUri {
        issuer,
        account,
        config: params.config,
    })
}

struct QueryParams {
    issuer: Option<String>,
    config: TotpConfig,
}

fn parse_query_params(query: &str) -> Result<QueryParams, TotpError> {
    if query.contains('#') {
        return Err(TotpError::InvalidUri("fragments are not supported".into()));
    }
    let mut secret_param: Option<String> = None;
    let mut issuer_param: Option<String> = None;
    let mut digits: Option<u8> = None;
    let mut period: Option<u64> = None;
    let mut algorithm: Option<TotpAlgorithm> = None;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key_raw, value_raw) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        let key = percent_decode(key_raw, true)
            .map_err(|e| TotpError::InvalidParameter(format!("invalid key encoding: {e}")))?
            .to_ascii_lowercase();
        let value = percent_decode(value_raw, true)
            .map_err(|e| TotpError::InvalidParameter(format!("{key}: invalid encoding: {e}")))?;

        match key.as_str() {
            "secret" => {
                if secret_param.is_some() {
                    return Err(TotpError::InvalidParameter("duplicate secret".into()));
                }
                secret_param = Some(value);
            }
            "issuer" => {
                if issuer_param.is_some() {
                    return Err(TotpError::InvalidParameter("duplicate issuer".into()));
                }
                issuer_param = Some(value);
            }
            "digits" => {
                if digits.is_some() {
                    return Err(TotpError::InvalidParameter("duplicate digits".into()));
                }
                let parsed: u8 = value.trim().parse().map_err(|_| {
                    TotpError::InvalidParameter("digits is not a valid number".into())
                })?;
                digits = Some(parsed);
            }
            "period" => {
                if period.is_some() {
                    return Err(TotpError::InvalidParameter("duplicate period".into()));
                }
                let parsed: u64 = value.trim().parse().map_err(|_| {
                    TotpError::InvalidParameter("period is not a valid number".into())
                })?;
                period = Some(parsed);
            }
            "algorithm" => {
                if algorithm.is_some() {
                    return Err(TotpError::InvalidParameter("duplicate algorithm".into()));
                }
                algorithm = Some(TotpAlgorithm::parse_otpauth(&value)?);
            }
            _ => {
                // Unknown parameters are ignored for forward compatibility.
            }
        }
    }

    let secret_str = secret_param
        .ok_or_else(|| TotpError::InvalidUri("missing required secret parameter".into()))?;
    let secret = base32_decode(&secret_str)?;
    let config = TotpConfig::from_parts(
        secret,
        digits.unwrap_or(DEFAULT_DIGITS),
        period.unwrap_or(DEFAULT_PERIOD),
        algorithm.unwrap_or_default(),
    )?;
    let issuer = issuer_param
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok(QueryParams { issuer, config })
}

/// Parse a stored TOTP field value into a [`TotpConfig`].
///
/// Accepted formats:
/// - full `otpauth://totp/...` URI (parsed via [`parse_otpauth_uri`]);
/// - `key=value&...` query-style parameters (same parameters as the URI query:
///   required `secret`, optional `digits`/`period`/`algorithm`/`issuer`;
///   a leading `?` is tolerated).
///
/// Unknown parameters are ignored; duplicate known parameters are rejected.
pub fn from_field_value(value: &str) -> Result<TotpConfig, TotpError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(TotpError::InvalidParameter("empty TOTP field value".into()));
    }
    if strip_prefix_ignore_ascii_case(trimmed, "otpauth://").is_some() {
        return Ok(parse_otpauth_uri(trimmed)?.config);
    }
    let query = trimmed.strip_prefix('?').unwrap_or(trimmed);
    if query.contains("://") {
        return Err(TotpError::InvalidUri(
            "expected otpauth:// URI or key=value parameters".into(),
        ));
    }
    Ok(parse_query_params(query)?.config)
}

fn strip_prefix_ignore_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    input
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &input[prefix.len()..])
}

fn percent_decode(input: &str, plus_as_space: bool) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("truncated percent escape".into());
                }
                let hi = hex_value(bytes[i + 1])
                    .ok_or_else(|| format!("invalid percent escape at byte {i}"))?;
                let lo = hex_value(bytes[i + 2])
                    .ok_or_else(|| format!("invalid percent escape at byte {i}"))?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "percent-decoded value is not valid UTF-8".to_string())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &str = "JBSWY3DPEHPK3PXP";

    fn rfc_secret_bytes() -> Vec<u8> {
        hex::decode("48656c6c6f21deadbeef").unwrap()
    }

    #[test]
    fn base32_decode_rfc_vectors_unpadded_lowercase_and_spaces() {
        let vectors: [(&str, &[u8]); 6] = [
            ("MY======", b"f"),
            ("MZXQ====", b"fo"),
            ("MZXW6===", b"foo"),
            ("MZXW6YQ=", b"foob"),
            ("MZXW6YTB", b"fooba"),
            ("MZXW6YTBOI======", b"foobar"),
        ];
        for (encoded, expected) in vectors {
            assert_eq!(base32_decode(encoded).unwrap(), expected, "{encoded}");
            // unpadded, lowercase and whitespace-tolerant variants
            let unpadded = encoded.trim_end_matches('=');
            assert_eq!(base32_decode(unpadded).unwrap(), expected);
            assert_eq!(base32_decode(&unpadded.to_lowercase()).unwrap(), expected);
            let spaced: String = unpadded
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i.is_multiple_of(3) {
                        format!(" {c}")
                    } else {
                        c.to_string()
                    }
                })
                .collect();
            assert_eq!(base32_decode(&spaced).unwrap(), expected);
        }

        assert_eq!(base32_decode(RFC_SECRET).unwrap(), rfc_secret_bytes());
        assert_eq!(
            base32_decode(" jbsw y3dp ehpk 3pxp ").unwrap(),
            rfc_secret_bytes()
        );
        assert_eq!(base32_decode("").unwrap(), Vec::<u8>::new());
        // trailing padding of any length is tolerated
        assert_eq!(base32_decode("MY=").unwrap(), b"f");
    }

    #[test]
    fn base32_decode_rejects_invalid_input() {
        for bad in ["1", "M", "MZ", "=MY", "MY=MY", "M!", "MZXW6YQ!"] {
            let err = base32_decode(bad).unwrap_err();
            assert!(matches!(err, TotpError::InvalidBase32(_)), "{bad}: {err:?}");
        }
        // Length mod 8 in {1,3,6} is impossible for byte data.
        assert!(matches!(
            base32_decode("A"),
            Err(TotpError::InvalidBase32(_))
        ));
        assert!(matches!(
            base32_decode("ABCDEFGHI"), // 9 chars mod 8 = 1
            Err(TotpError::InvalidBase32(_))
        ));
    }

    #[test]
    fn parse_standard_uri_full_parameters() {
        let uri = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=6&period=30&algorithm=SHA1";
        let parsed = parse_otpauth_uri(uri).unwrap();
        assert_eq!(parsed.issuer.as_deref(), Some("Example"));
        assert_eq!(parsed.account, "alice@example.com");
        assert_eq!(parsed.config.secret(), rfc_secret_bytes().as_slice());
        assert_eq!(parsed.config.digits(), 6);
        assert_eq!(parsed.config.period(), 30);
        assert_eq!(parsed.config.algorithm(), TotpAlgorithm::Sha1);
    }

    #[test]
    fn parse_defaults_and_optional_parameters() {
        let parsed =
            parse_otpauth_uri(&format!("otpauth://totp/alice?secret={RFC_SECRET}")).unwrap();
        assert_eq!(parsed.issuer, None);
        assert_eq!(parsed.account, "alice");
        assert_eq!(parsed.config.digits(), DEFAULT_DIGITS);
        assert_eq!(parsed.config.period(), DEFAULT_PERIOD);
        assert_eq!(parsed.config.algorithm(), TotpAlgorithm::Sha1);

        let parsed = parse_otpauth_uri(&format!(
            "otpauth://totp/alice?secret={RFC_SECRET}&digits=8&period=60&algorithm=sha256"
        ))
        .unwrap();
        assert_eq!(parsed.config.digits(), 8);
        assert_eq!(parsed.config.period(), 60);
        assert_eq!(parsed.config.algorithm(), TotpAlgorithm::Sha256);

        let parsed = parse_otpauth_uri(&format!(
            "otpauth://totp/alice?secret={RFC_SECRET}&algorithm=SHA512"
        ))
        .unwrap();
        assert_eq!(parsed.config.algorithm(), TotpAlgorithm::Sha512);
        assert_eq!(TotpAlgorithm::Sha512.as_otpauth_str(), "SHA512");
    }

    #[test]
    fn parse_percent_encoding_and_issuer_precedence() {
        let parsed = parse_otpauth_uri(&format!(
            "otpauth://totp/My%20Issuer:alice%40example.com?secret={RFC_SECRET}&issuer=My%20Issuer&unknown=1"
        ))
        .unwrap();
        assert_eq!(parsed.issuer.as_deref(), Some("My Issuer"));
        assert_eq!(parsed.account, "alice@example.com");

        // Plus means space in query values (form-urlencoded style).
        let parsed = parse_otpauth_uri(&format!(
            "otpauth://totp/alice?secret={RFC_SECRET}&issuer=Acme+Inc"
        ))
        .unwrap();
        assert_eq!(parsed.issuer.as_deref(), Some("Acme Inc"));

        // Label issuer is used when query issuer is absent/empty.
        let parsed = parse_otpauth_uri(&format!(
            "otpauth://totp/LabelIssuer:alice?secret={RFC_SECRET}&issuer="
        ))
        .unwrap();
        assert_eq!(parsed.issuer.as_deref(), Some("LabelIssuer"));

        // Query issuer takes precedence when both are present and differ.
        let parsed = parse_otpauth_uri(&format!(
            "otpauth://totp/LabelIssuer:alice?secret={RFC_SECRET}&issuer=QueryIssuer"
        ))
        .unwrap();
        assert_eq!(parsed.issuer.as_deref(), Some("QueryIssuer"));
        assert_eq!(parsed.account, "alice");

        // Scheme and host are matched case-insensitively.
        let parsed =
            parse_otpauth_uri(&format!("OTPAUTH://TOTP/alice?secret={RFC_SECRET}")).unwrap();
        assert_eq!(parsed.account, "alice");

        // Unknown parameters and empty/trailing separators are tolerated.
        let parsed = parse_otpauth_uri(&format!(
            "otpauth://totp/alice?secret={RFC_SECRET}&&image=https://example.invalid/a.png&"
        ))
        .unwrap();
        assert_eq!(parsed.account, "alice");
    }

    #[test]
    fn parse_tolerates_messy_secret_format() {
        let parsed =
            parse_otpauth_uri("otpauth://totp/alice?secret=jbsw%20y3dp%20ehpk%203pxp").unwrap();
        assert_eq!(parsed.config.secret(), rfc_secret_bytes().as_slice());
    }

    #[test]
    fn parse_rejects_structural_errors() {
        let good_secret = format!("secret={RFC_SECRET}");

        for (uri, needle) in [
            ("https://totp/alice?secret=JBSWY3DPEHPK3PXP", "scheme"),
            ("otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP", "totp"),
            ("otpauth://totp/", "label"),
            ("otpauth://totp/alice", "secret"),
            ("otpauth://totp/alice?issuer=Example", "secret"),
            (
                "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP#frag",
                "fragment",
            ),
            ("otpauth://totp/Example:?secret=JBSWY3DPEHPK3PXP", "account"),
        ] {
            let err = parse_otpauth_uri(uri).unwrap_err();
            assert!(matches!(err, TotpError::InvalidUri(_)), "{uri}: {err:?}");
            assert!(
                err.to_string().to_ascii_lowercase().contains(needle),
                "{uri}: {err}"
            );
        }

        // Missing label entirely.
        assert!(matches!(
            parse_otpauth_uri(&format!("otpauth://totp?{good_secret}")),
            Err(TotpError::InvalidUri(_))
        ));

        // Invalid percent escape in label.
        assert!(matches!(
            parse_otpauth_uri(&format!("otpauth://totp/%ZZ?{good_secret}")),
            Err(TotpError::InvalidUri(_))
        ));

        // Percent-decoded invalid UTF-8 in label.
        assert!(matches!(
            parse_otpauth_uri(&format!("otpauth://totp/%FF?{good_secret}")),
            Err(TotpError::InvalidUri(_))
        ));
    }

    #[test]
    fn parse_rejects_parameter_errors() {
        // Invalid Base32 secret.
        assert!(matches!(
            parse_otpauth_uri("otpauth://totp/alice?secret=NOT-BASE32!"),
            Err(TotpError::InvalidBase32(_))
        ));

        // Empty secret.
        assert_eq!(
            parse_otpauth_uri("otpauth://totp/alice?secret="),
            Err(TotpError::InvalidSecret("secret is empty".into()))
        );

        // Unsupported digits.
        assert_eq!(
            parse_otpauth_uri(&format!(
                "otpauth://totp/alice?secret={RFC_SECRET}&digits=7"
            )),
            Err(TotpError::InvalidDigits(7))
        );
        assert_eq!(
            parse_otpauth_uri(&format!(
                "otpauth://totp/alice?secret={RFC_SECRET}&digits=0"
            )),
            Err(TotpError::InvalidDigits(0))
        );
        assert!(matches!(
            parse_otpauth_uri(&format!(
                "otpauth://totp/alice?secret={RFC_SECRET}&digits=abc"
            )),
            Err(TotpError::InvalidParameter(_))
        ));

        // Unsupported periods.
        assert_eq!(
            parse_otpauth_uri(&format!(
                "otpauth://totp/alice?secret={RFC_SECRET}&period=0"
            )),
            Err(TotpError::InvalidPeriod(0))
        );
        assert_eq!(
            parse_otpauth_uri(&format!(
                "otpauth://totp/alice?secret={RFC_SECRET}&period={}",
                MAX_PERIOD + 1
            )),
            Err(TotpError::InvalidPeriod(MAX_PERIOD + 1))
        );
        assert!(matches!(
            parse_otpauth_uri(&format!(
                "otpauth://totp/alice?secret={RFC_SECRET}&period=-1"
            )),
            Err(TotpError::InvalidParameter(_))
        ));

        // Unsupported algorithm.
        assert_eq!(
            parse_otpauth_uri(&format!(
                "otpauth://totp/alice?secret={RFC_SECRET}&algorithm=MD5"
            )),
            Err(TotpError::InvalidAlgorithm("MD5".into()))
        );

        // Duplicate known parameters are rejected.
        for dup in [
            format!("secret={RFC_SECRET}&secret={RFC_SECRET}"),
            format!("secret={RFC_SECRET}&issuer=A&issuer=B"),
            format!("secret={RFC_SECRET}&digits=6&digits=8"),
            format!("secret={RFC_SECRET}&period=30&period=60"),
            format!("secret={RFC_SECRET}&algorithm=SHA1&algorithm=SHA256"),
        ] {
            let uri = format!("otpauth://totp/alice?{dup}");
            assert!(
                matches!(parse_otpauth_uri(&uri), Err(TotpError::InvalidParameter(_))),
                "{uri}"
            );
        }

        // Invalid percent escape / bad UTF-8 in query values.
        assert!(matches!(
            parse_otpauth_uri(&format!(
                "otpauth://totp/alice?secret={RFC_SECRET}&issuer=%ZZ"
            )),
            Err(TotpError::InvalidParameter(_))
        ));
        assert!(matches!(
            parse_otpauth_uri(&format!(
                "otpauth://totp/alice?secret={RFC_SECRET}&issuer=%FF"
            )),
            Err(TotpError::InvalidParameter(_))
        ));
    }

    #[test]
    fn parse_rejects_too_long_secret() {
        // 208 base32 chars = 130 zero bytes (> MAX_SECRET_BYTES = 128).
        let long_secret = "A".repeat(208);
        let err =
            parse_otpauth_uri(&format!("otpauth://totp/alice?secret={long_secret}")).unwrap_err();
        assert!(matches!(err, TotpError::InvalidSecret(_)), "{err:?}");
        assert!(err.to_string().contains("130"), "{err}");
    }

    #[test]
    fn debug_redacts_totp_secret() {
        let parsed = parse_otpauth_uri(&format!(
            "otpauth://totp/Example:alice?secret={RFC_SECRET}&issuer=Example"
        ))
        .unwrap();
        let config_dbg = format!("{:?}", parsed.config);
        assert!(config_dbg.contains("REDACTED"), "{config_dbg}");
        assert!(!config_dbg.contains("48656c6c6f21deadbeef"), "{config_dbg}");
        assert!(!config_dbg.contains(RFC_SECRET), "{config_dbg}");
        assert!(!config_dbg.contains("deadbeef"), "{config_dbg}");

        let uri_dbg = format!("{parsed:?}");
        assert!(uri_dbg.contains("REDACTED"), "{uri_dbg}");
        assert!(!uri_dbg.contains("48656c6c6f21deadbeef"), "{uri_dbg}");
        assert!(!uri_dbg.contains("deadbeef"), "{uri_dbg}");
    }

    #[test]
    fn config_new_valid_and_getters() {
        let config = TotpConfig::new(vec![1, 2, 3, 4], 6, 30, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(config.secret(), &[1, 2, 3, 4]);
        assert_eq!(config.digits(), 6);
        assert_eq!(config.period(), 30);
        assert_eq!(config.algorithm(), TotpAlgorithm::Sha1);
        assert_eq!(config.validate(), Ok(()));

        let config = TotpConfig::new(vec![7; 128], 8, 3600, TotpAlgorithm::Sha512).unwrap();
        assert_eq!(config.secret().len(), MAX_SECRET_BYTES);
        assert_eq!(config.digits(), 8);
        assert_eq!(config.period(), 3600);
        assert_eq!(config.algorithm(), TotpAlgorithm::Sha512);
        assert_eq!(config.validate(), Ok(()));

        // Period lower bound.
        assert!(TotpConfig::new(vec![1], 6, MIN_PERIOD, TotpAlgorithm::Sha256).is_ok());
    }

    #[test]
    fn config_new_rejects_invalid_inputs() {
        assert_eq!(
            TotpConfig::new(vec![], 6, 30, TotpAlgorithm::Sha1),
            Err(TotpError::InvalidSecret("secret is empty".into()))
        );
        let err =
            TotpConfig::new(vec![0; MAX_SECRET_BYTES + 1], 6, 30, TotpAlgorithm::Sha1).unwrap_err();
        assert!(matches!(err, TotpError::InvalidSecret(_)), "{err:?}");
        assert!(err.to_string().contains("129"), "{err}");

        for digits in [0u8, 1, 5, 7, 9, 10, 255] {
            assert_eq!(
                TotpConfig::new(vec![1], digits, 30, TotpAlgorithm::Sha1),
                Err(TotpError::InvalidDigits(digits))
            );
        }
        for period in [0u64, MAX_PERIOD + 1, u64::MAX] {
            assert_eq!(
                TotpConfig::new(vec![1], 6, period, TotpAlgorithm::Sha1),
                Err(TotpError::InvalidPeriod(period))
            );
        }
    }

    #[test]
    fn config_validate_checks_existing_values() {
        // Bypasses the constructor to simulate a config built by future code.
        let bad_digits = TotpConfig {
            secret: vec![1],
            digits: 7,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        };
        assert_eq!(bad_digits.validate(), Err(TotpError::InvalidDigits(7)));

        let bad_period = TotpConfig {
            secret: vec![1],
            digits: 6,
            period: 0,
            algorithm: TotpAlgorithm::Sha1,
        };
        assert_eq!(bad_period.validate(), Err(TotpError::InvalidPeriod(0)));

        let empty = TotpConfig {
            secret: vec![],
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        };
        assert!(matches!(empty.validate(), Err(TotpError::InvalidSecret(_))));

        let too_long = TotpConfig {
            secret: vec![0; MAX_SECRET_BYTES + 1],
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        };
        assert!(matches!(
            too_long.validate(),
            Err(TotpError::InvalidSecret(_))
        ));
    }

    #[test]
    fn config_new_debug_redacts_secret() {
        let config =
            TotpConfig::new(vec![0xde, 0xad, 0xbe, 0xef], 6, 30, TotpAlgorithm::Sha1).unwrap();
        let dbg = format!("{config:?}");
        assert!(dbg.contains("REDACTED"), "{dbg}");
        assert!(!dbg.contains("deadbeef"), "{dbg}");
        assert!(!dbg.contains("222, 173, 190"), "{dbg}");
    }

    #[test]
    fn hotp_matches_rfc4226_vectors() {
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, want) in expected.iter().enumerate() {
            let got = hotp_code(secret, counter as u64, 6, TotpAlgorithm::Sha1).unwrap();
            assert_eq!(&got, want, "counter {counter}");
            assert_eq!(got.len(), 6);
        }
    }

    #[test]
    fn totp_matches_rfc6238_vectors_for_all_algorithms() {
        let s1 = b"12345678901234567890";
        let s256 = b"12345678901234567890123456789012";
        let s512 = b"1234567890123456789012345678901234567890123456789012345678901234";

        let cfg1 = TotpConfig::new(s1.to_vec(), 8, 30, TotpAlgorithm::Sha1).unwrap();
        let cfg256 = TotpConfig::new(s256.to_vec(), 8, 30, TotpAlgorithm::Sha256).unwrap();
        let cfg512 = TotpConfig::new(s512.to_vec(), 8, 30, TotpAlgorithm::Sha512).unwrap();

        let vectors: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        for (t, want1, want256, want512) in vectors {
            let got1 = cfg1.totp_code(t);
            let got256 = cfg256.totp_code(t);
            let got512 = cfg512.totp_code(t);
            assert_eq!(got1.len(), 8, "code must be zero-padded");
            assert_eq!(got256.len(), 8, "code must be zero-padded");
            assert_eq!(got512.len(), 8, "code must be zero-padded");
            assert_eq!(got1, want1, "SHA1 t={t}");
            assert_eq!(got256, want256, "SHA256 t={t}");
            assert_eq!(got512, want512, "SHA512 t={t}");
        }
    }

    #[test]
    fn totp_period_boundaries_and_injected_time() {
        let secret = b"12345678901234567890".to_vec();
        let cfg30 = TotpConfig::new(secret.clone(), 6, 30, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(cfg30.counter_at(0), 0);
        assert_eq!(cfg30.counter_at(29), 0);
        assert_eq!(cfg30.counter_at(30), 1);
        assert_eq!(cfg30.totp_code(0), "755224");
        assert_eq!(cfg30.totp_code(29), "755224");
        assert_eq!(cfg30.totp_code(30), "287082");
        assert_eq!(cfg30.totp_code(59), "287082");
        assert_eq!(cfg30.totp_code(60), "359152");

        let cfg60 = TotpConfig::new(secret.clone(), 6, 60, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(cfg60.counter_at(59), 0);
        assert_eq!(cfg60.counter_at(60), 1);
        assert_eq!(cfg60.totp_code(0), cfg60.totp_code(59));
        assert_eq!(cfg60.totp_code(60), cfg30.totp_code(30));
        assert_ne!(cfg60.totp_code(0), cfg60.totp_code(60));

        // Large timestamp is handled without overflow.
        let big = cfg30.totp_code(u64::MAX / 2);
        assert_eq!(big.len(), 6);
        assert_eq!(cfg30.totp_code(u64::MAX / 2), cfg30.totp_code(u64::MAX / 2));
    }

    #[test]
    fn hotp_rejects_invalid_digits_and_secret() {
        for digits in [0u8, 1, 5, 7, 9, 10] {
            assert_eq!(
                hotp_code(b"secret", 0, digits, TotpAlgorithm::Sha1),
                Err(TotpError::InvalidDigits(digits))
            );
        }
        assert!(matches!(
            hotp_code(&[], 0, 6, TotpAlgorithm::Sha1),
            Err(TotpError::InvalidSecret(_))
        ));
        assert!(matches!(
            hotp_code(&[0u8; MAX_SECRET_BYTES + 1], 0, 6, TotpAlgorithm::Sha1),
            Err(TotpError::InvalidSecret(_))
        ));
        // 8 digits works.
        let code = hotp_code(b"12345678901234567890", 0, 8, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(code.len(), 8);
        assert_eq!(code, "84755224");
    }

    #[test]
    fn totp_via_parsed_uri_matches_rfc_vector() {
        // Base32 of the RFC 6238 SHA1 test secret "12345678901234567890".
        let parsed = parse_otpauth_uri(
            "otpauth://totp/alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1",
        )
        .unwrap();
        assert_eq!(parsed.config.totp_code(59), "94287082");
    }

    #[test]
    fn from_field_value_parses_uri_and_kv_forms() {
        let uri_val = format!(
            "otpauth://totp/Example:alice?secret={RFC_SECRET}&digits=8&period=30&algorithm=SHA256&issuer=Example"
        );
        let cfg_uri = from_field_value(&uri_val).unwrap();
        let cfg_direct = TotpConfig::new(rfc_secret_bytes(), 8, 30, TotpAlgorithm::Sha256).unwrap();
        assert_eq!(cfg_uri, cfg_direct);
        let cfg_upper = from_field_value(&format!(
            "  {}  ",
            uri_val.replace("otpauth://", "OTPAUTH://")
        ))
        .unwrap();
        assert_eq!(cfg_upper, cfg_direct);

        let kv = "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1&issuer=Example";
        let cfg = from_field_value(kv).unwrap();
        assert_eq!(cfg.totp_code(59), "94287082");
        assert_eq!(cfg.digits(), 8);
        assert_eq!(cfg.period(), 30);
        assert_eq!(cfg.algorithm(), TotpAlgorithm::Sha1);
        assert_eq!(from_field_value(&format!("?{kv}")).unwrap(), cfg);

        let messy = "secret=gezd gnbv gy3t qojq gezd gnbv gy3t qojq&digits=8&future_param=ignored";
        let cfg = from_field_value(messy).unwrap();
        assert_eq!(cfg.totp_code(59), "94287082");

        let cfg = from_field_value(&format!("secret={RFC_SECRET}")).unwrap();
        assert_eq!(cfg.digits(), DEFAULT_DIGITS);
        assert_eq!(cfg.period(), DEFAULT_PERIOD);
        assert_eq!(cfg.algorithm(), TotpAlgorithm::Sha1);
        assert_eq!(cfg.secret(), rfc_secret_bytes());
    }

    #[test]
    fn from_field_value_rejects_invalid_values() {
        for empty in ["", "   ", "\n\t"] {
            assert!(
                matches!(from_field_value(empty), Err(TotpError::InvalidParameter(_))),
                "{empty:?}"
            );
        }
        assert!(matches!(
            from_field_value("https://example.invalid/x?secret=JBSWY3DPEHPK3PXP"),
            Err(TotpError::InvalidUri(_))
        ));
        assert!(matches!(
            from_field_value("digits=6"),
            Err(TotpError::InvalidUri(_))
        ));
        assert!(matches!(
            from_field_value("not a field"),
            Err(TotpError::InvalidUri(_))
        ));
        assert_eq!(
            from_field_value("secret="),
            Err(TotpError::InvalidSecret("secret is empty".into()))
        );
        assert!(matches!(
            from_field_value("secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP"),
            Err(TotpError::InvalidParameter(_))
        ));
        assert!(matches!(
            from_field_value("secret=NOT-BASE32!&digits=6"),
            Err(TotpError::InvalidBase32(_))
        ));
        assert_eq!(
            from_field_value("secret=JBSWY3DPEHPK3PXP&digits=7"),
            Err(TotpError::InvalidDigits(7))
        );
        assert!(matches!(
            from_field_value("otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP"),
            Err(TotpError::InvalidUri(_))
        ));
        assert!(matches!(
            from_field_value("secret=JBSWY3DPEHPK3PXP#fragment"),
            Err(TotpError::InvalidUri(_))
        ));
    }

    #[test]
    fn totp_view_reports_code_remaining_and_period_at_boundaries() {
        let cfg =
            TotpConfig::new(b"12345678901234567890".to_vec(), 6, 30, TotpAlgorithm::Sha1).unwrap();

        let v0 = cfg.totp_view(0);
        assert_eq!(v0.code, "755224");
        assert_eq!(v0.remaining, 30);
        assert_eq!(v0.period, 30);

        let v1 = cfg.totp_view(1);
        assert_eq!(v1.code, "755224");
        assert_eq!(v1.remaining, 29);

        let v29 = cfg.totp_view(29);
        assert_eq!(v29.code, "755224");
        assert_eq!(v29.remaining, 1);

        let v30 = cfg.totp_view(30);
        assert_eq!(v30.code, "287082");
        assert_eq!(v30.remaining, 30);
        assert_eq!(v30.code, cfg.totp_code(30));

        let v31 = cfg.totp_view(31);
        assert_eq!(v31.remaining, 29);
        assert_eq!(v31.code, v30.code);

        for t in [0u64, 1, 14, 15, 29, 30, 31, 59, 60, 1_111_111_109] {
            let view = cfg.totp_view(t);
            assert_eq!(view.code, cfg.totp_code(t), "t={t}");
            assert!((1..=30).contains(&view.remaining), "t={t}");
            assert_eq!((t % 30) + view.remaining, 30, "t={t}");
            assert_eq!(view.period, 30);
        }

        let cfg60 =
            TotpConfig::new(b"12345678901234567890".to_vec(), 8, 60, TotpAlgorithm::Sha1).unwrap();
        let v59 = cfg60.totp_view(59);
        assert_eq!(v59.code, "84755224");
        assert_eq!(v59.remaining, 1);
        assert_eq!(v59.period, 60);
        let v60 = cfg60.totp_view(60);
        assert_eq!(v60.code, "94287082");
        assert_eq!(v60.remaining, 60);
        assert_eq!(v60.period, 60);
    }

    #[test]
    fn totp_view_debug_redacts_code() {
        let cfg =
            TotpConfig::new(b"12345678901234567890".to_vec(), 6, 30, TotpAlgorithm::Sha1).unwrap();
        let view = cfg.totp_view(0);
        let dbg = format!("{view:?}");
        assert!(dbg.contains("REDACTED"), "{dbg}");
        assert!(!dbg.contains("755224"), "{dbg}");
        assert!(dbg.contains("remaining"), "{dbg}");
        assert!(dbg.contains("period"), "{dbg}");
    }
}

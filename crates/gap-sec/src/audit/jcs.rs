//! Pure-Rust RFC 8785 JCS serializer, canonical field validators, base58btc/multibase,
//! and Ed25519 SPKI PEM / OKP JWK helpers (`REC-001`, `REC-002`, `REC-003`, `REC-010`).

use std::cmp::Ordering;
use std::fmt::Write as _;

use gap_core::error::{ErrorCode, GapError, GapResult};

use crate::authn::crypto::{
    Ed25519VerifyingKey, base64_decode, base64_encode, base64url_decode, base64url_encode,
    hex_decode,
};
use crate::authn::json::{JsonValue, write_json_escaped};

const B58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Serializes a [`JsonValue`] according to RFC 8785 JCS (UTF-16 code-unit key order, ES6 floats).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if any floating-point number is non-finite (`NaN`/`Infinity`).
pub fn to_rfc8785_jcs(value: &JsonValue) -> GapResult<String> {
    let mut out = String::new();
    write_rfc8785_jcs(value, &mut out)?;
    Ok(out)
}

fn cmp_utf16_code_units(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn write_rfc8785_jcs(value: &JsonValue, out: &mut String) -> GapResult<()> {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(v) => {
            let _ = write!(out, "{v}");
        }
        JsonValue::Float(v) => {
            let formatted = format_jcs_float(*v)?;
            out.push_str(&formatted);
        }
        JsonValue::String(s) => write_json_escaped(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_rfc8785_jcs(item, out)?;
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &JsonValue)> = map.iter().collect();
            entries.sort_by(|(ka, _), (kb, _)| cmp_utf16_code_units(ka, kb));
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_escaped(k, out);
                out.push(':');
                write_rfc8785_jcs(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn format_jcs_float(value: f64) -> GapResult<String> {
    gap_core::jcs::format_es6_f64(value)
}

/// Returns `true` iff `s` is an unprefixed 64-character lowercase hexadecimal digest (`^[0-9a-f]{64}$`).
#[must_use]
pub fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Decodes an unprefixed 64-character lowercase hexadecimal string into 32 bytes.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `s` is not 64 lowercase hexadecimal characters.
pub fn decode_lower_hex_32(s: &str) -> GapResult<[u8; 32]> {
    if !is_lower_hex_64(s) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "expected 64-char lowercase hexadecimal digest",
        ));
    }
    let bytes = hex_decode(s)?;
    bytes.try_into().map_err(|_| {
        GapError::new(
            ErrorCode::ValidationError,
            "hex digest did not decode to 32 bytes",
        )
    })
}

/// Returns `true` iff `s` matches `^(0|[1-9][0-9]*)$` and parses within `u64::MIN..=u64::MAX`.
#[must_use]
pub fn is_canonical_u64_str(s: &str) -> bool {
    parse_canonical_u64_str(s).is_ok()
}

/// Parses a canonical base-10 `u64` string matching `^(0|[1-9][0-9]*)$`.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `s` is empty, has leading zeros, non-digits, or overflows `u64`.
pub fn parse_canonical_u64_str(s: &str) -> GapResult<u64> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "canonical u64 string cannot be empty",
        ));
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "canonical u64 string must not have leading zeros",
        ));
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "canonical u64 string must contain ASCII digits only",
        ));
    }
    s.parse::<u64>().map_err(|_| {
        GapError::new(
            ErrorCode::ValidationError,
            "canonical u64 string exceeds u64::MAX",
        )
    })
}

/// Encodes raw bytes as base58btc.
#[must_use]
pub fn b58_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(data.len().saturating_mul(138) / 100 + 1);
    for &byte in &data[zeros..] {
        let mut carry = u32::from(byte);
        for d in &mut digits {
            carry += u32::from(*d) * 256;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(char::from(B58_ALPHABET[usize::from(d)]));
    }
    out
}

fn b58_char_value(b: u8) -> GapResult<u8> {
    B58_ALPHABET
        .iter()
        .position(|&ch| ch == b)
        .and_then(|idx| u8::try_from(idx).ok())
        .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "invalid base58btc character"))
}

/// Decodes a base58btc string into raw bytes.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] on non-base58btc characters.
pub fn b58_decode(encoded: &str) -> GapResult<Vec<u8>> {
    if encoded.is_empty() {
        return Ok(Vec::new());
    }
    let zeros = encoded.bytes().take_while(|&b| b == b'1').count();
    let mut bytes: Vec<u8> = Vec::with_capacity(encoded.len().saturating_mul(733) / 1000 + 1);
    for b in encoded.bytes() {
        let val = b58_char_value(b)?;
        let mut carry = u32::from(val);
        for byte in &mut bytes {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = Vec::with_capacity(zeros + bytes.len());
    out.resize(zeros, 0);
    out.extend(bytes.iter().rev().copied());
    Ok(out)
}

/// Encodes raw bytes as multibase base58btc (`z<b58>`).
#[must_use]
pub fn multibase_b58_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(1 + data.len().saturating_mul(138) / 100 + 1);
    out.push('z');
    out.push_str(&b58_encode(data));
    out
}

/// Decodes a multibase base58btc (`z<b58>`) string.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if missing the `'z'` prefix or invalid base58btc.
pub fn multibase_b58_decode(encoded: &str) -> GapResult<Vec<u8>> {
    let Some(rest) = encoded.strip_prefix('z') else {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "multibase base58btc string must start with 'z'",
        ));
    };
    b58_decode(rest)
}

/// Encodes an [`Ed25519VerifyingKey`] as RFC 8410 SubjectPublicKeyInfo PEM.
#[must_use]
pub fn encode_ed25519_spki_pem(vk: &Ed25519VerifyingKey) -> String {
    let mut der = [0_u8; 44];
    der[..12].copy_from_slice(&ED25519_SPKI_PREFIX);
    der[12..].copy_from_slice(vk.as_bytes());
    let b64 = base64_encode(&der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    pem
}

/// Decodes an [`Ed25519VerifyingKey`] from RFC 8410 SubjectPublicKeyInfo PEM.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if the PEM headers, base64, SPKI header, or Ed25519 point is invalid.
pub fn decode_ed25519_spki_pem(pem: &str) -> GapResult<Ed25519VerifyingKey> {
    const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
    const END: &str = "-----END PUBLIC KEY-----";
    let trimmed = pem.trim();
    let after_begin = trimmed.strip_prefix(BEGIN).ok_or_else(|| {
        GapError::new(
            ErrorCode::ValidationError,
            "missing PEM BEGIN PUBLIC KEY header",
        )
    })?;
    let body = after_begin.strip_suffix(END).ok_or_else(|| {
        GapError::new(
            ErrorCode::ValidationError,
            "missing PEM END PUBLIC KEY footer",
        )
    })?;
    let clean_b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if clean_b64.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "empty Ed25519 SPKI PEM body",
        ));
    }
    let der = base64_decode(&clean_b64)?;
    if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "PEM does not contain an Ed25519 SubjectPublicKeyInfo key",
        ));
    }
    Ed25519VerifyingKey::from_bytes(&der[12..44])
}

/// Encodes an [`Ed25519VerifyingKey`] as an OKP/Ed25519 JWK JSON string.
#[must_use]
pub fn encode_ed25519_jwk(vk: &Ed25519VerifyingKey, kid: Option<&str>) -> String {
    let mut map = std::collections::BTreeMap::new();
    map.insert("crv".to_owned(), JsonValue::String("Ed25519".to_owned()));
    if let Some(k) = kid {
        map.insert("kid".to_owned(), JsonValue::String(k.to_owned()));
    }
    map.insert("kty".to_owned(), JsonValue::String("OKP".to_owned()));
    map.insert(
        "x".to_owned(),
        JsonValue::String(base64url_encode(vk.as_bytes())),
    );
    to_rfc8785_jcs(&JsonValue::Object(map)).unwrap_or_default()
}

/// Decodes an [`Ed25519VerifyingKey`] from an OKP/Ed25519 JWK JSON string.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if the JWK is malformed or not an OKP Ed25519 key.
pub fn decode_ed25519_jwk(raw: &str) -> GapResult<Ed25519VerifyingKey> {
    let val = JsonValue::parse(raw)?;
    if val.get_str("kty") != Some("OKP") || val.get_str("crv") != Some("Ed25519") {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "expected OKP/Ed25519 JWK",
        ));
    }
    let x = val.get_str("x").ok_or_else(|| {
        GapError::new(
            ErrorCode::ValidationError,
            "missing 'x' coordinate in Ed25519 JWK",
        )
    })?;
    let bytes = base64url_decode(x)?;
    if bytes.len() != 32 {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "Ed25519 JWK 'x' must decode to 32 bytes",
        ));
    }
    Ed25519VerifyingKey::from_bytes(&bytes)
}

/// Auto-detects PEM or JWK and decodes an [`Ed25519VerifyingKey`].
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if the input is neither valid SPKI PEM nor OKP Ed25519 JWK.
pub fn decode_ed25519_pubkey_auto(raw: &str) -> GapResult<Ed25519VerifyingKey> {
    let trimmed = raw.trim();
    if trimmed.starts_with("-----BEGIN") {
        decode_ed25519_spki_pem(trimmed)
    } else if trimmed.starts_with('{') {
        decode_ed25519_jwk(trimmed)
    } else {
        Err(GapError::new(
            ErrorCode::ValidationError,
            "public key must be Ed25519 SPKI PEM or OKP JWK JSON",
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::authn::crypto::Ed25519SigningKey;
    use crate::authn::json::JsonValue;

    use super::*;

    // spec: REC-002
    #[test]
    fn rfc8785_jcs_sorts_keys_by_utf16_code_units_and_formats_es6_floats() {
        let mut map = BTreeMap::new();
        map.insert("\u{FFFF}".to_owned(), JsonValue::Int(1));
        map.insert("\u{1F600}".to_owned(), JsonValue::Int(2));
        map.insert("neg_zero".to_owned(), JsonValue::Float(-0.0));
        map.insert("e20".to_owned(), JsonValue::Float(1e20));
        map.insert("e21".to_owned(), JsonValue::Float(1e21));
        map.insert("e_neg7".to_owned(), JsonValue::Float(1e-7));
        map.insert("half".to_owned(), JsonValue::Float(0.5));
        map.insert(
            "midpoint_tie".to_owned(),
            JsonValue::Float(f64::from_bits(0x430c_6bf5_2634_0002)),
        );
        let jcs = to_rfc8785_jcs(&JsonValue::Object(map)).expect("jcs");
        assert_eq!(
            jcs,
            "{\"e20\":100000000000000000000,\"e21\":1e+21,\"e_neg7\":1e-7,\"half\":0.5,\"midpoint_tie\":1000000000000000.2,\"neg_zero\":0,\"\u{1F600}\":2,\"\u{FFFF}\":1}"
        );
        assert!(to_rfc8785_jcs(&JsonValue::Float(f64::NAN)).is_err());
        assert!(to_rfc8785_jcs(&JsonValue::Float(f64::INFINITY)).is_err());
    }

    // spec: REC-003
    #[test]
    fn canonical_u64_and_lower_hex_64_validation() {
        assert_eq!(parse_canonical_u64_str("0").expect("0"), 0);
        assert_eq!(
            parse_canonical_u64_str("9007199254740993").expect("2^53+1"),
            9_007_199_254_740_993
        );
        assert_eq!(
            parse_canonical_u64_str("18446744073709551615").expect("u64 max"),
            u64::MAX
        );
        assert!(parse_canonical_u64_str("").is_err());
        assert!(parse_canonical_u64_str("01").is_err());
        assert!(parse_canonical_u64_str("+1").is_err());
        assert!(parse_canonical_u64_str("-1").is_err());
        assert!(parse_canonical_u64_str("18446744073709551616").is_err());

        let valid_hex = "a".repeat(64);
        assert!(is_lower_hex_64(&valid_hex));
        assert!(decode_lower_hex_32(&valid_hex).is_ok());
        assert!(!is_lower_hex_64(&"A".repeat(64)));
        assert!(!is_lower_hex_64(&"a".repeat(63)));
    }

    // spec: REC-001, REC-010
    #[test]
    fn base58btc_and_spki_pem_jwk_roundtrips() {
        for sample in [
            &[][..],
            &[0u8][..],
            &[0, 0, 1, 2, 3][..],
            &[0xff; 64][..],
            b"hello-eddsa-jcs-2022",
        ] {
            let enc = multibase_b58_encode(sample);
            assert!(enc.starts_with('z'));
            let dec = multibase_b58_decode(&enc).expect("b58 decode");
            assert_eq!(dec, sample);
        }
        assert!(b58_decode("0OIl").is_err());

        let sk = Ed25519SigningKey::from_seed([0x11u8; 32]).expect("sk");
        let vk = sk.verifying_key().expect("vk");
        let pem = encode_ed25519_spki_pem(&vk);
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        assert_eq!(decode_ed25519_spki_pem(&pem).expect("pem decode"), vk);
        assert_eq!(decode_ed25519_pubkey_auto(&pem).expect("auto pem"), vk);

        let jwk = encode_ed25519_jwk(&vk, Some("gw-k1"));
        assert_eq!(decode_ed25519_jwk(&jwk).expect("jwk decode"), vk);
        assert_eq!(decode_ed25519_pubkey_auto(&jwk).expect("auto jwk"), vk);
    }
}

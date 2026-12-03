//! Shared RFC 8785 / ECMA-262 IEEE-754 binary64 decimal formatter (`REC-002`, `NGC-011`).

use std::fmt::Write as _;

use crate::error::{ErrorCode, GapError, GapResult};

fn extract_ryu_decimal(abs: f64) -> GapResult<(String, i32)> {
    let num = serde_json::Number::from_f64(abs).ok_or_else(|| {
        GapError::new(
            ErrorCode::ValidationError,
            "JCS forbids non-finite floating-point numbers",
        )
    })?;
    let ryu_str = serde_json::to_string(&num).map_err(|_| {
        GapError::new(
            ErrorCode::ValidationError,
            "JCS failed to format floating-point number",
        )
    })?;

    if let Some((mantissa, exp_str)) = ryu_str.split_once('e') {
        let exp: i32 = exp_str.parse().map_err(|_| {
            GapError::new(ErrorCode::ValidationError, "invalid float exponent in JCS")
        })?;
        let mut digits = String::with_capacity(17);
        for ch in mantissa.chars() {
            if ch.is_ascii_digit() {
                digits.push(ch);
            }
        }
        while digits.len() > 1 && digits.ends_with('0') {
            digits.pop();
        }
        if digits.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "empty float mantissa in JCS",
            ));
        }
        Ok((digits, exp.saturating_add(1)))
    } else if let Some((int_part, frac_part)) = ryu_str.split_once('.') {
        if int_part == "0" {
            let leading_zeros = frac_part.bytes().take_while(|&b| b == b'0').count();
            let sig = frac_part[leading_zeros..].trim_end_matches('0');
            if sig.is_empty() {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "empty fractional float mantissa in JCS",
                ));
            }
            let z_i32 = i32::try_from(leading_zeros).map_err(|_| {
                GapError::new(ErrorCode::ValidationError, "float leading zero overflow")
            })?;
            Ok((sig.to_owned(), -z_i32))
        } else {
            let n = i32::try_from(int_part.len()).map_err(|_| {
                GapError::new(ErrorCode::ValidationError, "float digit length overflow")
            })?;
            let mut digits = String::with_capacity(int_part.len() + frac_part.len());
            digits.push_str(int_part);
            if frac_part != "0" {
                digits.push_str(frac_part);
            }
            while digits.len() > 1 && digits.ends_with('0') {
                digits.pop();
            }
            Ok((digits, n))
        }
    } else {
        let n = i32::try_from(ryu_str.len()).map_err(|_| {
            GapError::new(ErrorCode::ValidationError, "float digit length overflow")
        })?;
        let digits = ryu_str.trim_end_matches('0');
        if digits.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "empty integer float mantissa in JCS",
            ));
        }
        Ok((digits.to_owned(), n))
    }
}

/// Formats an IEEE-754 `f64` per RFC 8785 §3.2.2.3 / ECMA-262 `Number::toString`.
///
/// Uses `serde_json` (`ryu::d2d`) for exact shortest round-to-even decimal conversion
/// (preventing Grisu3/Dragon4 midpoint drift such as `0x430c_6bf5_2634_0002`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `value` is `NaN` or infinite.
pub fn format_es6_f64(value: f64) -> GapResult<String> {
    if !value.is_finite() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "JCS forbids non-finite floating-point numbers",
        ));
    }
    if value == 0.0 {
        return Ok("0".to_owned());
    }

    let mut out = String::with_capacity(24);
    let abs = if value.is_sign_negative() {
        out.push('-');
        -value
    } else {
        value
    };

    let (digits, n) = extract_ryu_decimal(abs)?;
    let k = digits.len();
    let k_i32 = i32::try_from(k)
        .map_err(|_| GapError::new(ErrorCode::ValidationError, "float digit length overflow"))?;
    let exp = n.saturating_sub(1);

    if k_i32 <= n && n <= 21 {
        out.push_str(&digits);
        let zeros = usize::try_from(n - k_i32).unwrap_or(0);
        for _ in 0..zeros {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split_at = usize::try_from(n).unwrap_or(0);
        out.push_str(&digits[..split_at]);
        out.push('.');
        out.push_str(&digits[split_at..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        let zeros = usize::try_from(-n).unwrap_or(0);
        for _ in 0..zeros {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exp >= 0 {
            out.push('+');
        } else {
            out.push('-');
        }
        let _ = write!(out, "{}", exp.unsigned_abs());
    }

    Ok(out)
}

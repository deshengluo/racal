//! Stateless encoding helpers for protocol fields.

use crate::error::{Error, Result};

/// Lowercase hexadecimal encoding.
pub fn encode_hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn encode_hex_upper(data: &[u8]) -> String {
    encode_hex(data).to_ascii_uppercase()
}

/// UTF-8 lossy rendering for debug logs.
pub fn encode_text(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}

/// Returns true when `data` is valid UTF-8 with no control characters.
pub fn is_printable_text(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    !text.chars().any(char::is_control)
}

/// Formats `data` as `text="..."` when printable UTF-8, otherwise `hex=...`.
pub fn format_data_field(data: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(data) {
        if !text.chars().any(char::is_control) {
            return format!("text=\"{text}\"");
        }
    }
    format!("hex={}", encode_hex(data))
}

/// Strict hexadecimal decoding. Rejects odd lengths and non-hex characters.
pub fn decode_hex(text: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(Error::field(
            "hexadecimal field has an odd number of characters",
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(Error::field(
            "hexadecimal field contains a non-hex character",
        )),
    }
}

/// Parse a fixed-width ASCII hexadecimal length field.
///
/// Accepts an optional sign and values from 0 through 32767.
pub fn parse_hex_length(text: &str) -> Result<usize> {
    let bytes = text.as_bytes();
    let (negative, digits) = match bytes.first() {
        Some(b'+') => (false, &bytes[1..]),
        Some(b'-') => (true, &bytes[1..]),
        _ => (false, bytes),
    };
    if digits.is_empty() {
        return Err(Error::field("length field is empty"));
    }

    let mut value: u32 = 0;
    for byte in digits {
        let digit = hex_digit(*byte)?;
        value = value
            .checked_mul(16)
            .and_then(|v| v.checked_add(u32::from(digit)))
            .ok_or_else(|| Error::field("length field overflows"))?;
        if value > i16::MAX as u32 {
            return Err(Error::field("length field overflows 16 bits"));
        }
    }
    if negative && value != 0 {
        return Err(Error::field("length field must not be negative"));
    }
    Ok(value as usize)
}

/// Format a length as lowercase, zero-padded hexadecimal.
pub fn format_hex_length(value: usize, digits: usize) -> String {
    format!("{value:0digits$x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let data = [0x00, 0x1f, 0xab, 0xff];
        assert_eq!(encode_hex(&data), "001fabff");
        assert_eq!(decode_hex("001FABff").unwrap(), data);
        assert_eq!(encode_hex_upper(&data), "001FABFF");
    }

    #[test]
    fn text_rendering_uses_utf8() {
        assert_eq!(encode_text(b"NC00"), "NC00");
        assert_eq!(encode_text("中文".as_bytes()), "中文");
        assert_eq!(encode_text(&[0xff, b'A']), "\u{fffd}A");
    }

    #[test]
    fn format_data_field_prefers_text_over_hex() {
        assert_eq!(format_data_field(b"NC00"), "text=\"NC00\"");
        assert_eq!(format_data_field("中文".as_bytes()), "text=\"中文\"");
        assert_eq!(format_data_field(&[0xff, b'A']), "hex=ff41");
        assert_eq!(format_data_field(b"NC\n"), "hex=4e430a");
        assert_eq!(format_data_field(&[b'N', b'C', 0xc2, 0x80]), "hex=4e43c280");
    }

    #[test]
    fn rejects_invalid_hex_and_lengths() {
        assert!(decode_hex("zz").is_err());
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("").unwrap().is_empty());
        assert!(parse_hex_length("zz").is_err());
        assert!(parse_hex_length("10000").is_err());
        assert!(parse_hex_length("8000").is_err());
        assert_eq!(parse_hex_length("+08").unwrap(), 8);
        assert_eq!(parse_hex_length("-0").unwrap(), 0);
        assert!(parse_hex_length("-1").is_err());
        assert_eq!(parse_hex_length("008").unwrap(), 8);
        assert_eq!(parse_hex_length("0010").unwrap(), 16);
        assert_eq!(format_hex_length(8, 3), "008");
    }
}

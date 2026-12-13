//! Frame, request and response semantics for the Racal style protocol.
//!
//! Request:  `[u16 be length][head][2 byte command][body]`
//! Response: `[u16 be length][head echo][2 byte response code][2 byte status][result]`

use crate::codec;
use crate::error::{Error, Result};

pub const FRAME_HEADER_SIZE: usize = 2;
pub const COMMAND_CODE_SIZE: usize = 2;
pub const MAX_FRAME_PAYLOAD: usize = i16::MAX as usize;

pub const CHAR_ZERO: u8 = b'0';
pub const CHAR_ONE: u8 = b'1';
pub const MARKER_DOUBLE_LENGTH: u8 = b'X';
pub const MARKER_SINGLE_LENGTH: u8 = b'Z';

pub const STATUS_OK: &str = "00";
pub const STATUS_ERROR: &str = "15";

pub const DES_BLOCK_SIZE: usize = 8;

pub const SINGLE_KEY_HEX_CHARS: usize = 16;
pub const DOUBLE_KEY_HEX_CHARS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    On,
}

impl Mode {
    pub fn enabled(self) -> bool {
        self == Mode::On
    }
}

/// Decode the 2-byte big-endian frame length. Values above 32767 are rejected.
pub fn decode_frame_length(head: &[u8]) -> Result<usize> {
    if head.len() != FRAME_HEADER_SIZE {
        return Err(Error::frame("frame length prefix must be 2 bytes"));
    }
    let value = usize::from(u16::from_be_bytes([head[0], head[1]]));
    if value > MAX_FRAME_PAYLOAD {
        return Err(Error::frame("frame length exceeds 32767"));
    }
    Ok(value)
}

/// Add the 2-byte big-endian length prefix to a response payload.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(Error::frame("response payload exceeds 32767 bytes"));
    }
    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload.len());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

#[derive(Debug, Clone)]
pub struct Request {
    pub code: [u8; COMMAND_CODE_SIZE],
    pub response_code: [u8; COMMAND_CODE_SIZE],
    pub head: Vec<u8>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn code_bytes(&self) -> &[u8] {
        &self.code
    }
}

/// Split `[head][2 byte command][body]` and derive the response code by
/// incrementing the second command byte modulo 256 (NC -> ND).
pub fn parse_request(payload: &[u8], head_length: usize) -> Result<Request> {
    let minimum = head_length
        .checked_add(COMMAND_CODE_SIZE)
        .ok_or_else(|| Error::frame("head length overflows"))?;
    if payload.len() < minimum {
        return Err(Error::frame(
            "request payload is shorter than the head length plus command code",
        ));
    }

    let mut code = [0u8; COMMAND_CODE_SIZE];
    code.copy_from_slice(&payload[head_length..minimum]);
    let response_code = [code[0], code[1].wrapping_add(1)];

    Ok(Request {
        code,
        response_code,
        head: payload[..head_length].to_vec(),
        body: payload[minimum..].to_vec(),
    })
}

/// Assemble `[head][response code][status][result]`.
/// `Some(result)` means success and adds `"00"`; `None` adds `"15"` and no result.
pub fn build_response(req: &Request, result: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(req.head.len() + 4 + result.map_or(0, <[u8]>::len));
    out.extend_from_slice(&req.head);
    out.extend_from_slice(&req.response_code);
    match result {
        Some(result) => {
            out.extend_from_slice(STATUS_OK.as_bytes());
            out.extend_from_slice(result);
        }
        None => out.extend_from_slice(STATUS_ERROR.as_bytes()),
    }
    out
}

/// Encode a command result using the output radix requested by the client.
pub fn encode_result(data: &[u8], as_hex: bool) -> Vec<u8> {
    if as_hex {
        codec::encode_hex(data).into_bytes()
    } else {
        data.to_vec()
    }
}

/// Sequential field reader with named, bounded reads.
pub struct FieldReader<'a> {
    body: &'a [u8],
    offset: usize,
}

impl<'a> FieldReader<'a> {
    pub fn new(body: &'a [u8]) -> Self {
        Self { body, offset: 0 }
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn remaining(&self) -> &'a [u8] {
        &self.body[self.offset..]
    }

    pub fn remaining_size(&self) -> usize {
        self.body.len() - self.offset
    }

    pub fn remaining_text(&self) -> &'a str {
        // Callers only use this for ASCII protocol fields; invalid UTF-8 is
        // treated as an empty string rather than echoing input.
        std::str::from_utf8(self.remaining()).unwrap_or("")
    }

    fn take(&mut self, size: usize, field: &str) -> Result<&'a [u8]> {
        let remaining = self.remaining_size();
        if remaining < size {
            return Err(Error::field(format!(
                "field \"{field}\" needs {size} bytes but only {remaining} remain"
            )));
        }
        let start = self.offset;
        self.offset += size;
        Ok(&self.body[start..start + size])
    }

    pub fn bytes(&mut self, size: usize, field: &str) -> Result<&'a [u8]> {
        self.take(size, field)
    }

    pub fn text(&mut self, size: usize, field: &str) -> Result<&'a str> {
        let raw = self.take(size, field)?;
        std::str::from_utf8(raw)
            .map_err(|_| Error::field(format!("field \"{field}\" is not valid text")))
    }

    pub fn hex_bytes(&mut self, size: usize, field: &str) -> Result<Vec<u8>> {
        let text = self.text(size, field)?;
        codec::decode_hex(text)
            .map_err(|_| Error::field(format!("field \"{field}\" is not valid hexadecimal")))
    }

    pub fn byte(&mut self, field: &str) -> Result<u8> {
        let raw = self.take(1, field)?;
        Ok(raw[0])
    }

    pub fn peek(&self) -> Result<u8> {
        if self.remaining_size() == 0 {
            return Err(Error::field("request body ended while peeking"));
        }
        Ok(self.body[self.offset])
    }

    pub fn peek_at(&self, index: usize) -> Result<u8> {
        if index >= self.remaining_size() {
            return Err(Error::field("peek offset is outside the request body"));
        }
        Ok(self.body[self.offset + index])
    }

    pub fn optional_marker(&mut self, marker: u8) -> bool {
        if self.remaining_size() > 0 && self.body[self.offset] == marker {
            self.offset += 1;
            true
        } else {
            false
        }
    }

    pub fn mode(&mut self, field: &str) -> Result<Mode> {
        match self.byte(field)? {
            CHAR_ZERO => Ok(Mode::Off),
            CHAR_ONE => Ok(Mode::On),
            _ => Err(Error::field(format!(
                "field \"{field}\" must be the ASCII character '0' or '1'"
            ))),
        }
    }

    pub fn mode_byte(&mut self, field: &str) -> Result<u8> {
        Ok(match self.mode(field)? {
            Mode::Off => CHAR_ZERO,
            Mode::On => CHAR_ONE,
        })
    }

    pub fn expect(&mut self, expected: u8, field: &str) -> Result<()> {
        let got = self.byte(field)?;
        if got != expected {
            return Err(Error::field(format!(
                "field \"{field}\" has an unexpected value"
            )));
        }
        Ok(())
    }

    pub fn length_hex(&mut self, digits: usize, field: &str) -> Result<usize> {
        let raw = self.take(digits, field)?;
        let text = std::str::from_utf8(raw)
            .map_err(|_| Error::field(format!("field \"{field}\" is not valid text")))?;
        codec::parse_hex_length(text)
            .map_err(|_| Error::field(format!("field \"{field}\" is not a valid hex length")))
    }

    /// Read `length` data bytes in the requested input radix. Hex-encoded data
    /// occupies `2 * length` ASCII characters.
    pub fn data(&mut self, length: usize, hex_encoded: bool, field: &str) -> Result<Vec<u8>> {
        if !hex_encoded {
            return Ok(self.bytes(length, field)?.to_vec());
        }
        let chars = length
            .checked_mul(2)
            .ok_or_else(|| Error::field(format!("field \"{field}\" length overflows")))?;
        self.hex_bytes(chars, field)
    }

    pub fn remaining_hex_bytes(&mut self, field: &str) -> Result<Vec<u8>> {
        let text = std::str::from_utf8(self.remaining())
            .map_err(|_| Error::field(format!("field \"{field}\" is not valid text")))?;
        let decoded = codec::decode_hex(text)
            .map_err(|_| Error::field(format!("field \"{field}\" is not valid hexadecimal")))?;
        self.offset = self.body.len();
        Ok(decoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip_and_limits() {
        let frame = encode_frame(b"ND00").unwrap();
        assert_eq!(frame, vec![0x00, 0x04, b'N', b'D', b'0', b'0']);
        assert_eq!(decode_frame_length(&frame[..2]).unwrap(), 4);
        assert!(decode_frame_length(&[0xff, 0xff]).is_err());
        assert!(decode_frame_length(&[0x00]).is_err());
        assert!(encode_frame(&vec![0u8; 32768]).is_err());
    }

    #[test]
    fn parses_request_and_builds_response() {
        let req = parse_request(b"NC", 0).unwrap();
        assert_eq!(req.code_bytes(), b"NC");
        assert_eq!(&req.response_code, b"ND");
        assert_eq!(build_response(&req, Some(&[])), b"ND00");
        assert_eq!(build_response(&req, None), b"ND15");

        let req = parse_request(b"HEADA0hello", 4).unwrap();
        assert_eq!(req.head, b"HEAD");
        assert_eq!(req.code_bytes(), b"A0");
        assert_eq!(req.body, b"hello");

        assert!(parse_request(b"N", 0).is_err());
    }

    #[test]
    fn field_reader_named_reads() {
        let body = b"1001X0123456789abcdeffedcba9876543210008";
        let mut reader = FieldReader::new(body);
        assert_eq!(reader.mode("mode").unwrap(), Mode::On);
        assert_eq!(reader.text(3, "type").unwrap(), "001");
        assert!(reader.optional_marker(MARKER_DOUBLE_LENGTH));
        assert_eq!(reader.hex_bytes(32, "key").unwrap().len(), 16);
        assert_eq!(reader.length_hex(3, "length").unwrap(), 8);
        assert_eq!(reader.remaining_size(), 0);
    }

    #[test]
    fn field_reader_rejects_bad_input() {
        let mut reader = FieldReader::new(b"0zz");
        assert_eq!(reader.mode("mode").unwrap(), Mode::Off);
        assert!(reader.hex_bytes(8, "key").is_err());
        assert!(reader.mode("missing").is_err());
        assert!(FieldReader::new(b"0zz").length_hex(3, "length").is_err());
    }
}

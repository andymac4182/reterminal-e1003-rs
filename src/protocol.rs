//! OpenDisplay command builders and response validation.

use std::borrow::Cow;

use flate2::{Compress, Compression, FlushCompress};
use serde::Serialize;
use thiserror::Error;

pub const READ_CONFIG: u16 = 0x0040;
pub const WRITE_CONFIG: u16 = 0x0041;
pub const WRITE_CONFIG_CHUNK: u16 = 0x0042;
pub const READ_FIRMWARE: u16 = 0x0043;
pub const READ_MSD: u16 = 0x0044;
pub const REBOOT: u16 = 0x000f;
pub const DIRECT_WRITE_START: u16 = 0x0070;
pub const DIRECT_WRITE_DATA: u16 = 0x0071;
pub const DIRECT_WRITE_END: u16 = 0x0072;
pub const REFRESH_COMPLETE: u16 = 0x0073;
pub const REFRESH_TIMEOUT: u16 = 0x0074;
pub const CONFIG_CHUNK_SIZE: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RefreshMode {
    Full = 0,
    Fast = 1,
    Partial = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareVersion {
    pub major: u8,
    pub minor: u8,
    pub patch: u8,
    pub git_sha: String,
}

impl std::fmt::Display for FirmwareVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}.{}.{} ({})",
            self.major,
            self.minor,
            self.patch,
            escape_terminal_text(&self.git_sha)
        )
    }
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("response is too short: {0} bytes")]
    ShortResponse(usize),
    #[error("expected response for command 0x{expected:04x}, received {actual}")]
    UnexpectedResponse { expected: u16, actual: String },
    #[error("device rejected command 0x{command:04x} with error 0x{error:02x}")]
    Nack { command: u16, error: u8 },
    #[error("device requires authentication")]
    AuthenticationRequired,
    #[error("firmware version response contains invalid ASCII")]
    InvalidFirmwareSha,
    #[error("firmware version response is truncated")]
    TruncatedFirmware,
    #[error("zlib compression failed")]
    Compression,
}

/// Make untrusted text safe to include in human-readable terminal output.
///
/// Terminal controls plus invisible and bidirectional Unicode format controls
/// are rendered using Rust-style visible escapes, while ordinary Unicode text
/// is preserved. Structured serializers should use the original value so their
/// normal escaping and schema remain unchanged.
pub fn escape_terminal_text(value: &str) -> Cow<'_, str> {
    if !value.chars().any(requires_terminal_escape) {
        return Cow::Borrowed(value);
    }

    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if requires_terminal_escape(character) {
            escaped.extend(character.escape_default());
        } else {
            escaped.push(character);
        }
    }
    Cow::Owned(escaped)
}

/// Serialize JSON while neutralizing terminal-formatting Unicode that
/// `serde_json` intentionally leaves as UTF-8.
///
/// ASCII JSON syntax and whitespace plus ordinary Unicode remain unchanged,
/// and parsing the returned string produces the same value.
pub fn terminal_safe_json<T: Serialize + ?Sized>(
    value: &T,
    pretty: bool,
) -> Result<String, serde_json::Error> {
    let serialized = if pretty {
        serde_json::to_string_pretty(value)?
    } else {
        serde_json::to_string(value)?
    };
    Ok(escape_json_terminal_unicode(&serialized))
}

fn escape_json_terminal_unicode(serialized: &str) -> String {
    if !serialized.chars().any(json_unicode_needs_escape) {
        return serialized.to_owned();
    }

    let mut output = String::with_capacity(serialized.len());
    for character in serialized.chars() {
        if json_unicode_needs_escape(character) {
            let mut utf16 = [0_u16; 2];
            for unit in character.encode_utf16(&mut utf16) {
                push_json_unicode_escape(&mut output, *unit);
            }
        } else {
            output.push(character);
        }
    }
    output
}

fn json_unicode_needs_escape(character: char) -> bool {
    if character.is_ascii() {
        return false;
    }
    let mut encoded = [0_u8; 4];
    matches!(
        escape_terminal_text(character.encode_utf8(&mut encoded)),
        Cow::Owned(_)
    )
}

fn push_json_unicode_escape(output: &mut String, unit: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    output.push_str("\\u");
    for shift in [12, 8, 4, 0] {
        output.push(HEX[usize::from((unit >> shift) & 0x0f)] as char);
    }
}

fn requires_terminal_escape(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{00ad}'
                | '\u{061c}'
                | '\u{070f}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0001}'
                | '\u{e0020}'..='\u{e007f}'
        )
}

#[inline]
pub fn command(code: u16) -> [u8; 2] {
    code.to_be_bytes()
}

pub fn response_code(data: &[u8]) -> Result<u16, ProtocolError> {
    let bytes: [u8; 2] = data
        .get(..2)
        .ok_or(ProtocolError::ShortResponse(data.len()))?
        .try_into()
        .expect("slice length checked");
    Ok(u16::from_be_bytes(bytes) & 0x7fff)
}

pub fn validate_ack(data: &[u8], expected: u16) -> Result<(), ProtocolError> {
    if data.len() == 3 && data[2] == 0xfe {
        return Err(ProtocolError::AuthenticationRequired);
    }
    if data.len() >= 2 && data[0] == 0xff {
        return Err(ProtocolError::Nack {
            command: data[1] as u16,
            error: data.get(2).copied().unwrap_or(0xff),
        });
    }
    let actual = response_code(data)?;
    if actual != expected {
        return Err(ProtocolError::UnexpectedResponse {
            expected,
            actual: format!("0x{actual:04x} ({})", hex::encode(data)),
        });
    }
    Ok(())
}

pub fn parse_firmware(data: &[u8]) -> Result<FirmwareVersion, ProtocolError> {
    validate_ack(data, READ_FIRMWARE)?;
    if data.len() < 5 {
        return Err(ProtocolError::TruncatedFirmware);
    }
    let sha_len = data[4] as usize;
    let sha_end = 5 + sha_len;
    let sha = data
        .get(5..sha_end)
        .ok_or(ProtocolError::TruncatedFirmware)?;
    let git_sha = std::str::from_utf8(sha)
        .map_err(|_| ProtocolError::InvalidFirmwareSha)?
        .to_owned();
    Ok(FirmwareVersion {
        major: data[2],
        minor: data[3],
        patch: data.get(sha_end).copied().unwrap_or(0),
        git_sha,
    })
}

/// Make a zlib stream with the firmware-required 9-bit window.
pub fn compress_for_firmware(input: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let mut compressor = Compress::new_with_window_bits(Compression::new(6), true, 9);
    // `compress_vec` writes only into existing spare capacity.
    let mut output = Vec::with_capacity(input.len().saturating_add(64 * 1024));
    compressor
        .compress_vec(input, &mut output, FlushCompress::Finish)
        .map_err(|_| ProtocolError::Compression)?;
    Ok(output)
}

pub fn compressed_start(
    uncompressed_size: usize,
    compressed: &[u8],
    max_frame: usize,
) -> (Vec<u8>, &[u8]) {
    let inline = compressed.len().min(max_frame.saturating_sub(6));
    let mut packet = Vec::with_capacity(6 + inline);
    packet.extend_from_slice(&command(DIRECT_WRITE_START));
    packet.extend_from_slice(&(uncompressed_size as u32).to_le_bytes());
    packet.extend_from_slice(&compressed[..inline]);
    (packet, &compressed[inline..])
}

pub fn data_chunk(bytes: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(2 + bytes.len());
    packet.extend_from_slice(&command(DIRECT_WRITE_DATA));
    packet.extend_from_slice(bytes);
    packet
}

pub fn end(refresh: RefreshMode) -> [u8; 3] {
    let [hi, lo] = command(DIRECT_WRITE_END);
    [hi, lo, refresh as u8]
}

pub fn config_write_chunks(config: &[u8]) -> Vec<Vec<u8>> {
    if config.len() <= CONFIG_CHUNK_SIZE {
        let mut packet = command(WRITE_CONFIG).to_vec();
        packet.extend_from_slice(config);
        return vec![packet];
    }
    let mut packets = Vec::with_capacity(config.len().div_ceil(CONFIG_CHUNK_SIZE));
    let mut first = command(WRITE_CONFIG).to_vec();
    first.extend_from_slice(&(config.len() as u16).to_le_bytes());
    first.extend_from_slice(&config[..CONFIG_CHUNK_SIZE]);
    packets.push(first);
    for chunk in config[CONFIG_CHUNK_SIZE..].chunks(CONFIG_CHUNK_SIZE) {
        let mut packet = command(WRITE_CONFIG_CHUNK).to_vec();
        packet.extend_from_slice(chunk);
        packets.push(packet);
    }
    packets
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Decompress, FlushDecompress};

    #[test]
    fn terminal_text_escapes_lines_csi_and_osc_controls() {
        let newline = escape_terminal_text("device\nforged");
        assert_eq!(newline, r"device\nforged");
        assert!(!newline.contains('\n'));

        let csi = escape_terminal_text("safe\x1b[2Jforged");
        assert_eq!(csi, r"safe\u{1b}[2Jforged");
        assert!(!csi.contains('\x1b'));

        let osc8 = escape_terminal_text("\x1b]8;;https://example.invalid\x1b\\click\x1b]8;;\x1b\\");
        assert!(!osc8.contains('\x1b'));
        assert!(osc8.contains(r"\u{1b}]8;;https://example.invalid"));

        let osc52 = escape_terminal_text("\x1b]52;c;Zm9yZ2Vk\x07");
        assert!(!osc52.contains('\x1b'));
        assert!(!osc52.contains('\x07'));
        assert_eq!(osc52, r"\u{1b}]52;c;Zm9yZ2Vk\u{7}");

        let bidi_and_zero_width = escape_terminal_text("left\u{202e}right\u{200b}\u{2028}next");
        assert_eq!(
            bidi_and_zero_width,
            r"left\u{202e}right\u{200b}\u{2028}next"
        );
    }

    #[test]
    fn terminal_text_preserves_normal_unicode_without_allocating() {
        let value = "OpenDisplay — café";
        let escaped = escape_terminal_text(value);
        assert!(matches!(escaped, Cow::Borrowed(_)));
        assert_eq!(escaped, value);
    }

    #[test]
    fn terminal_safe_json_escapes_formatting_unicode_and_preserves_value() {
        let value = serde_json::json!({
            "label": "temperature café",
            "detail": "left\u{202e}spoof\u{200b}\u{2069}",
            "supplementary_format": "\u{1bca0}",
        });

        let json = terminal_safe_json(&value, false).unwrap();

        assert!(json.contains("temperature café"));
        assert!(json.contains(r"left\u202espoof\u200b\u2069"));
        assert!(json.contains(r"\ud82f\udca0"));
        assert!(!json.contains('\u{202e}'));
        assert!(!json.contains('\u{200b}'));
        assert!(!json.contains('\u{2069}'));
        assert!(!json.contains('\u{1bca0}'));
        assert!(!json.contains('\n'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json).unwrap(),
            value
        );
    }

    #[test]
    fn firmware_display_neutralizes_peer_supplied_sha_controls() {
        let firmware = FirmwareVersion {
            major: 1,
            minor: 2,
            patch: 3,
            git_sha: "sha\n\x1b[2J\x1b]52;c;Zm9yZ2Vk\x07".into(),
        };
        let rendered = firmware.to_string();
        assert!(!rendered.contains('\n'));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\x07'));
        assert!(rendered.contains(r"sha\n\u{1b}[2J"));
    }

    #[test]
    fn write_config_chunk_contract_matches_firmware() {
        let input = vec![0xa5; 401];
        let chunks = config_write_chunks(&input);
        assert_eq!(chunks.len(), 3);
        assert_eq!(&chunks[0][..4], &[0x00, 0x41, 0x91, 0x01]);
        assert_eq!(chunks[0].len(), 204);
        assert_eq!(chunks[1].len(), 202);
        assert_eq!(chunks[2].len(), 3);
    }

    #[test]
    fn compression_uses_a_valid_nine_bit_zlib_stream() {
        let input = vec![0x12; 10_000];
        let compressed = compress_for_firmware(&input).unwrap();
        // CINFO in the zlib CMF byte is window_bits - 8, therefore 1 for 9 bits.
        assert_eq!(compressed[0] >> 4, 1);
        let mut out = Vec::with_capacity(input.len());
        Decompress::new_with_window_bits(true, 9)
            .decompress_vec(&compressed, &mut out, FlushDecompress::Finish)
            .unwrap();
        assert_eq!(out, input);
    }
}

//! Lossless parsing and narrowly-scoped editing of OpenDisplay configuration data.
//!
//! OpenDisplay calls this format TLV, although packet payloads have implicit,
//! type-specific lengths rather than an encoded length field.  Keeping the
//! original container bytes is therefore important: it preserves reserved
//! fields, packet numbering/order, and packet types newer than this crate.

use std::fmt;
use std::ops::Range;

/// Maximum outer-container size accepted by current OpenDisplay firmware.
pub const MAX_CONFIG_SIZE: usize = 4096;

pub const E1003_PIXEL_WIDTH: u16 = 1872;
pub const E1003_PIXEL_HEIGHT: u16 = 1404;
pub const E1003_MONO_PANEL_IC: u16 = 3000;
pub const E1003_GRAYSCALE16_PANEL_IC: u16 = 3001;
pub const COLOR_SCHEME_MONO: u8 = 0;
pub const COLOR_SCHEME_GRAYSCALE16: u8 = 6;

const OUTER_HEADER_SIZE: usize = 3;
const TRAILING_CRC_SIZE: usize = 2;
const SINGLE_PACKET_HEADER_SIZE: usize = 2;

const PACKET_SYSTEM: u8 = 0x01;
const PACKET_MANUFACTURER: u8 = 0x02;
const PACKET_POWER: u8 = 0x04;
const PACKET_DISPLAY: u8 = 0x20;
const PACKET_LED: u8 = 0x21;
const PACKET_SENSOR: u8 = 0x23;
const PACKET_DATA_BUS: u8 = 0x24;
const PACKET_BINARY_INPUT: u8 = 0x25;
const PACKET_WIFI: u8 = 0x26;
const PACKET_SECURITY: u8 = 0x27;
const PACKET_TOUCH: u8 = 0x28;
const PACKET_BUZZER: u8 = 0x29;
const PACKET_NFC: u8 = 0x2a;
const PACKET_FLASH: u8 = 0x2b;
const PACKET_DATA_EXTENDED: u8 = 0x2c;

const MANUFACTURER_SIZE: usize = 22;
const DISPLAY_SIZE: usize = 46;
const WIFI_SIZE: usize = 160;
const LEGACY_WIFI_SIZE: usize = 65;
const SECURITY_SIZE: usize = 64;

const SEEED_MANUFACTURER_ID: u16 = 1;
const SEEED_RETERMINAL_E1003_BOARD_TYPE: u8 = 8;
const E1003_MONO_SIMPLE_DISPLAY_INDEX: u16 = 17;
const E1003_GRAYSCALE_SIMPLE_DISPLAY_INDEX: u16 = 18;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    TooShort {
        actual: usize,
    },
    TooLarge {
        actual: usize,
    },
    LengthMismatch {
        encoded: usize,
        actual: usize,
    },
    CrcMismatch {
        encoded: u16,
        calculated: u16,
    },
    TruncatedPacketHeader {
        offset: usize,
    },
    TruncatedPacket {
        packet_type: u8,
        offset: usize,
        needed: usize,
        remaining: usize,
    },
    MissingManufacturer,
    MultipleManufacturers,
    NotReterminalE1003 {
        manufacturer_id: u16,
        board_type: u8,
    },
    AmbiguousDisplays {
        count: usize,
    },
    UnsupportedE1003Display {
        panel_ic_type: u16,
        width: u16,
        height: u16,
        color_scheme: u8,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { actual } => {
                write!(f, "config is {actual} bytes; at least 5 bytes are required")
            }
            Self::TooLarge { actual } => {
                write!(
                    f,
                    "config is {actual} bytes; firmware limit is {MAX_CONFIG_SIZE}"
                )
            }
            Self::LengthMismatch { encoded, actual } => write!(
                f,
                "config length field is {encoded}, but the container has {actual} bytes"
            ),
            Self::CrcMismatch {
                encoded,
                calculated,
            } => write!(
                f,
                "config CRC mismatch: encoded 0x{encoded:04x}, calculated 0x{calculated:04x}"
            ),
            Self::TruncatedPacketHeader { offset } => {
                write!(f, "truncated config packet header at byte {offset}")
            }
            Self::TruncatedPacket {
                packet_type,
                offset,
                needed,
                remaining,
            } => write!(
                f,
                "config packet 0x{packet_type:02x} at byte {offset} needs {needed} payload bytes, only {remaining} remain"
            ),
            Self::MissingManufacturer => write!(f, "config has no manufacturer packet"),
            Self::MultipleManufacturers => {
                write!(f, "config has more than one manufacturer packet")
            }
            Self::NotReterminalE1003 {
                manufacturer_id,
                board_type,
            } => write!(
                f,
                "refusing to patch non-E1003 hardware (manufacturer {manufacturer_id}, board type {board_type})"
            ),
            Self::AmbiguousDisplays { count } => write!(
                f,
                "refusing to patch config with {count} display packets; exactly one is required"
            ),
            Self::UnsupportedE1003Display {
                panel_ic_type,
                width,
                height,
                color_scheme,
            } => write!(
                f,
                "refusing to patch unexpected E1003 display (panel {panel_ic_type}, {width}x{height}, color scheme {color_scheme})"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PacketLocation {
    number: u8,
    packet_type: u8,
    payload: Range<usize>,
}

/// An OpenDisplay outer config container, retaining every original byte.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigContainer {
    raw: Vec<u8>,
    packets: Vec<PacketLocation>,
    unparsed_tail: Option<Range<usize>>,
}

impl fmt::Debug for ConfigContainer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConfigContainer")
            .field("version", &self.version())
            .field("encoded_length", &self.encoded_length())
            .field("encoded_crc", &format_args!("0x{:04x}", self.encoded_crc()))
            .field("packet_count", &self.packets.len())
            .field("has_unparsed_tail", &self.unparsed_tail.is_some())
            .field("raw", &"[REDACTED: contains device credentials]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManufacturerSummary {
    pub packet_number: u8,
    pub manufacturer_id: u16,
    pub board_type: u8,
    pub board_revision: u8,
    pub simple_config_driver_index: u16,
    pub simple_config_display_index: u16,
    pub simple_config_power_index: u16,
    pub simple_config_configured_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplaySummary {
    pub packet_number: u8,
    pub instance_number: u8,
    pub display_technology: u8,
    pub panel_ic_type: u16,
    pub pixel_width: u16,
    pub pixel_height: u16,
    pub active_width_mm: u16,
    pub active_height_mm: u16,
    pub rotation: u8,
    pub partial_update_support: u8,
    pub color_scheme: u8,
    pub transmission_modes: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecuritySummary {
    pub packet_number: u8,
    pub encryption_enabled: bool,
    /// Whether the 16-byte key is non-zero.  The key itself is deliberately not exposed.
    pub key_configured: bool,
    pub session_timeout_seconds: u16,
    pub flags: u8,
    pub reset_pin: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiSummary {
    pub packet_number: u8,
    pub ssid: String,
    /// Credential presence only; the password is deliberately not exposed.
    pub password_configured: bool,
    pub encryption_type: u8,
    pub server_host: String,
    /// Raw configured base port.  Zero means the firmware default (2446).
    pub server_port: u16,
    pub legacy_layout: bool,
}

impl WifiSummary {
    /// Base LAN port after applying the firmware default for a zero config value.
    pub fn effective_plaintext_port(&self) -> u16 {
        if self.server_port == 0 {
            2446
        } else {
            self.server_port
        }
    }

    /// TLS-PSK listener port.  Current firmware binds it at base port + 1.
    pub fn effective_tls_port(&self) -> u16 {
        self.effective_plaintext_port().saturating_add(1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct E1003PatchReport {
    /// True when panel/color/partial-update bytes changed.
    pub display_changed: bool,
    /// True when the known toolbox mono preset index (17) was changed to 18.
    pub manufacturer_index_changed: bool,
}

impl ConfigContainer {
    /// Parse and CRC-validate an outer OpenDisplay config container.
    ///
    /// Both observed encodings of the first two bytes are accepted: a real total
    /// length, or `0x0000` as emitted by some older encoders.  An unknown packet
    /// type ends structural scanning, just as current firmware does; its bytes
    /// remain available through [`Self::unparsed_tail`] and survive round trips.
    pub fn parse(raw: impl AsRef<[u8]>) -> Result<Self, ConfigError> {
        let raw = raw.as_ref();
        if raw.len() < OUTER_HEADER_SIZE + TRAILING_CRC_SIZE {
            return Err(ConfigError::TooShort { actual: raw.len() });
        }
        if raw.len() > MAX_CONFIG_SIZE {
            return Err(ConfigError::TooLarge { actual: raw.len() });
        }

        let encoded_length = u16_le(raw, 0) as usize;
        if encoded_length != 0 && encoded_length != raw.len() {
            return Err(ConfigError::LengthMismatch {
                encoded: encoded_length,
                actual: raw.len(),
            });
        }

        let crc_offset = raw.len() - TRAILING_CRC_SIZE;
        let encoded_crc = u16_le(raw, crc_offset);
        let calculated_crc = calculate_config_crc(&raw[..crc_offset]);
        if encoded_crc != calculated_crc {
            return Err(ConfigError::CrcMismatch {
                encoded: encoded_crc,
                calculated: calculated_crc,
            });
        }

        let mut packets = Vec::new();
        let mut unparsed_tail = None;
        let mut offset = OUTER_HEADER_SIZE;
        while offset < crc_offset {
            if crc_offset - offset < SINGLE_PACKET_HEADER_SIZE {
                return Err(ConfigError::TruncatedPacketHeader { offset });
            }

            let packet_number = raw[offset];
            let packet_type = raw[offset + 1];
            let payload_start = offset + SINGLE_PACKET_HEADER_SIZE;
            let remaining = crc_offset - payload_start;
            let Some(mut payload_size) = packet_payload_size(packet_type) else {
                unparsed_tail = Some(offset..crc_offset);
                break;
            };

            // Some legacy configs used a final 65-byte Wi-Fi payload containing
            // only SSID/password/encryption.  It is identifiable only when final.
            if packet_type == PACKET_WIFI && remaining < WIFI_SIZE && remaining == LEGACY_WIFI_SIZE
            {
                payload_size = LEGACY_WIFI_SIZE;
            }

            if remaining < payload_size {
                return Err(ConfigError::TruncatedPacket {
                    packet_type,
                    offset,
                    needed: payload_size,
                    remaining,
                });
            }

            let payload_end = payload_start + payload_size;
            packets.push(PacketLocation {
                number: packet_number,
                packet_type,
                payload: payload_start..payload_end,
            });
            offset = payload_end;
        }

        Ok(Self {
            raw: raw.to_vec(),
            packets,
            unparsed_tail,
        })
    }

    pub fn version(&self) -> u8 {
        self.raw[2]
    }

    pub fn encoded_length(&self) -> u16 {
        u16_le(&self.raw, 0)
    }

    pub fn encoded_crc(&self) -> u16 {
        u16_le(&self.raw, self.raw.len() - TRAILING_CRC_SIZE)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.raw.clone()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.raw
    }

    /// Bytes beginning at the first unrecognized packet header, if present.
    pub fn unparsed_tail(&self) -> Option<&[u8]> {
        self.unparsed_tail
            .as_ref()
            .map(|range| &self.raw[range.clone()])
    }

    pub fn manufacturer_summary(&self) -> Option<ManufacturerSummary> {
        self.packets
            .iter()
            .find(|packet| packet.packet_type == PACKET_MANUFACTURER)
            .map(|packet| {
                let data = &self.raw[packet.payload.clone()];
                ManufacturerSummary {
                    packet_number: packet.number,
                    manufacturer_id: u16_le(data, 0),
                    board_type: data[2],
                    board_revision: data[3],
                    simple_config_driver_index: u16_le(data, 4),
                    simple_config_display_index: u16_le(data, 6),
                    simple_config_power_index: u16_le(data, 8),
                    simple_config_configured_at: u48_le(data, 10),
                }
            })
    }

    pub fn display_summaries(&self) -> Vec<DisplaySummary> {
        self.packets
            .iter()
            .filter(|packet| packet.packet_type == PACKET_DISPLAY)
            .map(|packet| {
                let data = &self.raw[packet.payload.clone()];
                DisplaySummary {
                    packet_number: packet.number,
                    instance_number: data[0],
                    display_technology: data[1],
                    panel_ic_type: u16_le(data, 2),
                    pixel_width: u16_le(data, 4),
                    pixel_height: u16_le(data, 6),
                    active_width_mm: u16_le(data, 8),
                    active_height_mm: u16_le(data, 10),
                    rotation: data[14],
                    partial_update_support: data[20],
                    color_scheme: data[21],
                    transmission_modes: data[22],
                }
            })
            .collect()
    }

    pub fn security_summary(&self) -> Option<SecuritySummary> {
        self.packets
            .iter()
            .find(|packet| packet.packet_type == PACKET_SECURITY)
            .map(|packet| {
                let data = &self.raw[packet.payload.clone()];
                let key_configured = data[1..17].iter().any(|&byte| byte != 0);
                SecuritySummary {
                    packet_number: packet.number,
                    encryption_enabled: data[0] != 0 && key_configured,
                    key_configured,
                    session_timeout_seconds: u16_le(data, 17),
                    flags: data[19],
                    reset_pin: data[20],
                }
            })
    }

    pub fn wifi_summary(&self) -> Option<WifiSummary> {
        self.packets
            .iter()
            .find(|packet| packet.packet_type == PACKET_WIFI)
            .map(|packet| {
                let data = &self.raw[packet.payload.clone()];
                let legacy_layout = data.len() == LEGACY_WIFI_SIZE;
                WifiSummary {
                    packet_number: packet.number,
                    ssid: c_string_lossy(&data[0..32]),
                    password_configured: data[32..64].iter().any(|&byte| byte != 0),
                    encryption_type: data[64],
                    server_host: if legacy_layout {
                        String::new()
                    } else {
                        c_string_lossy(&data[65..129])
                    },
                    // server_port is the one big-endian field in WifiConfig.
                    server_port: if legacy_layout {
                        0
                    } else {
                        u16::from_be_bytes([data[129], data[130]])
                    },
                    legacy_layout,
                }
            })
    }

    /// Convert the recognized Seeed reTerminal E1003 mono preset to native
    /// 16-level grayscale without rebuilding or reordering the config.
    ///
    /// The operation is idempotent.  It accepts only the Seeed manufacturer and
    /// board IDs, exactly one 1872x1404 display, and either the known mono tuple
    /// `(panel=3000, scheme=0)` or already-grayscale tuple `(3001, 6)`.
    /// Transmission modes, pins, rotation, credentials, keys, reserved bytes,
    /// packet order/numbers, and unknown trailing data are left untouched.
    pub fn patch_e1003_grayscale16(&mut self) -> Result<E1003PatchReport, ConfigError> {
        let manufacturers: Vec<_> = self
            .packets
            .iter()
            .filter(|packet| packet.packet_type == PACKET_MANUFACTURER)
            .cloned()
            .collect();
        let manufacturer = match manufacturers.as_slice() {
            [] => return Err(ConfigError::MissingManufacturer),
            [manufacturer] => manufacturer,
            _ => return Err(ConfigError::MultipleManufacturers),
        };

        let manufacturer_data = &self.raw[manufacturer.payload.clone()];
        let manufacturer_id = u16_le(manufacturer_data, 0);
        let board_type = manufacturer_data[2];
        if manufacturer_id != SEEED_MANUFACTURER_ID
            || board_type != SEEED_RETERMINAL_E1003_BOARD_TYPE
        {
            return Err(ConfigError::NotReterminalE1003 {
                manufacturer_id,
                board_type,
            });
        }

        let displays: Vec<_> = self
            .packets
            .iter()
            .filter(|packet| packet.packet_type == PACKET_DISPLAY)
            .cloned()
            .collect();
        let display = match displays.as_slice() {
            [display] => display,
            _ => {
                return Err(ConfigError::AmbiguousDisplays {
                    count: displays.len(),
                });
            }
        };

        let display_data = &self.raw[display.payload.clone()];
        let panel_ic_type = u16_le(display_data, 2);
        let width = u16_le(display_data, 4);
        let height = u16_le(display_data, 6);
        let color_scheme = display_data[21];
        let supported_tuple = (panel_ic_type == E1003_MONO_PANEL_IC
            && color_scheme == COLOR_SCHEME_MONO)
            || (panel_ic_type == E1003_GRAYSCALE16_PANEL_IC
                && color_scheme == COLOR_SCHEME_GRAYSCALE16);
        if width != E1003_PIXEL_WIDTH || height != E1003_PIXEL_HEIGHT || !supported_tuple {
            return Err(ConfigError::UnsupportedE1003Display {
                panel_ic_type,
                width,
                height,
                color_scheme,
            });
        }

        let display_changed = panel_ic_type != E1003_GRAYSCALE16_PANEL_IC
            || color_scheme != COLOR_SCHEME_GRAYSCALE16
            || display_data[20] != 0;

        let display_start = display.payload.start;
        self.raw[display_start + 2..display_start + 4]
            .copy_from_slice(&E1003_GRAYSCALE16_PANEL_IC.to_le_bytes());
        self.raw[display_start + 20] = 0;
        self.raw[display_start + 21] = COLOR_SCHEME_GRAYSCALE16;

        // Index 17 is specifically the bundled E1003 mono preset.  Preserve 0
        // or any custom/future preset index rather than making an unsafe guess.
        let manufacturer_index_offset = manufacturer.payload.start + 6;
        let old_index = u16_le(&self.raw, manufacturer_index_offset);
        let manufacturer_index_changed = old_index == E1003_MONO_SIMPLE_DISPLAY_INDEX;
        if manufacturer_index_changed {
            self.raw[manufacturer_index_offset..manufacturer_index_offset + 2]
                .copy_from_slice(&E1003_GRAYSCALE_SIMPLE_DISPLAY_INDEX.to_le_bytes());
        }

        if display_changed || manufacturer_index_changed {
            self.recalculate_crc();
        }

        Ok(E1003PatchReport {
            display_changed,
            manufacturer_index_changed,
        })
    }

    /// Recalculate the trailing config CRC in place.
    pub fn recalculate_crc(&mut self) {
        let crc_offset = self.raw.len() - TRAILING_CRC_SIZE;
        let crc = calculate_config_crc(&self.raw[..crc_offset]);
        self.raw[crc_offset..].copy_from_slice(&crc.to_le_bytes());
    }
}

/// Config-container CRC-16/CCITT-FALSE.
///
/// The trailing CRC bytes must not be included.  OpenDisplay's historical
/// encoder quirk is reproduced: the first two (length) bytes are fed as zero,
/// regardless of their actual value.
pub fn calculate_config_crc(data_without_crc: &[u8]) -> u16 {
    let mut crc = 0xffff_u16;
    for (index, &byte) in data_without_crc.iter().enumerate() {
        let byte = if index < 2 { 0 } else { byte };
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn packet_payload_size(packet_type: u8) -> Option<usize> {
    Some(match packet_type {
        PACKET_SYSTEM => 22,
        PACKET_MANUFACTURER => MANUFACTURER_SIZE,
        PACKET_POWER => 30,
        PACKET_DISPLAY => DISPLAY_SIZE,
        PACKET_LED => 22,
        PACKET_SENSOR => 30,
        PACKET_DATA_BUS => 30,
        PACKET_BINARY_INPUT => 30,
        PACKET_WIFI => WIFI_SIZE,
        PACKET_SECURITY => SECURITY_SIZE,
        PACKET_TOUCH | PACKET_BUZZER | PACKET_NFC | PACKET_FLASH => 32,
        PACKET_DATA_EXTENDED => 288,
        _ => return None,
    })
}

fn u16_le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn u48_le(data: &[u8], offset: usize) -> u64 {
    let mut bytes = [0_u8; 8];
    bytes[..6].copy_from_slice(&data[offset..offset + 6]);
    u64::from_le_bytes(bytes)
}

fn c_string_lossy(data: &[u8]) -> String {
    let end = data
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_packet(container: &mut Vec<u8>, number: u8, packet_type: u8, payload: &[u8]) {
        container.extend_from_slice(&[number, packet_type]);
        container.extend_from_slice(payload);
    }

    fn sanitized_fixture() -> Vec<u8> {
        let mut raw = vec![0, 0, 1];

        let mut manufacturer = [0_u8; MANUFACTURER_SIZE];
        manufacturer[0..2].copy_from_slice(&SEEED_MANUFACTURER_ID.to_le_bytes());
        manufacturer[2] = SEEED_RETERMINAL_E1003_BOARD_TYPE;
        manufacturer[3] = 1;
        manufacturer[4..6].copy_from_slice(&7_u16.to_le_bytes());
        manufacturer[6..8].copy_from_slice(&E1003_MONO_SIMPLE_DISPLAY_INDEX.to_le_bytes());
        manufacturer[8..10].copy_from_slice(&3_u16.to_le_bytes());
        manufacturer[10..16].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        manufacturer[16..].fill(0xa5); // reserved bytes must survive
        push_packet(&mut raw, 4, PACKET_MANUFACTURER, &manufacturer);

        let mut display = [0_u8; DISPLAY_SIZE];
        display[0] = 0;
        display[1] = 1;
        display[2..4].copy_from_slice(&E1003_MONO_PANEL_IC.to_le_bytes());
        display[4..6].copy_from_slice(&E1003_PIXEL_WIDTH.to_le_bytes());
        display[6..8].copy_from_slice(&E1003_PIXEL_HEIGHT.to_le_bytes());
        display[8..10].copy_from_slice(&209_u16.to_le_bytes());
        display[10..12].copy_from_slice(&157_u16.to_le_bytes());
        display[14] = 0;
        display[15..20].copy_from_slice(&[12, 13, 8, 10, 9]);
        display[20] = 1;
        display[21] = COLOR_SCHEME_MONO;
        display[22] = 0x19;
        display[23] = 7;
        display[24..31].fill(0xff);
        display[33..].fill(0x5a); // reserved bytes must survive
        push_packet(&mut raw, 9, PACKET_DISPLAY, &display);

        let mut wifi = [0_u8; WIFI_SIZE];
        wifi[0..9].copy_from_slice(b"test-net\0");
        wifi[32..42].copy_from_slice(b"fake-pass\0");
        wifi[64] = 3;
        wifi[65..78].copy_from_slice(b"display.test\0");
        wifi[129..131].copy_from_slice(&3555_u16.to_be_bytes());
        wifi[131..].fill(0x3c);
        push_packet(&mut raw, 12, PACKET_WIFI, &wifi);

        let mut security = [0_u8; SECURITY_SIZE];
        security[0] = 1;
        security[1..17].copy_from_slice(&[0x11; 16]); // synthetic, non-production key
        security[17..19].copy_from_slice(&600_u16.to_le_bytes());
        security[19] = 0x12;
        security[20] = 0xff;
        security[21..].fill(0x69);
        push_packet(&mut raw, 15, PACKET_SECURITY, &security);

        let total_length = raw.len() + TRAILING_CRC_SIZE;
        raw[0..2].copy_from_slice(&(total_length as u16).to_le_bytes());
        let crc = calculate_config_crc(&raw);
        raw.extend_from_slice(&crc.to_le_bytes());
        raw
    }

    #[test]
    fn parses_summaries_and_round_trips_losslessly() {
        let fixture = sanitized_fixture();
        let config = ConfigContainer::parse(&fixture).unwrap();

        assert_eq!(config.version(), 1);
        assert_eq!(usize::from(config.encoded_length()), fixture.len());
        assert_eq!(config.as_bytes(), fixture);
        assert_eq!(config.to_bytes(), fixture);
        assert!(config.unparsed_tail().is_none());

        let manufacturer = config.manufacturer_summary().unwrap();
        assert_eq!(manufacturer.packet_number, 4);
        assert_eq!(manufacturer.manufacturer_id, 1);
        assert_eq!(manufacturer.board_type, 8);
        assert_eq!(manufacturer.simple_config_driver_index, 7);
        assert_eq!(manufacturer.simple_config_display_index, 17);
        assert_eq!(manufacturer.simple_config_power_index, 3);
        assert_eq!(manufacturer.simple_config_configured_at, 0x0605_0403_0201);

        let displays = config.display_summaries();
        assert_eq!(displays.len(), 1);
        assert_eq!(displays[0].panel_ic_type, 3000);
        assert_eq!(
            (displays[0].pixel_width, displays[0].pixel_height),
            (1872, 1404)
        );
        assert_eq!(displays[0].partial_update_support, 1);
        assert_eq!(displays[0].transmission_modes, 0x19);

        let wifi = config.wifi_summary().unwrap();
        assert_eq!(wifi.ssid, "test-net");
        assert!(wifi.password_configured);
        assert_eq!(wifi.encryption_type, 3);
        assert_eq!(wifi.server_host, "display.test");
        assert_eq!(wifi.server_port, 3555);
        assert_eq!(wifi.effective_tls_port(), 3556);

        let security = config.security_summary().unwrap();
        assert!(security.encryption_enabled);
        assert!(security.key_configured);
        assert_eq!(security.session_timeout_seconds, 600);
        assert_eq!(security.flags, 0x12);
    }

    #[test]
    fn debug_output_redacts_raw_credentials() {
        let fixture = sanitized_fixture();
        let config = ConfigContainer::parse(fixture).unwrap();
        let debug = format!("{config:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("fake-pass"));
        assert!(!debug.contains("17, 17, 17, 17"));
    }

    #[test]
    fn patches_only_grayscale_fields_preset_index_and_crc() {
        let fixture = sanitized_fixture();
        let mut config = ConfigContainer::parse(&fixture).unwrap();
        let report = config.patch_e1003_grayscale16().unwrap();
        assert_eq!(
            report,
            E1003PatchReport {
                display_changed: true,
                manufacturer_index_changed: true,
            }
        );

        let patched = config.as_bytes();
        assert_eq!(patched.len(), fixture.len());
        let manufacturer = config.manufacturer_summary().unwrap();
        assert_eq!(manufacturer.simple_config_display_index, 18);
        let display = &config.display_summaries()[0];
        assert_eq!(display.panel_ic_type, 3001);
        assert_eq!(display.partial_update_support, 0);
        assert_eq!(display.color_scheme, 6);
        assert_eq!(display.transmission_modes, 0x19);

        let crc_offset = patched.len() - 2;
        assert_eq!(
            u16_le(patched, crc_offset),
            calculate_config_crc(&patched[..crc_offset])
        );

        // Locate every changed byte.  This proves credentials, keys, reserved
        // bytes, packet ordering/numbers, and the length field were preserved.
        let changed: Vec<_> = fixture
            .iter()
            .zip(patched)
            .enumerate()
            .filter_map(|(index, (before, after))| (before != after).then_some(index))
            .collect();
        let manufacturer_payload = config
            .packets
            .iter()
            .find(|packet| packet.packet_type == PACKET_MANUFACTURER)
            .unwrap()
            .payload
            .start;
        let display_payload = config
            .packets
            .iter()
            .find(|packet| packet.packet_type == PACKET_DISPLAY)
            .unwrap()
            .payload
            .start;
        let allowed = [
            manufacturer_payload + 6,
            manufacturer_payload + 7,
            display_payload + 2,
            display_payload + 3,
            display_payload + 20,
            display_payload + 21,
            crc_offset,
            crc_offset + 1,
        ];
        assert!(changed.iter().all(|index| allowed.contains(index)));
    }

    #[test]
    fn patch_is_idempotent() {
        let mut config = ConfigContainer::parse(sanitized_fixture()).unwrap();
        config.patch_e1003_grayscale16().unwrap();
        let once = config.to_bytes();
        let report = config.patch_e1003_grayscale16().unwrap();
        assert_eq!(
            report,
            E1003PatchReport {
                display_changed: false,
                manufacturer_index_changed: false,
            }
        );
        assert_eq!(config.as_bytes(), once);
    }

    #[test]
    fn preserves_custom_manufacturer_display_index() {
        let mut fixture = sanitized_fixture();
        let parsed = ConfigContainer::parse(&fixture).unwrap();
        let offset = parsed
            .packets
            .iter()
            .find(|packet| packet.packet_type == PACKET_MANUFACTURER)
            .unwrap()
            .payload
            .start
            + 6;
        fixture[offset..offset + 2].copy_from_slice(&99_u16.to_le_bytes());
        let crc_offset = fixture.len() - 2;
        let crc = calculate_config_crc(&fixture[..crc_offset]);
        fixture[crc_offset..].copy_from_slice(&crc.to_le_bytes());

        let mut config = ConfigContainer::parse(fixture).unwrap();
        let report = config.patch_e1003_grayscale16().unwrap();
        assert!(!report.manufacturer_index_changed);
        assert_eq!(
            config
                .manufacturer_summary()
                .unwrap()
                .simple_config_display_index,
            99
        );
    }

    #[test]
    fn refuses_wrong_hardware_without_mutating() {
        let mut fixture = sanitized_fixture();
        let parsed = ConfigContainer::parse(&fixture).unwrap();
        let offset = parsed
            .packets
            .iter()
            .find(|packet| packet.packet_type == PACKET_MANUFACTURER)
            .unwrap()
            .payload
            .start;
        fixture[offset] = 2;
        let crc_offset = fixture.len() - 2;
        let crc = calculate_config_crc(&fixture[..crc_offset]);
        fixture[crc_offset..].copy_from_slice(&crc.to_le_bytes());

        let mut config = ConfigContainer::parse(fixture).unwrap();
        let before = config.to_bytes();
        assert!(matches!(
            config.patch_e1003_grayscale16(),
            Err(ConfigError::NotReterminalE1003 { .. })
        ));
        assert_eq!(config.as_bytes(), before);
    }

    #[test]
    fn crc_ignores_the_encoded_length_but_covers_everything_else() {
        let fixture = sanitized_fixture();
        let crc_offset = fixture.len() - 2;
        let expected = calculate_config_crc(&fixture[..crc_offset]);
        let mut changed_length = fixture[..crc_offset].to_vec();
        changed_length[0..2].copy_from_slice(&0_u16.to_le_bytes());
        assert_eq!(calculate_config_crc(&changed_length), expected);
        changed_length[2] ^= 1;
        assert_ne!(calculate_config_crc(&changed_length), expected);
    }

    #[test]
    fn rejects_bad_crc_and_bad_length() {
        let mut bad_crc = sanitized_fixture();
        bad_crc[10] ^= 1;
        assert!(matches!(
            ConfigContainer::parse(bad_crc),
            Err(ConfigError::CrcMismatch { .. })
        ));

        let mut bad_length = sanitized_fixture();
        bad_length[0..2].copy_from_slice(&123_u16.to_le_bytes());
        assert!(matches!(
            ConfigContainer::parse(bad_length),
            Err(ConfigError::LengthMismatch { .. })
        ));
    }

    #[test]
    fn zero_length_header_and_unknown_tail_round_trip() {
        let mut raw = vec![0, 0, 1];
        let unknown = [7, 0xee, 1, 2, 3, 4, 5];
        raw.extend_from_slice(&unknown);
        let crc = calculate_config_crc(&raw);
        raw.extend_from_slice(&crc.to_le_bytes());

        let config = ConfigContainer::parse(&raw).unwrap();
        assert_eq!(config.encoded_length(), 0);
        assert_eq!(config.unparsed_tail(), Some(unknown.as_slice()));
        assert_eq!(config.into_bytes(), raw);
    }

    #[test]
    fn parses_legacy_wifi_when_it_is_the_final_packet() {
        let mut raw = vec![0, 0, 1];
        let mut wifi = [0_u8; LEGACY_WIFI_SIZE];
        wifi[..12].copy_from_slice(b"legacy-test\0");
        wifi[32..37].copy_from_slice(b"fake\0");
        wifi[64] = 2;
        push_packet(&mut raw, 0, PACKET_WIFI, &wifi);
        let total_length = raw.len() + 2;
        raw[0..2].copy_from_slice(&(total_length as u16).to_le_bytes());
        let crc = calculate_config_crc(&raw);
        raw.extend_from_slice(&crc.to_le_bytes());

        let config = ConfigContainer::parse(raw).unwrap();
        let wifi = config.wifi_summary().unwrap();
        assert!(wifi.legacy_layout);
        assert_eq!(wifi.ssid, "legacy-test");
        assert_eq!(wifi.server_port, 0);
        assert_eq!(wifi.effective_plaintext_port(), 2446);
    }
}

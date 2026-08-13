//! Opt-in smoke tests for a physical OpenDisplay device.
//!
//! These tests are ignored by default because they need the device on the same
//! LAN and its secret master key. They perform read-only commands only.
//!
//! ```text
//! OD_TEST_MASTER_KEY=<32 hex characters> \
//! OD_TEST_HOST=ODABC123.local \
//! OD_TEST_NAME=ODABC123 \
//! cargo test --test live_device -- --ignored --nocapture
//! ```

use std::error::Error;
use std::io;
use std::time::Duration;

use opendisplay::config::{
    COLOR_SCHEME_GRAYSCALE16, COLOR_SCHEME_MONO, ConfigContainer, E1003_GRAYSCALE16_PANEL_IC,
    E1003_MONO_PANEL_IC, E1003_PIXEL_HEIGHT, E1003_PIXEL_WIDTH,
};
use opendisplay::discover_lan;
use opendisplay::protocol::{READ_CONFIG, READ_FIRMWARE, command, parse_firmware, response_code};
use opendisplay::transport::{LanTransport, Transport};
use zeroize::Zeroizing;

const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
const CONFIG_CHUNK_TIMEOUT: Duration = Duration::from_secs(5);

fn test_host() -> String {
    std::env::var("OD_TEST_HOST").unwrap_or_else(|_| "ODABC123.local".to_owned())
}

fn test_name() -> String {
    std::env::var("OD_TEST_NAME").unwrap_or_else(|_| "ODABC123".to_owned())
}

fn test_master_key() -> Result<Zeroizing<[u8; 16]>, Box<dyn Error>> {
    let encoded = std::env::var("OD_TEST_MASTER_KEY").map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "set OD_TEST_MASTER_KEY to the device's 32-hex-character master key",
        )
    })?;
    let mut key = Zeroizing::new([0_u8; 16]);
    hex::decode_to_slice(encoded.trim(), key.as_mut()).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("OD_TEST_MASTER_KEY must be exactly 32 hexadecimal characters: {error}"),
        )
    })?;
    Ok(key)
}

fn protocol_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn payload_after_echo(frame: &[u8], expected_command: u16) -> Result<&[u8], Box<dyn Error>> {
    let actual = response_code(frame)?;
    if actual != expected_command {
        return Err(protocol_error(format!(
            "expected response 0x{expected_command:04x}, received 0x{actual:04x}"
        ))
        .into());
    }
    frame
        .get(2..)
        .ok_or_else(|| protocol_error("response is missing its command echo"))
        .map_err(Into::into)
}

/// Read and reassemble the firmware's chunked READ_CONFIG response.
async fn read_config(transport: &mut impl Transport) -> Result<Vec<u8>, Box<dyn Error>> {
    transport.write_command(&command(READ_CONFIG)).await?;

    // First chunk body: [chunk_number:2][total_length:2][config bytes...].
    let first_frame = transport.read_response(RESPONSE_TIMEOUT).await?;
    let first = payload_after_echo(&first_frame, READ_CONFIG)?;
    if first.len() < 4 {
        return Err(protocol_error(format!(
            "first config chunk is only {} bytes; expected at least 4",
            first.len()
        ))
        .into());
    }
    let total_length = u16::from_le_bytes([first[2], first[3]]) as usize;
    if total_length == 0 || total_length > opendisplay::config::MAX_CONFIG_SIZE {
        return Err(protocol_error(format!(
            "device announced invalid config length {total_length}"
        ))
        .into());
    }
    let mut config = first[4..].to_vec();

    // Later chunk bodies: [chunk_number:2][config bytes...]. Firmware currently
    // sends at most 96 bytes per frame; the loop is governed by total_length so
    // it remains compatible if that implementation detail changes.
    while config.len() < total_length {
        let frame = transport.read_response(CONFIG_CHUNK_TIMEOUT).await?;
        let chunk = payload_after_echo(&frame, READ_CONFIG)?;
        let data = chunk
            .get(2..)
            .ok_or_else(|| protocol_error("config continuation is missing its chunk number"))?;
        if data.is_empty() {
            return Err(protocol_error(format!(
                "config transfer stalled at {}/{} bytes",
                config.len(),
                total_length
            ))
            .into());
        }
        config.extend_from_slice(data);
        if config.len() > total_length {
            return Err(protocol_error(format!(
                "config transfer exceeded announced size: {}/{} bytes",
                config.len(),
                total_length
            ))
            .into());
        }
    }

    Ok(config)
}

#[tokio::test]
#[ignore = "requires a physical OpenDisplay device and OD_TEST_MASTER_KEY"]
async fn discover_and_read_reterminal_e1003_over_tls() -> Result<(), Box<dyn Error>> {
    let host = test_host();
    let name = test_name();

    let discovered = discover_lan(DISCOVERY_TIMEOUT).await?;
    let advertised = discovered
        .iter()
        .find(|device| device.name.eq_ignore_ascii_case(&name))
        .ok_or_else(|| {
            protocol_error(format!(
                "{name} was not found by mDNS; discovered {:?}",
                discovered
                    .iter()
                    .map(|device| device.name.as_str())
                    .collect::<Vec<_>>()
            ))
        })?;
    assert!(advertised.tls, "device must advertise TLS-PSK support");
    assert_eq!(advertised.protocol_version.as_deref(), Some("2.2"));
    assert!(advertised.port > 0);

    let master_key = test_master_key()?;
    let mut transport = LanTransport::tls_master_key_at(&host, advertised.port, &master_key)
        .with_operation_timeout(CONNECT_TIMEOUT);
    transport.connect().await?;
    assert!(transport.is_connected());

    let firmware_frame = transport
        .request(&command(READ_FIRMWARE), RESPONSE_TIMEOUT)
        .await?;
    let firmware = parse_firmware(&firmware_frame)?;
    assert!(firmware.major >= 2, "unexpected firmware {firmware}");
    assert!(!firmware.git_sha.is_empty(), "firmware SHA is empty");

    let config_bytes = read_config(&mut transport).await?;
    let config = ConfigContainer::parse(&config_bytes)?;
    let manufacturer = config
        .manufacturer_summary()
        .ok_or_else(|| protocol_error("config has no manufacturer packet"))?;
    assert_eq!(manufacturer.manufacturer_id, 1, "expected Seeed Studio");
    assert_eq!(manufacturer.board_type, 8, "expected reTerminal E1003");

    let displays = config.display_summaries();
    assert_eq!(displays.len(), 1, "expected exactly one E1003 panel");
    let display = &displays[0];
    assert_eq!(display.pixel_width, E1003_PIXEL_WIDTH);
    assert_eq!(display.pixel_height, E1003_PIXEL_HEIGHT);
    assert!(
        matches!(
            (display.panel_ic_type, display.color_scheme),
            (E1003_MONO_PANEL_IC, COLOR_SCHEME_MONO)
                | (E1003_GRAYSCALE16_PANEL_IC, COLOR_SCHEME_GRAYSCALE16)
        ),
        "unexpected E1003 panel/color configuration: panel={}, scheme={}",
        display.panel_ic_type,
        display.color_scheme
    );

    let security = config
        .security_summary()
        .ok_or_else(|| protocol_error("config has no security packet"))?;
    assert!(security.encryption_enabled);
    assert!(security.key_configured);

    transport.disconnect().await?;
    assert!(!transport.is_connected());

    eprintln!(
        "verified {} at {}: firmware {}, {}x{}, panel {}, scheme {}",
        advertised.name,
        host,
        firmware,
        display.pixel_width,
        display.pixel_height,
        display.panel_ic_type,
        display.color_scheme
    );
    Ok(())
}

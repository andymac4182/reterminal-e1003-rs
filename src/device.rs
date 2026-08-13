//! High-level OpenDisplay client operations.

use std::time::Duration;

use serde::Serialize;
use thiserror::Error;
use tokio::time::Instant;

use crate::config::{
    COLOR_SCHEME_GRAYSCALE16, ConfigContainer, ConfigError, DisplaySummary,
    E1003_GRAYSCALE16_PANEL_IC, E1003_PIXEL_HEIGHT, E1003_PIXEL_WIDTH,
};
use crate::image::{E1003_FRAME_BYTES, PreparedImage};
use crate::protocol::{
    self, DIRECT_WRITE_DATA, DIRECT_WRITE_END, DIRECT_WRITE_START, FirmwareVersion, ProtocolError,
    READ_CONFIG, READ_FIRMWARE, REFRESH_COMPLETE, REFRESH_TIMEOUT, RefreshMode, WRITE_CONFIG,
    WRITE_CONFIG_CHUNK,
};
use crate::transport::{Transport, TransportError};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const CONFIG_TIMEOUT: Duration = Duration::from_secs(30);
const START_TIMEOUT: Duration = Duration::from_secs(90);
const DATA_TIMEOUT: Duration = Duration::from_secs(30);
const END_TIMEOUT: Duration = Duration::from_secs(90);
const REFRESH_TIMEOUT_DURATION: Duration = Duration::from_secs(180);
/// Maximum wall-clock time for a complete chunked configuration read.
pub const DEFAULT_CONFIG_OPERATION_DEADLINE: Duration = Duration::from_secs(45);
/// Maximum wall-clock time for compression, transfer, fallback, and refresh.
pub const DEFAULT_UPLOAD_OPERATION_DEADLINE: Duration = Duration::from_secs(20 * 60);
/// Firmware currently emits at most 96 config bytes per continuation. This
/// bound still accepts a maximum-size config fragmented into 64-byte chunks.
pub const MAX_CONFIG_CONTINUATION_CHUNKS: usize = 64;

#[derive(Debug, Error)]
pub enum DeviceError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("device has not been connected and interrogated")]
    NotInterrogated,
    #[error("config response is malformed: {0}")]
    MalformedConfig(&'static str),
    #[error("config chunks arrived out of order: expected {expected}, got {actual}")]
    ConfigChunkOrder { expected: u16, actual: u16 },
    #[error("config response exceeded the declared {declared} bytes")]
    ConfigOverflow { declared: usize },
    #[error("config response exceeded {maximum} continuation chunks")]
    TooManyConfigChunks { maximum: usize },
    #[error("{operation} exceeded its {duration:?} whole-operation deadline")]
    OperationDeadlineExceeded {
        operation: &'static str,
        duration: Duration,
    },
    #[error("device display is not configured for native E1003 grayscale: {0}")]
    NotE1003Grayscale(String),
    #[error("frame has {actual} bytes; E1003 grayscale requires {expected}")]
    InvalidFrameSize { actual: usize, expected: usize },
    #[error("device timed out while refreshing the display")]
    RefreshTimeout,
    #[error("compressed upload was rejected and the uncompressed fallback also failed")]
    UploadFallbackFailed,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceInfo {
    pub firmware: String,
    pub firmware_sha: String,
    pub width: u16,
    pub height: u16,
    pub panel_ic_type: u16,
    pub color_scheme: u8,
    pub rotation: u8,
    pub partial_update_support: u8,
    pub transmission_modes: u8,
    pub manufacturer_id: Option<u16>,
    pub board_type: Option<u8>,
    pub board_revision: Option<u8>,
    pub encryption_enabled: Option<bool>,
    pub wifi_ssid: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct UploadOptions {
    pub compress: bool,
    pub refresh_mode: RefreshMode,
}

impl Default for UploadOptions {
    fn default() -> Self {
        Self {
            compress: true,
            refresh_mode: RefreshMode::Full,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UploadReport {
    pub frame_bytes: usize,
    pub wire_image_bytes: usize,
    pub chunks: usize,
    pub compressed: bool,
    pub elapsed_ms: u128,
}

/// A serialized high-level client over any OpenDisplay transport.
pub struct Device<T: Transport> {
    transport: T,
    firmware: Option<FirmwareVersion>,
    config: Option<ConfigContainer>,
    config_operation_deadline: Duration,
    upload_operation_deadline: Duration,
}

impl<T: Transport> Device<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            firmware: None,
            config: None,
            config_operation_deadline: DEFAULT_CONFIG_OPERATION_DEADLINE,
            upload_operation_deadline: DEFAULT_UPLOAD_OPERATION_DEADLINE,
        }
    }

    /// Override whole-operation deadlines, primarily for constrained links and
    /// deterministic tests. These are distinct from each transport's per-I/O
    /// timeout and bound the cumulative operation.
    #[must_use]
    pub fn with_operation_deadlines(
        mut self,
        config_operation_deadline: Duration,
        upload_operation_deadline: Duration,
    ) -> Self {
        self.config_operation_deadline = config_operation_deadline;
        self.upload_operation_deadline = upload_operation_deadline;
        self
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn config(&self) -> Option<&ConfigContainer> {
        self.config.as_ref()
    }

    pub fn firmware(&self) -> Option<&FirmwareVersion> {
        self.firmware.as_ref()
    }

    pub async fn connect(&mut self) -> Result<(), DeviceError> {
        self.transport.connect().await?;
        Ok(())
    }

    pub async fn disconnect(&mut self) -> Result<(), DeviceError> {
        self.transport.disconnect().await?;
        Ok(())
    }

    pub async fn read_firmware(&mut self) -> Result<FirmwareVersion, DeviceError> {
        let response = self
            .transport
            .request(&protocol::command(READ_FIRMWARE), COMMAND_TIMEOUT)
            .await?;
        let firmware = protocol::parse_firmware(&response)?;
        self.firmware = Some(firmware.clone());
        Ok(firmware)
    }

    pub async fn read_config(&mut self) -> Result<ConfigContainer, DeviceError> {
        let operation =
            OperationDeadline::new("configuration read", self.config_operation_deadline);
        match tokio::time::timeout_at(operation.at, self.read_config_before(operation)).await {
            Ok(result) => result,
            Err(_) => Err(operation.error()),
        }
    }

    async fn read_config_before(
        &mut self,
        operation: OperationDeadline,
    ) -> Result<ConfigContainer, DeviceError> {
        self.transport
            .write_command(&protocol::command(READ_CONFIG))
            .await?;

        let first = self
            .transport
            .read_response(operation.remaining(CONFIG_TIMEOUT)?)
            .await?;
        protocol::validate_ack(&first, READ_CONFIG)?;
        if first.len() < 6 {
            return Err(DeviceError::MalformedConfig(
                "first chunk is shorter than 6 bytes",
            ));
        }
        let chunk_number = u16::from_le_bytes([first[2], first[3]]);
        if chunk_number != 0 {
            return Err(DeviceError::ConfigChunkOrder {
                expected: 0,
                actual: chunk_number,
            });
        }
        let total = u16::from_le_bytes([first[4], first[5]]) as usize;
        if !(5..=crate::config::MAX_CONFIG_SIZE).contains(&total) {
            return Err(DeviceError::MalformedConfig(
                "declared config length is invalid",
            ));
        }
        let mut bytes = first[6..].to_vec();
        let mut expected_chunk = 1_u16;
        let mut continuation_chunks = 0_usize;
        while bytes.len() < total {
            if continuation_chunks >= MAX_CONFIG_CONTINUATION_CHUNKS {
                return Err(DeviceError::TooManyConfigChunks {
                    maximum: MAX_CONFIG_CONTINUATION_CHUNKS,
                });
            }
            let response = self
                .transport
                .read_response(operation.remaining(CONFIG_TIMEOUT)?)
                .await?;
            protocol::validate_ack(&response, READ_CONFIG)?;
            if response.len() < 4 {
                return Err(DeviceError::MalformedConfig(
                    "continuation chunk is shorter than 4 bytes",
                ));
            }
            let actual = u16::from_le_bytes([response[2], response[3]]);
            if actual != expected_chunk {
                return Err(DeviceError::ConfigChunkOrder {
                    expected: expected_chunk,
                    actual,
                });
            }
            if response.len() == 4 {
                return Err(DeviceError::MalformedConfig(
                    "continuation chunk contains no data",
                ));
            }
            bytes.extend_from_slice(&response[4..]);
            if bytes.len() > total + self.transport.max_frame() {
                return Err(DeviceError::ConfigOverflow { declared: total });
            }
            continuation_chunks += 1;
            expected_chunk = expected_chunk.wrapping_add(1);
        }
        bytes.truncate(total);
        let config = ConfigContainer::parse(bytes)?;
        self.config = Some(config.clone());
        Ok(config)
    }

    pub async fn interrogate(&mut self) -> Result<DeviceInfo, DeviceError> {
        if !self.transport.is_connected() {
            self.connect().await?;
        }
        let firmware = self.read_firmware().await?;
        let config = self.read_config().await?;
        let display = exactly_one_display(&config)?;
        let manufacturer = config.manufacturer_summary();
        let security = config.security_summary();
        let wifi = config.wifi_summary();
        Ok(DeviceInfo {
            firmware: format!("{}.{}.{}", firmware.major, firmware.minor, firmware.patch),
            firmware_sha: firmware.git_sha,
            width: display.pixel_width,
            height: display.pixel_height,
            panel_ic_type: display.panel_ic_type,
            color_scheme: display.color_scheme,
            rotation: display.rotation,
            partial_update_support: display.partial_update_support,
            transmission_modes: display.transmission_modes,
            manufacturer_id: manufacturer.as_ref().map(|m| m.manufacturer_id),
            board_type: manufacturer.as_ref().map(|m| m.board_type),
            board_revision: manufacturer.as_ref().map(|m| m.board_revision),
            encryption_enabled: security.as_ref().map(|s| s.encryption_enabled),
            wifi_ssid: wifi.map(|w| w.ssid),
        })
    }

    /// Write an already validated config, preserving its bytes exactly.
    pub async fn write_config(&mut self, config: &ConfigContainer) -> Result<(), DeviceError> {
        for (index, packet) in protocol::config_write_chunks(config.as_bytes())
            .into_iter()
            .enumerate()
        {
            let expected = if index == 0 {
                WRITE_CONFIG
            } else {
                WRITE_CONFIG_CHUNK
            };
            let response = self.transport.request(&packet, COMMAND_TIMEOUT).await?;
            protocol::validate_ack(&response, expected)?;
        }
        self.config = Some(config.clone());
        Ok(())
    }

    /// Reboot immediately. Firmware intentionally sends no ACK.
    pub async fn reboot(&mut self) -> Result<(), DeviceError> {
        self.transport
            .write_command(&protocol::command(protocol::REBOOT))
            .await?;
        // The peer closes asynchronously; discard our side without requiring a
        // graceful TLS close_notify from a resetting MCU.
        let _ = self.transport.disconnect().await;
        Ok(())
    }

    pub async fn upload_prepared(
        &mut self,
        prepared: &PreparedImage,
        options: UploadOptions,
        progress: Option<&mut dyn FnMut(usize, usize)>,
    ) -> Result<UploadReport, DeviceError> {
        if prepared.width != E1003_PIXEL_WIDTH as u32
            || prepared.height != E1003_PIXEL_HEIGHT as u32
        {
            return Err(DeviceError::InvalidFrameSize {
                actual: prepared.frame.len(),
                expected: E1003_FRAME_BYTES,
            });
        }
        self.upload_frame(&prepared.frame, options, progress).await
    }

    pub async fn upload_frame(
        &mut self,
        frame: &[u8],
        options: UploadOptions,
        mut progress: Option<&mut dyn FnMut(usize, usize)>,
    ) -> Result<UploadReport, DeviceError> {
        if frame.len() != E1003_FRAME_BYTES {
            return Err(DeviceError::InvalidFrameSize {
                actual: frame.len(),
                expected: E1003_FRAME_BYTES,
            });
        }
        let config = self.config.as_ref().ok_or(DeviceError::NotInterrogated)?;
        ensure_e1003_grayscale(config)?;
        if options.refresh_mode != RefreshMode::Full {
            return Err(DeviceError::NotE1003Grayscale(
                "16-level grayscale supports full refresh only".to_owned(),
            ));
        }

        let operation = OperationDeadline::new("image upload", self.upload_operation_deadline);
        match tokio::time::timeout_at(
            operation.at,
            self.upload_frame_before(frame, options, &mut progress, operation),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(operation.error()),
        }
    }

    async fn upload_frame_before(
        &mut self,
        frame: &[u8],
        options: UploadOptions,
        progress: &mut Option<&mut dyn FnMut(usize, usize)>,
        operation: OperationDeadline,
    ) -> Result<UploadReport, DeviceError> {
        let started = Instant::now();
        if options.compress {
            let compressed = protocol::compress_for_firmware(frame)?;
            operation.remaining(operation.duration)?;
            if !compressed.is_empty() && compressed.len() < frame.len() {
                match self
                    .upload_bytes(
                        frame,
                        &compressed,
                        true,
                        options.refresh_mode,
                        progress,
                        operation,
                    )
                    .await
                {
                    Ok((chunks, wire_image_bytes)) => {
                        return Ok(UploadReport {
                            frame_bytes: frame.len(),
                            wire_image_bytes,
                            chunks,
                            compressed: true,
                            elapsed_ms: started.elapsed().as_millis(),
                        });
                    }
                    Err(DeviceError::Protocol(ProtocolError::Nack { command, .. }))
                        if command == 0x70 || command == 0xff =>
                    {
                        tracing::warn!("compressed upload rejected; retrying uncompressed");
                    }
                    Err(error) => return Err(error),
                }
            }
        }

        let (chunks, wire_image_bytes) = self
            .upload_bytes(
                frame,
                frame,
                false,
                options.refresh_mode,
                progress,
                operation,
            )
            .await?;
        Ok(UploadReport {
            frame_bytes: frame.len(),
            wire_image_bytes,
            chunks,
            compressed: false,
            elapsed_ms: started.elapsed().as_millis(),
        })
    }

    async fn upload_bytes(
        &mut self,
        uncompressed: &[u8],
        wire_image: &[u8],
        compressed: bool,
        refresh: RefreshMode,
        progress: &mut Option<&mut dyn FnMut(usize, usize)>,
        operation: OperationDeadline,
    ) -> Result<(usize, usize), DeviceError> {
        let max_frame = self.transport.max_frame();
        let (start, remaining) = if compressed {
            let (start, remaining) =
                protocol::compressed_start(uncompressed.len(), wire_image, max_frame);
            (start, remaining)
        } else {
            (protocol::command(DIRECT_WRITE_START).to_vec(), wire_image)
        };

        operation.remaining(operation.duration)?;
        self.transport.write_command(&start).await?;
        let start_ack = self
            .transport
            .read_response(operation.remaining(START_TIMEOUT)?)
            .await?;
        protocol::validate_ack(&start_ack, DIRECT_WRITE_START)?;

        let inline = wire_image.len() - remaining.len();
        let mut sent = inline;
        let mut chunks = usize::from(inline > 0);
        if let Some(callback) = progress.as_deref_mut() {
            callback(sent, wire_image.len());
        }
        let chunk_capacity = max_frame.saturating_sub(2);
        for chunk in remaining.chunks(chunk_capacity) {
            let packet = protocol::data_chunk(chunk);
            operation.remaining(operation.duration)?;
            self.transport
                .write_command_without_response(&packet)
                .await?;
            sent += chunk.len();
            chunks += 1;
            if let Some(callback) = progress.as_deref_mut() {
                callback(sent, wire_image.len());
            }
            let ack = self
                .transport
                .read_response(operation.remaining(DATA_TIMEOUT)?)
                .await?;
            let code = protocol::response_code(&ack)?;
            if code == DIRECT_WRITE_END {
                // Raw full-frame uploads auto-complete as soon as the exact
                // configured framebuffer size arrives.
                return self
                    .await_refresh(chunks, wire_image.len(), operation)
                    .await;
            }
            protocol::validate_ack(&ack, DIRECT_WRITE_DATA)?;
        }

        operation.remaining(operation.duration)?;
        self.transport
            .write_command(&protocol::end(refresh))
            .await?;
        let end_ack = self
            .transport
            .read_response(operation.remaining(END_TIMEOUT)?)
            .await?;
        protocol::validate_ack(&end_ack, DIRECT_WRITE_END)?;
        self.await_refresh(chunks, wire_image.len(), operation)
            .await
    }

    async fn await_refresh(
        &mut self,
        chunks: usize,
        wire_bytes: usize,
        operation: OperationDeadline,
    ) -> Result<(usize, usize), DeviceError> {
        let response = self
            .transport
            .read_response(operation.remaining(REFRESH_TIMEOUT_DURATION)?)
            .await?;
        match protocol::response_code(&response)? {
            REFRESH_COMPLETE => Ok((chunks, wire_bytes)),
            REFRESH_TIMEOUT => Err(DeviceError::RefreshTimeout),
            actual => Err(DeviceError::Protocol(ProtocolError::UnexpectedResponse {
                expected: REFRESH_COMPLETE,
                actual: format!("0x{actual:04x} ({})", hex::encode(response)),
            })),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct OperationDeadline {
    at: Instant,
    operation: &'static str,
    duration: Duration,
}

impl OperationDeadline {
    fn new(operation: &'static str, duration: Duration) -> Self {
        Self {
            at: Instant::now() + duration,
            operation,
            duration,
        }
    }

    fn remaining(self, phase_limit: Duration) -> Result<Duration, DeviceError> {
        let remaining = self.at.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(self.error());
        }
        Ok(remaining.min(phase_limit))
    }

    fn error(self) -> DeviceError {
        DeviceError::OperationDeadlineExceeded {
            operation: self.operation,
            duration: self.duration,
        }
    }
}

fn exactly_one_display(config: &ConfigContainer) -> Result<DisplaySummary, DeviceError> {
    let displays = config.display_summaries();
    match displays.as_slice() {
        [display] => Ok(display.clone()),
        [] => Err(DeviceError::MalformedConfig("no display packet")),
        _ => Err(DeviceError::MalformedConfig(
            "multiple display packets are not supported by this client",
        )),
    }
}

fn ensure_e1003_grayscale(config: &ConfigContainer) -> Result<(), DeviceError> {
    let display = exactly_one_display(config)?;
    if display.panel_ic_type != E1003_GRAYSCALE16_PANEL_IC
        || display.color_scheme != COLOR_SCHEME_GRAYSCALE16
        || display.pixel_width != E1003_PIXEL_WIDTH
        || display.pixel_height != E1003_PIXEL_HEIGHT
        || display.partial_update_support != 0
    {
        return Err(DeviceError::NotE1003Grayscale(format!(
            "panel={}, scheme={}, size={}x{}, partial={}",
            display.panel_ic_type,
            display.color_scheme,
            display.pixel_width,
            display.pixel_height,
            display.partial_update_support
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;

    use async_trait::async_trait;

    use crate::config::calculate_config_crc;

    use super::*;

    #[derive(Debug)]
    struct TimedMockTransport {
        responses: VecDeque<Vec<u8>>,
        response_delay: Duration,
        response_timeouts: Vec<Duration>,
        writes: Vec<Vec<u8>>,
        maximum_frame: usize,
    }

    impl TimedMockTransport {
        fn new(responses: impl IntoIterator<Item = Vec<u8>>, response_delay: Duration) -> Self {
            Self {
                responses: responses.into_iter().collect(),
                response_delay,
                response_timeouts: Vec::new(),
                writes: Vec::new(),
                maximum_frame: 4096,
            }
        }
    }

    #[async_trait]
    impl Transport for TimedMockTransport {
        async fn connect(&mut self) -> Result<(), TransportError> {
            Ok(())
        }

        async fn disconnect(&mut self) -> Result<(), TransportError> {
            Ok(())
        }

        fn is_connected(&self) -> bool {
            true
        }

        fn max_frame(&self) -> usize {
            self.maximum_frame
        }

        fn supports_write_without_response(&self) -> bool {
            true
        }

        async fn write_command(&mut self, payload: &[u8]) -> Result<(), TransportError> {
            self.writes.push(payload.to_vec());
            Ok(())
        }

        async fn read_response(
            &mut self,
            response_timeout: Duration,
        ) -> Result<Vec<u8>, TransportError> {
            self.response_timeouts.push(response_timeout);
            tokio::time::sleep(self.response_delay).await;
            self.responses
                .pop_front()
                .ok_or_else(|| TransportError::Io {
                    operation: "mock response",
                    source: io::Error::new(io::ErrorKind::UnexpectedEof, "no queued response"),
                })
        }
    }

    fn first_config_chunk(total: usize, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x00, 0x40, 0x00, 0x00];
        frame.extend_from_slice(&(total as u16).to_le_bytes());
        frame.extend_from_slice(data);
        frame
    }

    fn continuation_config_chunk(number: u16, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x00, 0x40];
        frame.extend_from_slice(&number.to_le_bytes());
        frame.extend_from_slice(data);
        frame
    }

    fn grayscale_config() -> ConfigContainer {
        let mut raw = vec![0, 0, 1, 1, 0x20];
        let mut display = [0_u8; 46];
        display[1] = 1;
        display[2..4].copy_from_slice(&E1003_GRAYSCALE16_PANEL_IC.to_le_bytes());
        display[4..6].copy_from_slice(&E1003_PIXEL_WIDTH.to_le_bytes());
        display[6..8].copy_from_slice(&E1003_PIXEL_HEIGHT.to_le_bytes());
        display[21] = COLOR_SCHEME_GRAYSCALE16;
        raw.extend_from_slice(&display);
        let total = raw.len() + 2;
        raw[..2].copy_from_slice(&(total as u16).to_le_bytes());
        let crc = calculate_config_crc(&raw);
        raw.extend_from_slice(&crc.to_le_bytes());
        ConfigContainer::parse(raw).unwrap()
    }

    #[tokio::test]
    async fn config_read_uses_one_deadline_and_shrinking_response_timeouts() {
        let responses = [
            first_config_chunk(5, &[0xa5]),
            continuation_config_chunk(1, &[0x5a; 4]),
        ];
        let transport = TimedMockTransport::new(responses, Duration::from_millis(70));
        let mut device = Device::new(transport).with_operation_deadlines(
            Duration::from_millis(120),
            DEFAULT_UPLOAD_OPERATION_DEADLINE,
        );

        assert!(matches!(
            device.read_config().await,
            Err(DeviceError::OperationDeadlineExceeded {
                operation: "configuration read",
                duration
            }) if duration == Duration::from_millis(120)
        ));
        let observed = &device.transport().response_timeouts;
        assert_eq!(observed.len(), 2);
        assert!(observed[1] < observed[0]);
    }

    #[tokio::test]
    async fn config_read_caps_one_byte_continuation_floods() {
        let mut responses = vec![first_config_chunk(100, &[0])];
        responses.extend(
            (1..=MAX_CONFIG_CONTINUATION_CHUNKS as u16)
                .map(|number| continuation_config_chunk(number, &[number as u8])),
        );
        let transport = TimedMockTransport::new(responses, Duration::ZERO);
        let mut device = Device::new(transport);

        assert!(matches!(
            device.read_config().await,
            Err(DeviceError::TooManyConfigChunks {
                maximum: MAX_CONFIG_CONTINUATION_CHUNKS
            })
        ));
        assert_eq!(
            device.transport().response_timeouts.len(),
            1 + MAX_CONFIG_CONTINUATION_CHUNKS
        );
    }

    #[tokio::test]
    async fn normal_chunked_config_still_round_trips() {
        let config = grayscale_config();
        let bytes = config.as_bytes();
        let mut responses = vec![first_config_chunk(bytes.len(), &bytes[..16])];
        responses.extend(
            bytes[16..]
                .chunks(16)
                .enumerate()
                .map(|(index, chunk)| continuation_config_chunk(index as u16 + 1, chunk)),
        );
        let transport = TimedMockTransport::new(responses, Duration::ZERO);
        let mut device = Device::new(transport);

        let parsed = device.read_config().await.unwrap();
        assert_eq!(parsed.as_bytes(), bytes);
    }

    #[tokio::test]
    async fn upload_uses_one_deadline_and_shrinking_response_timeouts() {
        let responses = [vec![0x00, 0x70], vec![0x00, 0x71]];
        let transport = TimedMockTransport::new(responses, Duration::from_millis(70));
        let mut device = Device::new(transport).with_operation_deadlines(
            DEFAULT_CONFIG_OPERATION_DEADLINE,
            Duration::from_millis(120),
        );
        device.config = Some(grayscale_config());
        let frame = vec![0_u8; E1003_FRAME_BYTES];

        assert!(matches!(
            device
                .upload_frame(
                    &frame,
                    UploadOptions {
                        compress: false,
                        refresh_mode: RefreshMode::Full,
                    },
                    None,
                )
                .await,
            Err(DeviceError::OperationDeadlineExceeded {
                operation: "image upload",
                duration
            }) if duration == Duration::from_millis(120)
        ));
        let observed = &device.transport().response_timeouts;
        assert_eq!(observed.len(), 2);
        assert!(observed[1] < observed[0]);
    }
}

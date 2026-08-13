#![no_std]

pub const ED103_WIDTH: u16 = 1872;
pub const ED103_HEIGHT: u16 = 1404;
pub const ED103_ROW_BYTES: usize = ED103_WIDTH as usize / 2;
pub const ED103_FRAME_BYTES: usize = ED103_ROW_BYTES * ED103_HEIGHT as usize;
const MAX_BULK_WRITE_BYTES: usize = 4096;
const WATCHDOG_YIELD_ROWS: usize = 64;

// ESP32-S3 SPI DMA accepts word-aligned internal-RAM buffers without allocating
// a temporary bounce buffer. Keep this generic no_std driver conservative: the
// E1003 application configures the same 4096-byte DMA ceiling, and a larger
// stack allocation would consume too much of its 16 KiB main-task stack.
#[repr(align(4))]
struct BulkWriteBuffer([u8; MAX_BULK_WRITE_BYTES]);

const CMD_SYS_RUN: u16 = 0x0001;
const CMD_STANDBY: u16 = 0x0002;
const CMD_SLEEP: u16 = 0x0003;
const CMD_REG_READ: u16 = 0x0010;
const CMD_REG_WRITE: u16 = 0x0011;
const CMD_LOAD_IMAGE_AREA: u16 = 0x0021;
const CMD_LOAD_IMAGE_END: u16 = 0x0022;
const CMD_DISPLAY_AREA: u16 = 0x0034;
const CMD_VCOM: u16 = 0x0039;
const CMD_TEMPERATURE: u16 = 0x0040;
const CMD_GET_DEVICE_INFO: u16 = 0x0302;

const REG_I80_PACKED: u16 = 0x0004;
const REG_IMAGE_BASE: u16 = 0x0208;
const REG_UPDATE_PARAM_HIGH: u16 = 0x113a;
const REG_LUT_STATUS: u16 = 0x1224;

const PREAMBLE_COMMAND: u16 = 0x6000;
const PREAMBLE_DATA: u16 = 0x0000;
const PREAMBLE_READ: u16 = 0x1000;
const LOAD_CONFIG_4BPP_BIG_ENDIAN: u16 = 0x0120;
const WAVEFORM_GC16: u16 = 2;

pub trait It8951Io {
    type Error;

    /// Optional monotonic clock used only for refresh phase telemetry.
    fn monotonic_ms(&self) -> Option<u64> {
        None
    }

    fn cs(&mut self, high: bool) -> Result<(), Self::Error>;
    /// Select the conservative clock used while identifying a cold controller.
    fn switch_to_probe_speed(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
    /// Select the clock used for controller configuration and frame transfer.
    fn switch_to_run_speed(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn reset(&mut self, high: bool) -> Result<(), Self::Error>;
    fn drive_enable(&mut self, enabled: bool) -> Result<(), Self::Error>;
    fn controller_enable(&mut self, enabled: bool) -> Result<(), Self::Error>;
    fn ready(&mut self) -> Result<bool, Self::Error>;
    fn delay_ms(&mut self, milliseconds: u32);
    fn write(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;
    /// Whether `write_bulk` gives the platform scheduler a chance to run.
    /// Generic polling adapters retain periodic delay-based watchdog servicing.
    fn bulk_write_is_cooperative(&self) -> bool {
        false
    }
    /// Write image payload while permitting platform implementations to use a
    /// scheduler-friendly transport. The default preserves the fully blocking
    /// behavior expected by simple embedded-hal adapters.
    fn write_bulk(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.write(bytes)
    }
    fn transfer_in_place(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error>;
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error<E> {
    #[error("IT8951 I/O failed")]
    Io(E),
    #[error("IT8951 HRDY did not assert within {0} ms")]
    ReadyTimeout(u32),
    #[error("IT8951 refresh engine did not become idle within {0} ms")]
    RefreshTimeout(u32),
    #[error("unexpected IT8951 panel dimensions {width}x{height}")]
    UnexpectedPanel { width: u16, height: u16 },
    #[error("IT8951 returned a zero image-buffer address")]
    MissingImageBuffer,
    #[error("expected a {expected}-byte 4bpp frame, received {actual} bytes")]
    InvalidFrameLength { expected: usize, actual: usize },
    #[error("invalid 4bpp refresh region {width}x{height}@{x},{y}")]
    InvalidRegion {
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    },
}

/// Logical or controller-space half-open rectangle on the ED103 panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gray4Region {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl Gray4Region {
    pub const FULL: Self = Self {
        x: 0,
        y: 0,
        width: ED103_WIDTH,
        height: ED103_HEIGHT,
    };

    pub const fn new(x: u16, y: u16, width: u16, height: u16) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub const fn is_full(self) -> bool {
        self.x == 0 && self.y == 0 && self.width == ED103_WIDTH && self.height == ED103_HEIGHT
    }
}

/// Exact area refreshed plus optional transport/controller phase durations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gray4RefreshReport {
    pub requested: Gray4Region,
    /// Actual aligned area in the application's ordinary logical coordinates.
    pub refreshed_logical: Gray4Region,
    /// Same physical area expressed in the IT8951's mirrored X coordinates.
    pub controller_area: Gray4Region,
    pub upload_ms: Option<u64>,
    pub waveform_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    pub width: u16,
    pub height: u16,
    pub image_buffer_address: u32,
    pub firmware_version: [u16; 8],
    pub lut_version: [u16; 8],
}

impl DeviceInfo {
    fn decode(words: [u16; 20]) -> Self {
        let mut firmware_version = [0; 8];
        firmware_version.copy_from_slice(&words[4..12]);
        let mut lut_version = [0; 8];
        lut_version.copy_from_slice(&words[12..20]);
        Self {
            width: words[0],
            height: words[1],
            image_buffer_address: u32::from(words[2]) | (u32::from(words[3]) << 16),
            firmware_version,
            lut_version,
        }
    }
}

pub struct It8951<IO> {
    io: IO,
    info: Option<DeviceInfo>,
    temperature_celsius: i8,
    ready_timeout_ms: u32,
    refresh_timeout_ms: u32,
}

impl<IO> It8951<IO>
where
    IO: It8951Io,
{
    pub fn new(io: IO) -> Self {
        Self {
            io,
            info: None,
            temperature_celsius: 25,
            ready_timeout_ms: 3_000,
            refresh_timeout_ms: 30_000,
        }
    }

    pub fn with_timeouts(mut self, ready_ms: u32, refresh_ms: u32) -> Self {
        self.ready_timeout_ms = ready_ms;
        self.refresh_timeout_ms = refresh_ms;
        self
    }

    pub fn device_info(&self) -> Option<&DeviceInfo> {
        self.info.as_ref()
    }

    pub fn into_inner(self) -> IO {
        self.io
    }

    /// Cold-start the E1003 controller using the power/reset sequence proven by
    /// the vendor and current OpenDisplay/FastEPD firmware.
    pub fn initialize(&mut self) -> Result<DeviceInfo, Error<IO::Error>> {
        self.info = None;
        let result = self.initialize_inner();
        if result.is_err() {
            self.power_off_best_effort();
        }
        result
    }

    fn initialize_inner(&mut self) -> Result<DeviceInfo, Error<IO::Error>> {
        self.io.cs(true).map_err(Error::Io)?;
        self.io.switch_to_probe_speed().map_err(Error::Io)?;
        self.io.reset(true).map_err(Error::Io)?;
        self.io.drive_enable(false).map_err(Error::Io)?;
        self.io.controller_enable(false).map_err(Error::Io)?;
        self.io.delay_ms(100);
        self.io.drive_enable(true).map_err(Error::Io)?;
        self.io.controller_enable(true).map_err(Error::Io)?;
        self.io.delay_ms(50);
        self.io.reset(false).map_err(Error::Io)?;
        self.io.delay_ms(10);
        self.io.reset(true).map_err(Error::Io)?;
        self.io.delay_ms(50);
        self.wait_ready()?;

        self.write_command(CMD_SYS_RUN)?;
        let info = self.read_device_info()?;
        if info.width != ED103_WIDTH || info.height != ED103_HEIGHT {
            return Err(Error::UnexpectedPanel {
                width: info.width,
                height: info.height,
            });
        }
        if info.image_buffer_address == 0 {
            return Err(Error::MissingImageBuffer);
        }

        // FastEPD probes a cold IT8951 at 1 MHz, then selects its configured
        // data clock only after a structurally valid device-info response.
        self.io.switch_to_run_speed().map_err(Error::Io)?;
        self.write_register(REG_I80_PACKED, 1)?;
        self.info = Some(info.clone());
        Ok(info)
    }

    pub fn read_vcom_mv(&mut self) -> Result<u16, Error<IO::Error>> {
        self.write_command(CMD_VCOM)?;
        self.write_data(0)?;
        self.read_data()
    }

    pub fn set_temperature_celsius(&mut self, temperature: i8) -> Result<(), Error<IO::Error>> {
        let plausible = temperature.clamp(-20, 60);
        self.write_command(CMD_TEMPERATURE)?;
        self.write_data(1)?;
        self.write_data(plausible as i16 as u16)?;
        self.temperature_celsius = plausible;
        Ok(())
    }

    pub fn refresh_gray4(&mut self, frame: &[u8]) -> Result<(), Error<IO::Error>> {
        self.refresh_gray4_region(frame, Gray4Region::FULL)
            .map(|_| ())
    }

    /// Load and refresh one conservative Gray4 region using faithful GC16.
    ///
    /// X is expanded in controller space to the panel's observed 32-pixel
    /// source-driver boundary. The returned report describes that exact area;
    /// callers should use it for telemetry and cleanup accounting.
    pub fn refresh_gray4_region(
        &mut self,
        frame: &[u8],
        requested: Gray4Region,
    ) -> Result<Gray4RefreshReport, Error<IO::Error>> {
        if frame.len() != ED103_FRAME_BYTES {
            return Err(Error::InvalidFrameLength {
                expected: ED103_FRAME_BYTES,
                actual: frame.len(),
            });
        }
        let (refreshed_logical, controller_area) =
            normalize_region(requested).ok_or(Error::InvalidRegion {
                x: requested.x,
                y: requested.y,
                width: requested.width,
                height: requested.height,
            })?;
        let image_buffer_address = self
            .info
            .as_ref()
            .ok_or(Error::MissingImageBuffer)?
            .image_buffer_address;

        self.write_command(CMD_SYS_RUN)?;
        // The E1003 reference driver repeats this after every wake because the
        // IT8951 uses it to select the GC16 waveform.
        self.set_temperature_celsius(self.temperature_celsius)?;
        self.wait_refresh_idle()?;
        self.write_register(REG_IMAGE_BASE + 2, (image_buffer_address >> 16) as u16)?;
        self.write_register(REG_IMAGE_BASE, image_buffer_address as u16)?;
        let update_param = self.read_register(REG_UPDATE_PARAM_HIGH)?;
        self.write_register(REG_UPDATE_PARAM_HIGH, update_param & !(1 << 2))?;

        let upload_started = self.io.monotonic_ms();
        self.write_command(CMD_LOAD_IMAGE_AREA)?;
        for argument in [
            LOAD_CONFIG_4BPP_BIG_ENDIAN,
            controller_area.x,
            controller_area.y,
            controller_area.width,
            controller_area.height,
        ] {
            self.write_data(argument)?;
        }

        self.io.cs(false).map_err(Error::Io)?;
        let result = (|| {
            self.wait_ready_selected()?;
            self.io
                .write(&PREAMBLE_DATA.to_be_bytes())
                .map_err(Error::Io)?;
            self.wait_ready_selected()?;
            let source_x_bytes = usize::from(refreshed_logical.x) / 2;
            let bytes_per_row = usize::from(refreshed_logical.width) / 2;
            let total_rows = usize::from(refreshed_logical.height);
            let rows_per_batch = (MAX_BULK_WRITE_BYTES / bytes_per_row).max(1);
            let cooperative_bulk_writes = self.io.bulk_write_is_cooperative();
            let mut batch = BulkWriteBuffer([0_u8; MAX_BULK_WRITE_BYTES]);
            let mut rows_sent = 0_usize;
            while rows_sent < total_rows {
                let until_yield = if cooperative_bulk_writes {
                    usize::MAX
                } else {
                    WATCHDOG_YIELD_ROWS - rows_sent % WATCHDOG_YIELD_ROWS
                };
                let batch_rows = rows_per_batch.min(total_rows - rows_sent).min(until_yield);
                for batch_row in 0..batch_rows {
                    let source_y = usize::from(refreshed_logical.y) + rows_sent + batch_row;
                    let source_start = source_y * ED103_ROW_BYTES + source_x_bytes;
                    let destination_start = batch_row * bytes_per_row;
                    mirror_row_4bpp(
                        &frame[source_start..source_start + bytes_per_row],
                        &mut batch.0[destination_start..destination_start + bytes_per_row],
                    );
                }
                let used = batch_rows * bytes_per_row;
                self.io.write_bulk(&batch.0[..used]).map_err(Error::Io)?;
                rows_sent += batch_rows;
                if !cooperative_bulk_writes
                    && rows_sent < total_rows
                    && rows_sent.is_multiple_of(WATCHDOG_YIELD_ROWS)
                {
                    self.io.delay_ms(1);
                }
            }
            Ok(())
        })();
        let deselect = self.io.cs(true).map_err(Error::Io);
        result?;
        deselect?;

        self.write_command(CMD_LOAD_IMAGE_END)?;
        let upload_finished = self.io.monotonic_ms();
        let waveform_started = self.io.monotonic_ms();
        self.write_command(CMD_DISPLAY_AREA)?;
        for argument in [
            controller_area.x,
            controller_area.y,
            controller_area.width,
            controller_area.height,
            WAVEFORM_GC16,
        ] {
            self.write_data(argument)?;
        }
        self.wait_refresh_idle()?;
        let waveform_finished = self.io.monotonic_ms();
        Ok(Gray4RefreshReport {
            requested,
            refreshed_logical,
            controller_area,
            upload_ms: elapsed_between(upload_started, upload_finished),
            waveform_ms: elapsed_between(waveform_started, waveform_finished),
        })
    }

    pub fn standby(&mut self) -> Result<(), Error<IO::Error>> {
        self.wait_refresh_idle()?;
        self.write_command(CMD_STANDBY)
    }

    pub fn sleep(&mut self) -> Result<(), Error<IO::Error>> {
        self.wait_refresh_idle()?;
        self.write_command(CMD_SLEEP)
    }

    pub fn power_off(&mut self) -> Result<(), Error<IO::Error>> {
        // Attempt every transition even if one GPIO reports an error. Leaving
        // either switched display rail enabled is less safe than returning the
        // first error after all lines have been driven toward quiescence.
        let deselect = self.io.cs(true).map_err(Error::Io);
        let reset = self.io.reset(false).map_err(Error::Io);
        let drive = self.io.drive_enable(false).map_err(Error::Io);
        let controller = self.io.controller_enable(false).map_err(Error::Io);
        self.info = None;
        deselect?;
        reset?;
        drive?;
        controller
    }

    fn read_device_info(&mut self) -> Result<DeviceInfo, Error<IO::Error>> {
        self.write_command(CMD_GET_DEVICE_INFO)?;
        let mut words = [0_u16; 20];
        self.read_words(&mut words)?;
        Ok(DeviceInfo::decode(words))
    }

    fn read_register(&mut self, address: u16) -> Result<u16, Error<IO::Error>> {
        self.write_command(CMD_REG_READ)?;
        self.write_data(address)?;
        self.read_data()
    }

    fn write_register(&mut self, address: u16, value: u16) -> Result<(), Error<IO::Error>> {
        self.write_command(CMD_REG_WRITE)?;
        self.write_data(address)?;
        self.write_data(value)
    }

    fn write_command(&mut self, command: u16) -> Result<(), Error<IO::Error>> {
        self.write_word_transaction(PREAMBLE_COMMAND, command)
    }

    fn write_data(&mut self, data: u16) -> Result<(), Error<IO::Error>> {
        self.write_word_transaction(PREAMBLE_DATA, data)
    }

    fn write_word_transaction(&mut self, preamble: u16, word: u16) -> Result<(), Error<IO::Error>> {
        self.io.cs(false).map_err(Error::Io)?;
        let result = (|| {
            self.wait_ready_selected()?;
            self.io.write(&preamble.to_be_bytes()).map_err(Error::Io)?;
            self.wait_ready_selected()?;
            self.io.write(&word.to_be_bytes()).map_err(Error::Io)
        })();
        let deselect = self.io.cs(true).map_err(Error::Io);
        result?;
        deselect
    }

    fn read_data(&mut self) -> Result<u16, Error<IO::Error>> {
        let mut response = [0_u16; 1];
        self.read_words(&mut response)?;
        Ok(response[0])
    }

    /// Read one response burst under a single chip-select assertion. Device
    /// information is a 20-word response to one command, not 20 independent
    /// read transactions.
    fn read_words(&mut self, words: &mut [u16]) -> Result<(), Error<IO::Error>> {
        self.io.cs(false).map_err(Error::Io)?;
        let result = (|| {
            self.wait_ready_selected()?;
            self.io
                .write(&PREAMBLE_READ.to_be_bytes())
                .map_err(Error::Io)?;
            self.wait_ready_selected()?;
            let mut dummy = [0_u8; 2];
            self.io.transfer_in_place(&mut dummy).map_err(Error::Io)?;
            self.wait_ready_selected()?;
            for word in words {
                let mut response = [0_u8; 2];
                self.io
                    .transfer_in_place(&mut response)
                    .map_err(Error::Io)?;
                *word = u16::from_be_bytes(response);
            }
            Ok(())
        })();
        let deselect = self.io.cs(true).map_err(Error::Io);
        result?;
        deselect?;
        Ok(())
    }

    fn power_off_best_effort(&mut self) {
        let _ = self.io.cs(true);
        let _ = self.io.reset(false);
        let _ = self.io.drive_enable(false);
        let _ = self.io.controller_enable(false);
        self.info = None;
    }

    fn wait_ready(&mut self) -> Result<(), Error<IO::Error>> {
        self.wait_ready_selected()
    }

    fn wait_ready_selected(&mut self) -> Result<(), Error<IO::Error>> {
        for _ in 0..self.ready_timeout_ms {
            if self.io.ready().map_err(Error::Io)? {
                return Ok(());
            }
            self.io.delay_ms(1);
        }
        Err(Error::ReadyTimeout(self.ready_timeout_ms))
    }

    fn wait_refresh_idle(&mut self) -> Result<(), Error<IO::Error>> {
        let attempts = self.refresh_timeout_ms / 10;
        for _ in 0..attempts {
            if self.read_register(REG_LUT_STATUS)? == 0 {
                return Ok(());
            }
            self.io.delay_ms(10);
        }
        Err(Error::RefreshTimeout(self.refresh_timeout_ms))
    }
}

fn elapsed_between(start: Option<u64>, end: Option<u64>) -> Option<u64> {
    start
        .zip(end)
        .and_then(|(start, end)| end.checked_sub(start))
}

/// Validate a logical rectangle and normalize its mirrored controller X range.
///
/// ED103_WIDTH is 16 modulo 32, so aligning the logical coordinates directly
/// would move edge regions to the wrong controller columns. Convert first,
/// align in controller space, then map the actual source area back.
fn normalize_region(requested: Gray4Region) -> Option<(Gray4Region, Gray4Region)> {
    if requested.width == 0 || requested.height == 0 {
        return None;
    }
    let logical_x0 = u32::from(requested.x);
    let logical_y0 = u32::from(requested.y);
    let logical_x1 = logical_x0.checked_add(u32::from(requested.width))?;
    let logical_y1 = logical_y0.checked_add(u32::from(requested.height))?;
    let panel_width = u32::from(ED103_WIDTH);
    if logical_x1 > panel_width || logical_y1 > u32::from(ED103_HEIGHT) {
        return None;
    }

    let controller_x0 = panel_width - logical_x1;
    let controller_x1 = panel_width - logical_x0;
    let aligned_controller_x0 = controller_x0 & !31;
    let aligned_controller_x1 = (controller_x1.checked_add(31)? & !31).min(panel_width);
    let actual_logical_x0 = panel_width - aligned_controller_x1;
    let actual_logical_x1 = panel_width - aligned_controller_x0;

    let refreshed_logical = Gray4Region::new(
        actual_logical_x0 as u16,
        requested.y,
        (actual_logical_x1 - actual_logical_x0) as u16,
        requested.height,
    );
    let controller_area = Gray4Region::new(
        aligned_controller_x0 as u16,
        requested.y,
        (aligned_controller_x1 - aligned_controller_x0) as u16,
        requested.height,
    );
    Some((refreshed_logical, controller_area))
}

pub fn mirror_row_4bpp(source: &[u8], destination: &mut [u8]) {
    assert_eq!(source.len(), destination.len());
    for (source_byte, destination_byte) in source.iter().zip(destination.iter_mut().rev()) {
        *destination_byte = source_byte.rotate_left(4);
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::{vec, vec::Vec};

    use super::*;

    #[test]
    fn horizontal_mirror_reverses_bytes_and_swaps_pixels() {
        let source = [0x12, 0x34, 0xab];
        let mut destination = [0; 3];
        mirror_row_4bpp(&source, &mut destination);
        assert_eq!(destination, [0xba, 0x43, 0x21]);
    }

    #[test]
    fn device_info_decode_preserves_words_and_address_order() {
        let mut words = [0_u16; 20];
        words[0] = ED103_WIDTH;
        words[1] = ED103_HEIGHT;
        words[2] = 0x5678;
        words[3] = 0x1234;
        words[4] = 0x4142;
        words[12] = 0x4344;
        let info = DeviceInfo::decode(words);
        assert_eq!(info.image_buffer_address, 0x1234_5678);
        assert_eq!(info.firmware_version[0], 0x4142);
        assert_eq!(info.lut_version[0], 0x4344);
    }

    #[test]
    fn command_transaction_is_big_endian_with_expected_preamble() {
        let io = MockIo::default();
        let mut controller = It8951::new(io);
        controller.write_command(CMD_SYS_RUN).unwrap();
        let io = controller.into_inner();
        assert_eq!(io.writes, [vec![0x60, 0x00], vec![0x00, 0x01]]);
        assert_eq!(io.cs, [false, true]);
    }

    #[test]
    fn wrong_frame_length_is_rejected_before_io() {
        let mut controller = It8951::new(MockIo::default());
        let error = controller.refresh_gray4(&[0; 12]).unwrap_err();
        assert_eq!(
            error,
            Error::InvalidFrameLength {
                expected: ED103_FRAME_BYTES,
                actual: 12
            }
        );
    }

    #[test]
    fn region_normalization_aligns_after_mirror_and_handles_both_edges() {
        assert_eq!(
            normalize_region(Gray4Region::new(154, 7, 1564, 9)),
            Some((
                Gray4Region::new(144, 7, 1600, 9),
                Gray4Region::new(128, 7, 1600, 9),
            ))
        );
        assert_eq!(
            normalize_region(Gray4Region::new(0, 0, 1, 1)),
            Some((
                Gray4Region::new(0, 0, 16, 1),
                Gray4Region::new(1856, 0, 16, 1),
            ))
        );
        assert_eq!(
            normalize_region(Gray4Region::new(1871, 1403, 1, 1)),
            Some((
                Gray4Region::new(1840, 1403, 32, 1),
                Gray4Region::new(0, 1403, 32, 1),
            ))
        );
        assert_eq!(
            normalize_region(Gray4Region::FULL),
            Some((Gray4Region::FULL, Gray4Region::FULL))
        );
    }

    #[test]
    fn invalid_regions_are_rejected_before_any_io() {
        for region in [
            Gray4Region::new(0, 0, 0, 1),
            Gray4Region::new(0, 0, 1, 0),
            Gray4Region::new(1872, 0, 1, 1),
            Gray4Region::new(0, 1404, 1, 1),
            Gray4Region::new(1800, 0, 100, 1),
        ] {
            let mut controller = It8951::new(MockIo::default());
            let error = controller
                .refresh_gray4_region(&vec![0; ED103_FRAME_BYTES], region)
                .unwrap_err();
            assert_eq!(
                error,
                Error::InvalidRegion {
                    x: region.x,
                    y: region.y,
                    width: region.width,
                    height: region.height,
                }
            );
            assert!(controller.io.writes.is_empty());
        }
    }

    #[test]
    fn device_info_is_read_as_one_twenty_word_burst() {
        let mut words = [0_u16; 20];
        words[0] = ED103_WIDTH;
        words[1] = ED103_HEIGHT;
        words[2] = 0x5678;
        words[3] = 0x1234;

        let mut io = MockIo::default();
        io.transfer_responses.push([0, 0]); // Required dummy word.
        io.transfer_responses
            .extend(words.into_iter().map(u16::to_be_bytes));
        let mut controller = It8951::new(io);
        let info = controller.read_device_info().unwrap();
        let io = controller.into_inner();

        assert_eq!(info.width, ED103_WIDTH);
        assert_eq!(info.height, ED103_HEIGHT);
        assert_eq!(info.image_buffer_address, 0x1234_5678);
        assert_eq!(io.cs, [false, true, false, true]);
        assert_eq!(
            io.writes,
            [
                vec![0x60, 0x00],
                CMD_GET_DEVICE_INFO.to_be_bytes().to_vec(),
                PREAMBLE_READ.to_be_bytes().to_vec(),
            ]
        );
        assert_eq!(io.transfer_count, 21);
    }

    #[test]
    fn initialization_failure_drives_both_display_rails_off() {
        let io = MockIo {
            ready: false,
            ..MockIo::default()
        };
        let mut controller = It8951::new(io).with_timeouts(2, 20);
        assert_eq!(controller.initialize(), Err(Error::ReadyTimeout(2)));

        let io = controller.into_inner();
        assert_eq!(io.cs.last(), Some(&true));
        assert_eq!(io.resets.last(), Some(&false));
        assert_eq!(io.drive_enables.last(), Some(&false));
        assert_eq!(io.controller_enables.last(), Some(&false));
    }

    #[test]
    fn initialization_probes_slow_then_switches_only_after_valid_device_info() {
        let mut words = [0_u16; 20];
        words[0] = ED103_WIDTH;
        words[1] = ED103_HEIGHT;
        words[2] = 0x5678;
        words[3] = 0x1234;

        let mut io = MockIo::default();
        io.transfer_responses.push([0, 0]);
        io.transfer_responses
            .extend(words.into_iter().map(u16::to_be_bytes));
        let mut controller = It8951::new(io);
        controller.initialize().unwrap();

        let io = controller.into_inner();
        assert_eq!(io.probe_speed_selections, 1);
        assert_eq!(io.run_speed_selections, 1);
    }

    #[test]
    fn invalid_device_info_never_selects_run_speed() {
        let mut words = [0_u16; 20];
        words[0] = 800;
        words[1] = 600;
        words[2] = 1;

        let mut io = MockIo::default();
        io.transfer_responses.push([0, 0]);
        io.transfer_responses
            .extend(words.into_iter().map(u16::to_be_bytes));
        let mut controller = It8951::new(io);
        assert_eq!(
            controller.initialize(),
            Err(Error::UnexpectedPanel {
                width: 800,
                height: 600
            })
        );

        let io = controller.into_inner();
        assert_eq!(io.probe_speed_selections, 1);
        assert_eq!(io.run_speed_selections, 0);
    }

    #[test]
    fn refresh_resends_the_clamped_temperature_after_system_run() {
        let mut controller = It8951::new(MockIo::default());
        controller.info = Some(DeviceInfo {
            width: ED103_WIDTH,
            height: ED103_HEIGHT,
            image_buffer_address: 0x1234_5678,
            firmware_version: [0; 8],
            lut_version: [0; 8],
        });
        controller.set_temperature_celsius(-99).unwrap();
        controller.io.writes.clear();
        controller.io.cs.clear();

        controller
            .refresh_gray4(&vec![0xff; ED103_FRAME_BYTES])
            .unwrap();

        assert_eq!(
            &controller.io.writes[..8],
            &[
                PREAMBLE_COMMAND.to_be_bytes().to_vec(),
                CMD_SYS_RUN.to_be_bytes().to_vec(),
                PREAMBLE_COMMAND.to_be_bytes().to_vec(),
                CMD_TEMPERATURE.to_be_bytes().to_vec(),
                PREAMBLE_DATA.to_be_bytes().to_vec(),
                1_u16.to_be_bytes().to_vec(),
                PREAMBLE_DATA.to_be_bytes().to_vec(),
                (-20_i16 as u16).to_be_bytes().to_vec(),
            ]
        );
    }

    #[test]
    fn refresh_routes_aligned_batches_through_bulk_transport_without_delays() {
        let mut controller = It8951::new(MockIo {
            cooperative_bulk_writes: true,
            ..MockIo::default()
        });
        controller.info = Some(DeviceInfo {
            width: ED103_WIDTH,
            height: ED103_HEIGHT,
            image_buffer_address: 0x1234_5678,
            firmware_version: [0; 8],
            lut_version: [0; 8],
        });

        controller
            .refresh_gray4(&vec![0xff; ED103_FRAME_BYTES])
            .unwrap();

        assert!(controller.io.delays_ms.is_empty());
        assert_eq!(controller.io.bulk_write_lengths.len(), 351);
        assert!(
            controller
                .io
                .bulk_write_lengths
                .iter()
                .all(|length| *length == 3_744)
        );
    }

    #[test]
    fn polling_bulk_transport_retains_periodic_watchdog_delays() {
        let mut controller = It8951::new(MockIo::default());
        controller.info = Some(DeviceInfo {
            width: ED103_WIDTH,
            height: ED103_HEIGHT,
            image_buffer_address: 0x1234_5678,
            firmware_version: [0; 8],
            lut_version: [0; 8],
        });

        controller
            .refresh_gray4(&vec![0xff; ED103_FRAME_BYTES])
            .unwrap();

        assert_eq!(controller.io.delays_ms, [1; 21]);
    }

    #[test]
    fn partial_refresh_uses_mirrored_aligned_area_and_bounded_batches() {
        let mut controller = It8951::new(MockIo {
            clock_enabled: true,
            ..MockIo::default()
        });
        controller.info = Some(DeviceInfo {
            width: ED103_WIDTH,
            height: ED103_HEIGHT,
            image_buffer_address: 0x1234_5678,
            firmware_version: [0; 8],
            lut_version: [0; 8],
        });
        let mut frame = vec![0_u8; ED103_FRAME_BYTES];
        for y in 5..7_usize {
            for x_byte in 72..872_usize {
                frame[y * ED103_ROW_BYTES + x_byte] = ((y + x_byte) as u8).wrapping_mul(17);
            }
        }

        let report = controller
            .refresh_gray4_region(&frame, Gray4Region::new(154, 5, 1564, 2))
            .unwrap();
        assert_eq!(report.requested, Gray4Region::new(154, 5, 1564, 2));
        assert_eq!(report.refreshed_logical, Gray4Region::new(144, 5, 1600, 2));
        assert_eq!(report.controller_area, Gray4Region::new(128, 5, 1600, 2));
        assert!(report.upload_ms.is_some());
        assert!(report.waveform_ms.is_some());

        let words: Vec<u16> = controller
            .io
            .writes
            .iter()
            .filter(|bytes| bytes.len() == 2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
            .collect();
        assert!(words.windows(12).any(|window| {
            window
                == [
                    PREAMBLE_COMMAND,
                    CMD_LOAD_IMAGE_AREA,
                    PREAMBLE_DATA,
                    LOAD_CONFIG_4BPP_BIG_ENDIAN,
                    PREAMBLE_DATA,
                    128,
                    PREAMBLE_DATA,
                    5,
                    PREAMBLE_DATA,
                    1600,
                    PREAMBLE_DATA,
                    2,
                ]
        }));
        assert!(words.windows(12).any(|window| {
            window
                == [
                    PREAMBLE_COMMAND,
                    CMD_DISPLAY_AREA,
                    PREAMBLE_DATA,
                    128,
                    PREAMBLE_DATA,
                    5,
                    PREAMBLE_DATA,
                    1600,
                    PREAMBLE_DATA,
                    2,
                    PREAMBLE_DATA,
                    WAVEFORM_GC16,
                ]
        }));

        let bulk: Vec<&[u8]> = controller
            .io
            .writes
            .iter()
            .filter(|bytes| bytes.len() > 2)
            .map(Vec::as_slice)
            .collect();
        assert_eq!(bulk.len(), 1);
        assert_eq!(bulk[0].len(), 1600);
        let mut expected_first_row = vec![0; 800];
        mirror_row_4bpp(
            &frame[5 * ED103_ROW_BYTES + 72..5 * ED103_ROW_BYTES + 872],
            &mut expected_first_row,
        );
        assert_eq!(&bulk[0][..800], expected_first_row);
        assert!(bulk.iter().all(|write| write.len() <= MAX_BULK_WRITE_BYTES));
        assert_eq!(controller.io.bulk_write_lengths, [1600]);
    }

    struct MockIo {
        writes: Vec<Vec<u8>>,
        cs: Vec<bool>,
        resets: Vec<bool>,
        drive_enables: Vec<bool>,
        controller_enables: Vec<bool>,
        ready: bool,
        transfer_responses: Vec<[u8; 2]>,
        transfer_count: usize,
        probe_speed_selections: usize,
        run_speed_selections: usize,
        delays_ms: Vec<u32>,
        bulk_write_lengths: Vec<usize>,
        cooperative_bulk_writes: bool,
        clock_enabled: bool,
    }

    impl Default for MockIo {
        fn default() -> Self {
            Self {
                writes: Vec::new(),
                cs: Vec::new(),
                resets: Vec::new(),
                drive_enables: Vec::new(),
                controller_enables: Vec::new(),
                ready: true,
                transfer_responses: Vec::new(),
                transfer_count: 0,
                probe_speed_selections: 0,
                run_speed_selections: 0,
                delays_ms: Vec::new(),
                bulk_write_lengths: Vec::new(),
                cooperative_bulk_writes: false,
                clock_enabled: false,
            }
        }
    }

    impl It8951Io for MockIo {
        type Error = ();

        fn monotonic_ms(&self) -> Option<u64> {
            self.clock_enabled.then_some(self.writes.len() as u64)
        }

        fn cs(&mut self, high: bool) -> Result<(), Self::Error> {
            self.cs.push(high);
            Ok(())
        }
        fn switch_to_probe_speed(&mut self) -> Result<(), Self::Error> {
            self.probe_speed_selections += 1;
            Ok(())
        }
        fn switch_to_run_speed(&mut self) -> Result<(), Self::Error> {
            self.run_speed_selections += 1;
            Ok(())
        }
        fn reset(&mut self, high: bool) -> Result<(), Self::Error> {
            self.resets.push(high);
            Ok(())
        }
        fn drive_enable(&mut self, enabled: bool) -> Result<(), Self::Error> {
            self.drive_enables.push(enabled);
            Ok(())
        }
        fn controller_enable(&mut self, enabled: bool) -> Result<(), Self::Error> {
            self.controller_enables.push(enabled);
            Ok(())
        }
        fn ready(&mut self) -> Result<bool, Self::Error> {
            Ok(self.ready)
        }
        fn delay_ms(&mut self, milliseconds: u32) {
            self.delays_ms.push(milliseconds);
        }
        fn write(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
            self.writes.push(bytes.to_vec());
            Ok(())
        }
        fn bulk_write_is_cooperative(&self) -> bool {
            self.cooperative_bulk_writes
        }
        fn write_bulk(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
            self.bulk_write_lengths.push(bytes.len());
            self.write(bytes)
        }
        fn transfer_in_place(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
            if let Some(response) = self.transfer_responses.get(self.transfer_count) {
                bytes.copy_from_slice(response);
            }
            self.transfer_count += 1;
            Ok(())
        }
    }
}

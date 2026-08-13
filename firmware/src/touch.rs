use e1003_bsp::{
    Gt911StatusAction, TOUCH_ADDRESS_FALLBACK, TOUCH_ADDRESS_PRIMARY, TouchContact,
    TouchEdgeTracker, TouchGateDecision, TouchGateObservation, TouchInputGate, TouchTransition,
    decode_gt911_point, gt911_point_payload_is_empty, gt911_product_id_valid, gt911_register_bytes,
    gt911_status_action, scale_touch_to_display,
};
use esp_idf_svc::{
    hal::{
        delay::{Ets, FreeRtos, TickType},
        gpio::{Input, Output, PinDriver},
        i2c::I2cDriver,
    },
    sys::{self, EspError},
};
use gt911::Point;

const GT911_COMMAND_REGISTER: u16 = 0x8040;
const GT911_MAX_X_REGISTER: u16 = 0x8048;
const GT911_PRODUCT_ID_REGISTER: u16 = 0x8140;
const GT911_STATUS_REGISTER: u16 = 0x814e;
const GT911_POINT_1_REGISTER: u16 = 0x814f;
const I2C_ATTEMPTS: u8 = 3;
const I2C_RETRY_DELAY_US: u32 = 500;
const I2C_TIMEOUT_TICKS: sys::TickType_t = TickType::new_millis(50).ticks();

pub struct TouchPanel {
    i2c: I2cDriver<'static>,
    reset: PinDriver<'static, Output>,
    interrupt: PinDriver<'static, Input>,
    address: u8,
    raw_max_x: u16,
    raw_max_y: u16,
    initialized: bool,
    input_gate: TouchInputGate,
    edges: TouchEdgeTracker,
    last_point: Option<Point>,
    telemetry: TouchTelemetry,
}

impl TouchPanel {
    pub fn new(
        i2c: I2cDriver<'static>,
        reset: PinDriver<'static, Output>,
        interrupt: PinDriver<'static, Input>,
    ) -> Self {
        Self {
            i2c,
            reset,
            interrupt,
            address: TOUCH_ADDRESS_PRIMARY,
            raw_max_x: e1003_bsp::DISPLAY_WIDTH,
            raw_max_y: e1003_bsp::DISPLAY_HEIGHT,
            initialized: false,
            input_gate: TouchInputGate::default(),
            edges: TouchEdgeTracker::default(),
            last_point: None,
            telemetry: TouchTelemetry::default(),
        }
    }

    /// Reset, address-select, identify, and configure the GT911.
    ///
    /// GPIO2 is driven during reset to select a deterministic address, then
    /// restored to an input with a pull-up before normal touch polling begins.
    pub fn initialize(&mut self) -> Result<u8, TouchError> {
        bump(&mut self.telemetry.initializations);
        self.initialized = false;
        self.disarm_input();
        let mut last_probe_error = None;

        for address in [TOUCH_ADDRESS_PRIMARY, TOUCH_ADDRESS_FALLBACK] {
            bump(&mut self.telemetry.address_attempts);
            self.hardware_reset_for_address(address)?;
            match self.configure_at(address) {
                Ok(()) => {
                    self.address = address;
                    self.initialized = true;
                    if address == TOUCH_ADDRESS_FALLBACK {
                        bump(&mut self.telemetry.fallback_address_selections);
                    }
                    return Ok(address);
                }
                Err(error) => {
                    bump(&mut self.telemetry.probe_failures);
                    last_probe_error = Some(error);
                }
            }
        }

        Err(last_probe_error.unwrap_or(TouchError::NotFound))
    }

    /// Poll for an edge-filtered touch event.
    ///
    /// Repeated samples at an unchanged location are suppressed. A complete
    /// interaction therefore reports `Down`, zero or more `Move`s, then `Up`.
    pub fn poll_event(&mut self) -> Result<Option<TouchEvent>, TouchError> {
        if !self.initialized {
            return Err(TouchError::NotInitialized);
        }
        bump(&mut self.telemetry.polls);

        let mut status = [0_u8; 1];
        self.read_register(self.address, GT911_STATUS_REGISTER, &mut status)?;
        bump(&mut self.telemetry.status_reads);
        let interrupt_low = self.interrupt.is_low();

        match gt911_status_action(status[0], interrupt_low) {
            Gt911StatusAction::Idle => {
                bump(&mut self.telemetry.idle_polls);
                match self.input_gate.observe(TouchGateObservation::Idle) {
                    TouchGateDecision::Pass => {}
                    TouchGateDecision::Suppress => {
                        bump(&mut self.telemetry.gated_idle_polls);
                        return Ok(None);
                    }
                    TouchGateDecision::Rearmed => {
                        bump(&mut self.telemetry.rearm_completions);
                        log::info!(
                            "GT911_INPUT_REARMED idle_polls={}",
                            e1003_bsp::GT911_REARM_IDLE_POLLS
                        );
                        return Ok(None);
                    }
                }
                Ok(self.infer_idle_release())
            }
            Gt911StatusAction::Release => {
                self.clear_status_at(self.address)?;
                if self.input_gate.observe(TouchGateObservation::Release) != TouchGateDecision::Pass
                {
                    bump(&mut self.telemetry.gated_releases);
                    self.reset_contact_state();
                    return Ok(None);
                }
                Ok(self.release_event())
            }
            Gt911StatusAction::InvalidCount(count) => {
                let _ = self.clear_status_at(self.address);
                Err(TouchError::InvalidPointCount {
                    address: self.address,
                    status: status[0],
                    count,
                })
            }
            Gt911StatusAction::Read {
                reported_contacts,
                used_fallback,
            } => {
                if used_fallback {
                    bump(&mut self.telemetry.status_fallback_reads);
                }
                self.read_point_event(reported_contacts)
            }
        }
    }

    /// Restore touch after an e-paper transaction.
    ///
    /// The fast path validates the product ID at the last known address, reads
    /// its configured range, clears stale status, and restores INT. A failed
    /// probe falls back to the full deterministic reset/address scan.
    pub fn resume_after_refresh(&mut self) -> Result<ResumeOutcome, TouchError> {
        bump(&mut self.telemetry.resume_attempts);
        let previous_address = self.address;
        if self.initialized && self.configure_at(previous_address).is_ok() {
            self.address = previous_address;
            self.initialized = true;
            self.disarm_input();
            bump(&mut self.telemetry.fast_resumes);
            return Ok(ResumeOutcome::Fast {
                address: previous_address,
            });
        }

        let address = self.initialize()?;
        bump(&mut self.telemetry.reset_resumes);
        Ok(ResumeOutcome::Reinitialized {
            previous_address,
            address,
        })
    }

    pub const fn address(&self) -> u8 {
        self.address
    }

    pub const fn raw_range(&self) -> (u16, u16) {
        (self.raw_max_x, self.raw_max_y)
    }

    pub const fn telemetry(&self) -> TouchTelemetry {
        self.telemetry
    }

    pub const fn input_armed(&self) -> bool {
        self.input_gate.is_armed()
    }

    fn read_point_event(
        &mut self,
        reported_contacts: u8,
    ) -> Result<Option<TouchEvent>, TouchError> {
        let mut payload = [0_u8; 8];
        let point_result = self.read_register(self.address, GT911_POINT_1_REGISTER, &mut payload);
        let clear_result = self.clear_status_at(self.address);
        point_result?;
        clear_result?;
        bump(&mut self.telemetry.point_reads);

        // INT can become active before the status count is latched. An empty
        // fallback payload is a release/no-data sample, not a point at (0, 0).
        if reported_contacts == 0 && gt911_point_payload_is_empty(payload) {
            if self.input_gate.observe(TouchGateObservation::Release) != TouchGateDecision::Pass {
                bump(&mut self.telemetry.gated_releases);
                self.reset_contact_state();
                return Ok(None);
            }
            return Ok(self.release_event());
        }

        let raw = decode_gt911_point(payload);
        let (x, y) = scale_touch_to_display(raw.x, raw.y, self.raw_max_x, self.raw_max_y).ok_or(
            TouchError::InvalidCoordinateRange {
                address: self.address,
                max_x: self.raw_max_x,
                max_y: self.raw_max_y,
            },
        )?;
        let point = Point {
            track_id: raw.track_id,
            x,
            y,
            area: raw.area,
        };
        let contact = TouchContact {
            track_id: point.track_id,
            x: point.x,
            y: point.y,
        };
        if self.input_gate.observe(TouchGateObservation::Contact) != TouchGateDecision::Pass {
            bump(&mut self.telemetry.gated_contacts);
            self.reset_contact_state();
            return Ok(None);
        }
        let transition = self.edges.update(Some(contact));
        self.last_point = Some(point.clone());

        Ok(match transition {
            Some(TouchTransition::Down) => {
                bump(&mut self.telemetry.down_events);
                Some(TouchEvent::Down(point))
            }
            Some(TouchTransition::Move) => {
                bump(&mut self.telemetry.move_events);
                Some(TouchEvent::Move(point))
            }
            Some(TouchTransition::Up) => unreachable!("a contact sample cannot produce an up edge"),
            None => {
                bump(&mut self.telemetry.suppressed_samples);
                None
            }
        })
    }

    fn release_event(&mut self) -> Option<TouchEvent> {
        let transition = self.edges.update(None);
        let last = self.last_point.take();
        if transition == Some(TouchTransition::Up) {
            bump(&mut self.telemetry.up_events);
            Some(TouchEvent::Up { last })
        } else {
            bump(&mut self.telemetry.idle_releases);
            None
        }
    }

    fn infer_idle_release(&mut self) -> Option<TouchEvent> {
        if self.edges.observe_idle() != Some(TouchTransition::Up) {
            return None;
        }

        bump(&mut self.telemetry.inferred_idle_releases);
        bump(&mut self.telemetry.up_events);
        Some(TouchEvent::Up {
            last: self.last_point.take(),
        })
    }

    fn configure_at(&mut self, address: u8) -> Result<(), TouchError> {
        let mut product_id = [0_u8; 4];
        self.read_register(address, GT911_PRODUCT_ID_REGISTER, &mut product_id)?;
        bump(&mut self.telemetry.product_probes);
        if !gt911_product_id_valid(product_id) {
            return Err(TouchError::UnexpectedProductId {
                address,
                actual: product_id,
            });
        }

        self.write_byte(address, GT911_COMMAND_REGISTER, 0)?;
        let (max_x, max_y) = self.read_coordinate_range(address)?;
        self.clear_status_at(address)?;
        self.restore_interrupt_input()?;
        self.raw_max_x = max_x;
        self.raw_max_y = max_y;
        self.address = address;
        Ok(())
    }

    fn read_coordinate_range(&mut self, address: u8) -> Result<(u16, u16), TouchError> {
        let mut raw = [0_u8; 4];
        self.read_register(address, GT911_MAX_X_REGISTER, &mut raw)?;
        bump(&mut self.telemetry.range_reads);
        let max_x = u16::from_le_bytes([raw[0], raw[1]]);
        let max_y = u16::from_le_bytes([raw[2], raw[3]]);
        if max_x == 0 || max_y == 0 {
            return Err(TouchError::InvalidCoordinateRange {
                address,
                max_x,
                max_y,
            });
        }
        Ok((max_x, max_y))
    }

    fn clear_status_at(&mut self, address: u8) -> Result<(), TouchError> {
        self.write_byte(address, GT911_STATUS_REGISTER, 0)?;
        bump(&mut self.telemetry.status_clears);
        Ok(())
    }

    fn read_register(
        &mut self,
        address: u8,
        register: u16,
        buffer: &mut [u8],
    ) -> Result<(), TouchError> {
        let register_bytes = gt911_register_bytes(register);
        let mut final_error = None;
        for attempt in 0..I2C_ATTEMPTS {
            match self
                .i2c
                .write_read(address, &register_bytes, buffer, I2C_TIMEOUT_TICKS)
            {
                Ok(()) => return Ok(()),
                Err(error) => {
                    bump(&mut self.telemetry.i2c_failures);
                    final_error = Some(error);
                    if attempt + 1 < I2C_ATTEMPTS {
                        bump(&mut self.telemetry.i2c_retries);
                        Ets::delay_us(I2C_RETRY_DELAY_US);
                    }
                }
            }
        }
        Err(TouchError::I2c {
            operation: I2cOperation::Read,
            address,
            register,
            source: final_error.expect("the retry loop always attempts at least once"),
        })
    }

    fn write_byte(&mut self, address: u8, register: u16, value: u8) -> Result<(), TouchError> {
        let [register_high, register_low] = gt911_register_bytes(register);
        let command = [register_high, register_low, value];
        let mut final_error = None;
        for attempt in 0..I2C_ATTEMPTS {
            match self.i2c.write(address, &command, I2C_TIMEOUT_TICKS) {
                Ok(()) => return Ok(()),
                Err(error) => {
                    bump(&mut self.telemetry.i2c_failures);
                    final_error = Some(error);
                    if attempt + 1 < I2C_ATTEMPTS {
                        bump(&mut self.telemetry.i2c_retries);
                        Ets::delay_us(I2C_RETRY_DELAY_US);
                    }
                }
            }
        }
        Err(TouchError::I2c {
            operation: I2cOperation::Write,
            address,
            register,
            source: final_error.expect("the retry loop always attempts at least once"),
        })
    }

    fn hardware_reset_for_address(&mut self, address: u8) -> Result<(), TouchError> {
        bump(&mut self.telemetry.hardware_resets);
        FreeRtos::delay_ms(1);
        self.drive_interrupt(false)?;
        self.reset.set_low().map_err(|source| TouchError::Gpio {
            operation: "assert reset",
            source,
        })?;
        FreeRtos::delay_ms(11);

        self.set_interrupt_level(address == TOUCH_ADDRESS_FALLBACK)?;
        Ets::delay_us(110);
        self.reset.set_high().map_err(|source| TouchError::Gpio {
            operation: "release reset",
            source,
        })?;
        FreeRtos::delay_ms(6);
        self.set_interrupt_level(false)?;
        FreeRtos::delay_ms(51);
        self.restore_interrupt_input()?;
        FreeRtos::delay_ms(120);
        Ok(())
    }

    fn drive_interrupt(&mut self, high: bool) -> Result<(), TouchError> {
        let pin = self.interrupt.pin() as sys::gpio_num_t;
        check_gpio(
            unsafe { sys::gpio_set_level(pin, u32::from(high)) },
            "preset INT level",
        )?;
        check_gpio(
            unsafe { sys::gpio_set_direction(pin, sys::gpio_mode_t_GPIO_MODE_OUTPUT) },
            "configure INT as output",
        )
    }

    fn set_interrupt_level(&mut self, high: bool) -> Result<(), TouchError> {
        let pin = self.interrupt.pin() as sys::gpio_num_t;
        check_gpio(
            unsafe { sys::gpio_set_level(pin, u32::from(high)) },
            "set INT address-selection level",
        )
    }

    fn restore_interrupt_input(&mut self) -> Result<(), TouchError> {
        let pin = self.interrupt.pin() as sys::gpio_num_t;
        check_gpio(
            unsafe { sys::gpio_set_pull_mode(pin, sys::gpio_pull_mode_t_GPIO_PULLUP_ONLY) },
            "enable INT pull-up",
        )?;
        check_gpio(
            unsafe { sys::gpio_set_direction(pin, sys::gpio_mode_t_GPIO_MODE_INPUT) },
            "configure INT as input",
        )
    }

    fn reset_contact_state(&mut self) {
        self.edges.reset();
        self.last_point = None;
    }

    fn disarm_input(&mut self) {
        self.input_gate.disarm();
        self.reset_contact_state();
        bump(&mut self.telemetry.input_disarms);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TouchEvent {
    Down(Point),
    Move(Point),
    Up { last: Option<Point> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeOutcome {
    Fast { address: u8 },
    Reinitialized { previous_address: u8, address: u8 },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TouchTelemetry {
    pub initializations: u64,
    pub address_attempts: u64,
    pub fallback_address_selections: u64,
    pub hardware_resets: u64,
    pub product_probes: u64,
    pub probe_failures: u64,
    pub range_reads: u64,
    pub polls: u64,
    pub status_reads: u64,
    pub point_reads: u64,
    pub status_clears: u64,
    pub status_fallback_reads: u64,
    pub idle_polls: u64,
    pub idle_releases: u64,
    pub inferred_idle_releases: u64,
    pub input_disarms: u64,
    pub rearm_completions: u64,
    pub gated_idle_polls: u64,
    pub gated_contacts: u64,
    pub gated_releases: u64,
    pub suppressed_samples: u64,
    pub down_events: u64,
    pub move_events: u64,
    pub up_events: u64,
    pub i2c_failures: u64,
    pub i2c_retries: u64,
    pub resume_attempts: u64,
    pub fast_resumes: u64,
    pub reset_resumes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I2cOperation {
    Read,
    Write,
}

#[derive(Debug)]
pub enum TouchError {
    Gpio {
        operation: &'static str,
        source: EspError,
    },
    I2c {
        operation: I2cOperation,
        address: u8,
        register: u16,
        source: EspError,
    },
    NotInitialized,
    NotFound,
    UnexpectedProductId {
        address: u8,
        actual: [u8; 4],
    },
    InvalidCoordinateRange {
        address: u8,
        max_x: u16,
        max_y: u16,
    },
    InvalidPointCount {
        address: u8,
        status: u8,
        count: u8,
    },
}

impl core::fmt::Display for TouchError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Gpio { operation, source } => {
                write!(
                    formatter,
                    "GT911 GPIO operation '{operation}' failed: {source}"
                )
            }
            Self::I2c {
                operation,
                address,
                register,
                source,
            } => write!(
                formatter,
                "GT911 I2C {operation} failed at address 0x{address:02x}, register 0x{register:04x}: {source}"
            ),
            Self::NotInitialized => formatter.write_str("GT911 has not been initialized"),
            Self::NotFound => formatter.write_str("GT911 not found at 0x5d or 0x14"),
            Self::UnexpectedProductId { address, actual } => write!(
                formatter,
                "unexpected GT911 product ID at 0x{address:02x}: {actual:02x?}"
            ),
            Self::InvalidCoordinateRange {
                address,
                max_x,
                max_y,
            } => write!(
                formatter,
                "invalid GT911 coordinate range at 0x{address:02x}: {max_x} x {max_y}"
            ),
            Self::InvalidPointCount {
                address,
                status,
                count,
            } => write!(
                formatter,
                "invalid GT911 point count {count} at 0x{address:02x} (status 0x{status:02x})"
            ),
        }
    }
}

impl core::fmt::Display for I2cOperation {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read => formatter.write_str("read"),
            Self::Write => formatter.write_str("write"),
        }
    }
}

impl std::error::Error for TouchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Gpio { source, .. } | Self::I2c { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn check_gpio(result: sys::esp_err_t, operation: &'static str) -> Result<(), TouchError> {
    EspError::convert(result).map_err(|source| TouchError::Gpio { operation, source })
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

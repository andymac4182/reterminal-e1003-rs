use std::sync::Arc;

use esp_idf_svc::{
    hal::{
        delay::FreeRtos,
        gpio::{AnyOutputPin, Input, Output, PinDriver},
        spi::{SpiConfig, SpiDeviceDriver, SpiDriver},
        units::Hertz,
    },
    sys::EspError,
};
use it8951::It8951Io;

const IT8951_PROBE_HZ: u32 = 1_000_000;
const IT8951_DEFAULT_RUN_HZ: u32 = 10_000_000;
const IT8951_EXPERIMENTAL_RUN_HZ: u32 = 20_000_000;
const IT8951_CONSERVATIVE_RUN_HZ: u32 = 4_000_000;
const IT8951_MIN_RUN_HZ: u32 = IT8951_CONSERVATIVE_RUN_HZ;
const IT8951_MAX_RUN_HZ: u32 = 24_000_000;
const IT8951_RUN_HZ: u32 = match option_env!("E1003_IT8951_RUN_HZ") {
    Some(value) => parse_run_hz(value),
    None => IT8951_DEFAULT_RUN_HZ,
};
const IT8951_RUN_HZ_SOURCE: &str = match option_env!("E1003_IT8951_RUN_HZ") {
    Some(_) => "build_override",
    None => "default",
};

const fn run_clock_profile(hertz: u32) -> &'static str {
    match hertz {
        IT8951_EXPERIMENTAL_RUN_HZ => "experimental_20mhz",
        IT8951_DEFAULT_RUN_HZ => "qualified_10mhz",
        IT8951_CONSERVATIVE_RUN_HZ => "conservative_4mhz",
        _ => "custom",
    }
}

const fn parse_run_hz(value: &str) -> u32 {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        panic!("E1003_IT8951_RUN_HZ must be a decimal frequency in hertz");
    }

    let mut parsed = 0_u32;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if !byte.is_ascii_digit() {
            panic!("E1003_IT8951_RUN_HZ must contain decimal digits only");
        }
        let digit = (byte - b'0') as u32;
        if parsed > (u32::MAX - digit) / 10 {
            panic!("E1003_IT8951_RUN_HZ does not fit in u32");
        }
        parsed = parsed * 10 + digit;
        index += 1;
    }

    if parsed < IT8951_MIN_RUN_HZ || parsed > IT8951_MAX_RUN_HZ {
        panic!("E1003_IT8951_RUN_HZ must be between 4000000 and 24000000");
    }
    parsed
}

type SharedSpiDevice = SpiDeviceDriver<'static, Arc<SpiDriver<'static>>>;
const IT8951_BULK_QUEUE_SIZE: usize = 1;

pub struct EspIt8951Io {
    probe_spi: SharedSpiDevice,
    run_spi: SharedSpiDevice,
    run_bulk_spi: SharedSpiDevice,
    run_speed_selected: bool,
    cs: PinDriver<'static, Output>,
    ready: PinDriver<'static, Input>,
    reset: PinDriver<'static, Output>,
    drive_enable: PinDriver<'static, Output>,
    controller_enable: PinDriver<'static, Output>,
}

impl EspIt8951Io {
    pub fn new(
        spi: SpiDriver<'static>,
        mut cs: PinDriver<'static, Output>,
        ready: PinDriver<'static, Input>,
        mut reset: PinDriver<'static, Output>,
        mut drive_enable: PinDriver<'static, Output>,
        mut controller_enable: PinDriver<'static, Output>,
    ) -> Result<Self, EspError> {
        // The safe quiescent state is established before this value can escape.
        cs.set_high()?;
        reset.set_high()?;
        drive_enable.set_low()?;
        controller_enable.set_low()?;

        // ESP-IDF stores clock configuration per device handle. All handles
        // share one bus and leave chip-select under the IT8951 protocol layer.
        let spi = Arc::new(spi);
        let probe_spi = SpiDeviceDriver::new(
            Arc::clone(&spi),
            None::<AnyOutputPin<'static>>,
            &SpiConfig::new().baudrate(Hertz(IT8951_PROBE_HZ)),
        )?;
        let run_spi = SpiDeviceDriver::new(
            Arc::clone(&spi),
            None::<AnyOutputPin<'static>>,
            &SpiConfig::new().baudrate(Hertz(IT8951_RUN_HZ)),
        )?;
        // Keep short commands and controller reads on low-overhead polling
        // transactions, but execute image payload through ESP-IDF's interrupt
        // queue. spi_device_get_trans_result blocks this task while DMA runs,
        // giving both watched FreeRTOS idle tasks regular scheduler time without
        // paying a full 10 ms tick after every 64 rows.
        let run_bulk_spi = SpiDeviceDriver::new(
            spi,
            None::<AnyOutputPin<'static>>,
            &SpiConfig::new()
                .baudrate(Hertz(IT8951_RUN_HZ))
                .polling(false)
                .queue_size(IT8951_BULK_QUEUE_SIZE),
        )?;
        log::info!(
            "IT8951_SPI_CONFIG probe_hz={IT8951_PROBE_HZ} run_hz={IT8951_RUN_HZ} \
             profile={} source={IT8951_RUN_HZ_SOURCE} rejected_experimental_hz={} \
             conservative_fallback_hz={} bulk_transport=interrupt_dma bulk_queue_size={}",
            run_clock_profile(IT8951_RUN_HZ),
            IT8951_EXPERIMENTAL_RUN_HZ,
            IT8951_CONSERVATIVE_RUN_HZ,
            IT8951_BULK_QUEUE_SIZE,
        );
        Ok(Self {
            probe_spi,
            run_spi,
            run_bulk_spi,
            run_speed_selected: false,
            cs,
            ready,
            reset,
            drive_enable,
            controller_enable,
        })
    }

    fn active_spi(&mut self) -> &mut SharedSpiDevice {
        if self.run_speed_selected {
            &mut self.run_spi
        } else {
            &mut self.probe_spi
        }
    }
}

impl It8951Io for EspIt8951Io {
    type Error = EspError;

    fn monotonic_ms(&self) -> Option<u64> {
        // ESP-IDF documents this monotonic timer as microseconds since boot.
        let microseconds = unsafe { esp_idf_svc::sys::esp_timer_get_time() };
        (microseconds >= 0).then_some(microseconds as u64 / 1_000)
    }

    fn cs(&mut self, high: bool) -> Result<(), Self::Error> {
        if high {
            self.cs.set_high()
        } else {
            self.cs.set_low()
        }
    }

    fn switch_to_probe_speed(&mut self) -> Result<(), Self::Error> {
        self.run_speed_selected = false;
        Ok(())
    }

    fn switch_to_run_speed(&mut self) -> Result<(), Self::Error> {
        self.run_speed_selected = true;
        Ok(())
    }

    fn reset(&mut self, high: bool) -> Result<(), Self::Error> {
        if high {
            self.reset.set_high()
        } else {
            self.reset.set_low()
        }
    }

    fn drive_enable(&mut self, enabled: bool) -> Result<(), Self::Error> {
        if enabled {
            self.drive_enable.set_high()
        } else {
            self.drive_enable.set_low()
        }
    }

    fn controller_enable(&mut self, enabled: bool) -> Result<(), Self::Error> {
        if enabled {
            self.controller_enable.set_high()
        } else {
            self.controller_enable.set_low()
        }
    }

    fn ready(&mut self) -> Result<bool, Self::Error> {
        Ok(self.ready.is_high())
    }

    fn delay_ms(&mut self, milliseconds: u32) {
        FreeRtos::delay_ms(milliseconds);
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.active_spi().write(bytes)
    }

    fn bulk_write_is_cooperative(&self) -> bool {
        self.run_speed_selected
    }

    fn write_bulk(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        if self.run_speed_selected {
            self.run_bulk_spi.write(bytes)
        } else {
            // Bulk loads are not valid before initialization, but retaining a
            // probe-speed fallback keeps this adapter total and fail-safe.
            self.probe_spi.write(bytes)
        }
    }

    fn transfer_in_place(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.active_spi().transfer_in_place(bytes)
    }
}

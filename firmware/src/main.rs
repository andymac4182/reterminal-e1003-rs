mod hardware;
mod network;
mod touch;

// esp-idf-sys owns the descriptor layout and emits cfg names that are supplied
// by its build script but are intentionally opaque to this binary crate.
#[allow(unexpected_cfgs)]
const _: () = {
    esp_idf_svc::sys::esp_app_desc!();
};

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use e1003_ui::{
    DamageRect, DashboardAction, DashboardEvent, DashboardModalState, DashboardModel,
    DashboardRenderer, Gray4FrameBuffer,
};
use embedded_graphics::pixelcolor::{Gray4, GrayColor};
use esp_idf_svc::{
    hal::{
        delay::FreeRtos,
        gpio::{Output, PinDriver, Pull},
        i2c::{I2cConfig, I2cDriver},
        peripherals::Peripherals,
        spi::{Dma, SpiDriver, SpiDriverConfig},
        units::Hertz,
    },
    log::EspLogger,
    sys,
};
use hardware::EspIt8951Io;
use it8951::{Gray4RefreshReport, Gray4Region, It8951};
use network::{
    DashboardNetwork, DisplayMode, DisplayRegionTelemetry, DisplayTelemetry, SETUP_TOKEN_BYTES,
    SharedDashboard, TouchTelemetry as NetworkTouchTelemetry, WsEvent, WsEventSource,
    WsRenderPhase, WsTouchPhase, publish_ws_event,
};
use touch::{ResumeOutcome, TouchEvent, TouchPanel};

const EXPECTED_FLASH_BYTES: u32 = 32 * 1024 * 1024;
const MIN_PSRAM_BYTES: usize = 8 * 1024 * 1024;
const SOFTAP_SSID: &str = "E1003-Dashboard";
const FULL_REFRESH_AFTER_PARTIALS: u32 = 20;
// The HTTP server runs in another FreeRTOS task. Yield one scheduler tick after
// preparing a remote revision so a newer queued PUT can supersede it before
// any slow panel I/O begins. At the configured 100 Hz tick this costs at most
// about 10 ms for an isolated update and can avoid an entire stale refresh.
const NETWORK_POST_RENDER_YIELD_MS: u32 = 1;

fn main() -> Result<()> {
    sys::link_patches();
    EspLogger::initialize_default();
    log::info!("E1003_RUST_BOOT version={}", env!("CARGO_PKG_VERSION"));

    let peripherals = Peripherals::take().context("ESP peripherals already taken")?;
    let pins = peripherals.pins;

    // Establish every switched peripheral in a safe, powered-down state first.
    let mut status_led = PinDriver::output(pins.gpio16)?;
    status_led.set_high()?; // Active-low LED.
    let mut display_cs = PinDriver::output(pins.gpio10)?;
    display_cs.set_high()?;
    let display_ready = PinDriver::input(pins.gpio13, Pull::Floating)?;
    let mut display_reset = PinDriver::output(pins.gpio12)?;
    display_reset.set_high()?;
    let mut display_drive_enable = PinDriver::output(pins.gpio11)?;
    display_drive_enable.set_low()?;
    let mut display_controller_enable = PinDriver::output(pins.gpio21)?;
    display_controller_enable.set_low()?;
    let mut microphone_enable = PinDriver::output(pins.gpio38)?;
    microphone_enable.set_low()?;
    let mut sd_power_enable = PinDriver::output(pins.gpio39)?;
    sd_power_enable.set_low()?;
    let mut battery_divider_enable = PinDriver::output(pins.gpio40)?;
    battery_divider_enable.set_low()?;
    let mut buzzer = PinDriver::output(pins.gpio45)?;
    buzzer.set_low()?;
    let mut header_power_enable = PinDriver::output(pins.gpio46)?;
    header_power_enable.set_low()?;

    // Validate and allocate everything large before either display rail is
    // enabled. Any failure up to this point leaves GPIO11 and GPIO21 low.
    validate_memory_configuration()?;
    let mut frame = Gray4FrameBuffer::try_new(Gray4::WHITE)
        .map_err(|_| anyhow!("failed to allocate 1,314,144-byte framebuffer"))?;
    let mut render_frame = Gray4FrameBuffer::try_new(Gray4::WHITE)
        .map_err(|_| anyhow!("failed to allocate second 1,314,144-byte framebuffer"))?;
    validate_framebuffer_location(&frame)?;
    validate_framebuffer_location(&render_frame)?;

    // One volatile per-boot secret authorizes the dashboard API and, when the
    // station is unavailable, also protects the fallback WPA2 access point.
    // The network layer places it on the initial panel but never in a log.
    let setup_token = random_setup_token();
    let model = DashboardModel::default();
    let shared = Arc::new(Mutex::new(SharedDashboard {
        model: model.clone(),
        revision: 0,
        pending_frame: None,
        touch: NetworkTouchTelemetry::default(),
        display: DisplayTelemetry {
            refresh_in_progress: true,
            ..DisplayTelemetry::default()
        },
    }));
    // Resolve the station connection or start the isolated fallback AP while
    // both display rails are still off. The network layer publishes the exact
    // reachable address into the shared model before starting its handlers.
    let _network = DashboardNetwork::start(
        peripherals.modem,
        SOFTAP_SSID,
        &setup_token,
        Arc::clone(&shared),
    )
    .context("could not start dashboard Wi-Fi/HTTP service")?;
    let mut model = shared
        .lock()
        .map_err(|_| anyhow!("dashboard state poisoned"))?
        .model
        .clone();
    let initial_render_started = Instant::now();
    let mut zones = DashboardRenderer::render(&mut frame, &model)?;
    let initial_render_ms = initial_render_started.elapsed().as_millis() as u64;

    let refresh_button = PinDriver::input(pins.gpio3, Pull::Floating)?;
    let right_button = PinDriver::input(pins.gpio4, Pull::Floating)?;
    let left_button = PinDriver::input(pins.gpio5, Pull::Floating)?;

    let i2c = I2cDriver::new(
        peripherals.i2c0,
        pins.gpio19,
        pins.gpio20,
        &I2cConfig::new().baudrate(Hertz(400_000)),
    )?;
    let touch_reset = PinDriver::output(pins.gpio48)?;
    let touch_interrupt = PinDriver::input(pins.gpio2, Pull::Up)?;
    let mut touch = TouchPanel::new(i2c, touch_reset, touch_interrupt);

    let spi_driver = SpiDriver::new(
        peripherals.spi2,
        pins.gpio7,
        pins.gpio9,
        Some(pins.gpio8),
        &SpiDriverConfig::new().dma(Dma::Auto(4096)),
    )?;
    let display_io = EspIt8951Io::new(
        spi_driver,
        display_cs,
        display_ready,
        display_reset,
        display_drive_enable,
        display_controller_enable,
    )?;
    let mut display = It8951::new(display_io);

    status_led.set_low()?;
    let info = display
        .initialize()
        .map_err(|error| anyhow!("IT8951 initialization failed: {error}"))?;
    log::info!(
        "IT8951_READY width={} height={} image_buffer=0x{:08x}",
        info.width,
        info.height,
        info.image_buffer_address
    );
    match display.read_vcom_mv() {
        Ok(vcom) => log::info!("IT8951_VCOM millivolts={vcom} preserved=true"),
        Err(error) => log::warn!("could not read VCOM; leaving it unchanged: {error}"),
    }
    if let Err(error) = display.set_temperature_celsius(25) {
        let _ = display.power_off();
        return Err(anyhow!("could not set display temperature: {error}"));
    }

    let mut partial_refreshes_since_full = 0_u32;
    let (_, mut touch_available) = refresh_and_recover_touch(
        &mut display,
        &frame,
        &mut touch,
        &shared,
        RefreshIntent {
            revision: 0,
            mode: DisplayMode::Model,
            damage: DamageRect::FULL_SCREEN,
            render_ms: initial_render_ms,
        },
        &mut partial_refreshes_since_full,
    )?;
    status_led.set_high()?;
    log::info!("DASHBOARD_READY interactive=true");

    let mut previous_buttons = [false; 3];
    let mut streamed_buttons = [false; 3];
    let mut consecutive_touch_failures = 0_u8;
    let mut observed_revision = 0;
    let mut displayed_mode = DisplayMode::Model;
    let mut next_touch_recovery = Instant::now();
    'dashboard: loop {
        let network_update = {
            let mut guard = shared
                .lock()
                .map_err(|_| anyhow!("dashboard state poisoned"))?;
            (guard.revision != observed_revision).then(|| {
                (
                    guard.revision,
                    guard.pending_frame.take(),
                    guard.model.clone(),
                )
            })
        };
        if let Some((revision, uploaded_frame, updated_model)) = network_update {
            let render_started = Instant::now();
            let (mode, next_zones) = if let Some(uploaded_frame) = uploaded_frame {
                if uploaded_frame.len() != frame.as_mut_bytes().len() {
                    return Err(anyhow!(
                        "queued Gray4 frame has {} bytes; expected {}",
                        uploaded_frame.len(),
                        frame.as_mut_bytes().len()
                    ));
                }
                render_frame.as_mut_bytes().copy_from_slice(&uploaded_frame);
                // A raw image has no implicit semantic touch targets. The
                // three physical buttons can always return to a model page.
                (DisplayMode::Frame, Vec::new())
            } else {
                let next_zones = DashboardRenderer::render(&mut render_frame, &updated_model)?;
                (DisplayMode::Model, next_zones)
            };
            let damage = frame.damage_against(&render_frame);
            FreeRtos::delay_ms(NETWORK_POST_RENDER_YIELD_MS);
            let render_ms = render_started.elapsed().as_millis() as u64;

            // A newer HTTP write can arrive while a full model is rendering.
            // Never begin a multi-second panel update for a revision that is
            // already obsolete; the next loop iteration renders only the
            // newest complete state.
            if !revision_is_current(&shared, revision)? {
                record_coalesced_revision(&shared, revision)?;
                log::info!("DISPLAY_REVISION_COALESCED revision={revision}");
                continue;
            }

            if damage.is_none() {
                complete_noop_revision(&shared, revision, mode, render_ms)?;
                model = updated_model;
                zones = next_zones;
                observed_revision = revision;
                displayed_mode = mode;
                log::info!("DISPLAY_REFRESH_SKIPPED revision={revision} reason=identical_pixels");
                continue;
            }
            let (_, recovered) = refresh_and_recover_touch(
                &mut display,
                &render_frame,
                &mut touch,
                &shared,
                RefreshIntent {
                    revision,
                    mode,
                    damage: damage.expect("the no-op case returned above"),
                    render_ms,
                },
                &mut partial_refreshes_since_full,
            )?;
            core::mem::swap(&mut frame, &mut render_frame);
            model = updated_model;
            zones = next_zones;
            touch_available = recovered;
            observed_revision = revision;
            displayed_mode = mode;
        }

        let buttons = [
            refresh_button.is_low(),
            right_button.is_low(),
            left_button.is_low(),
        ];
        for (index, pressed) in buttons.into_iter().enumerate() {
            if pressed != streamed_buttons[index] {
                publish_ws_event(WsEvent::Button {
                    index: index as u8,
                    pressed,
                });
                streamed_buttons[index] = pressed;
            }
            if pressed && !previous_buttons[index] {
                let event = DashboardEvent::Button(index as u8);
                let previous_page = model.page;
                let previous_modal = model.active_modal;
                // Raw frames deliberately have no semantic touch zones. Any
                // physical button is nevertheless an escape hatch back to the
                // model renderer, including the button for the model's already
                // selected page.
                if local_event_damage(&mut model, event, &zones, displayed_mode).is_some() {
                    // Publish before the slow panel refresh. A concurrent HTTP
                    // PUT that arrives during the refresh will then remain the
                    // newest revision. The expected-revision check also closes the
                    // race between the loop's network snapshot and this input.
                    let Some(revision) = sync_model_if_current(&shared, &model, observed_revision)?
                    else {
                        log::info!(
                            "LOCAL_INPUT_DEFERRED expected_revision={} reason=newer_http_revision",
                            observed_revision
                        );
                        // Keep this button's previous state unchanged so a
                        // still-held press can be retried against the newest
                        // model after the network revision is rendered.
                        continue 'dashboard;
                    };
                    observed_revision = revision;
                    publish_model_transition(
                        previous_page,
                        previous_modal,
                        &model,
                        WsEventSource::Button,
                    );
                    publish_ws_event(WsEvent::Render {
                        phase: WsRenderPhase::Accepted,
                        revision,
                    });
                    log::info!(
                        "LOCAL_INPUT_ACCEPTED source=button index={} revision={revision}",
                        index
                    );
                    let render_started = Instant::now();
                    let next_zones = DashboardRenderer::render(&mut render_frame, &model)?;
                    let damage = frame.damage_against(&render_frame);
                    let render_ms = render_started.elapsed().as_millis() as u64;
                    if !revision_is_current(&shared, observed_revision)? {
                        record_coalesced_revision(&shared, observed_revision)?;
                        log::info!(
                            "DISPLAY_REVISION_COALESCED revision={} source=button",
                            observed_revision
                        );
                        continue 'dashboard;
                    }
                    if damage.is_none() {
                        complete_noop_revision(
                            &shared,
                            observed_revision,
                            DisplayMode::Model,
                            render_ms,
                        )?;
                        zones = next_zones;
                        displayed_mode = DisplayMode::Model;
                        log::info!(
                            "DISPLAY_REFRESH_SKIPPED revision={} source=button reason=identical_pixels",
                            observed_revision
                        );
                        previous_buttons[index] = pressed;
                        continue 'dashboard;
                    }
                    let (_, recovered) = refresh_local_input_with_feedback(
                        &mut status_led,
                        &mut display,
                        &render_frame,
                        &mut touch,
                        &shared,
                        RefreshIntent {
                            revision: observed_revision,
                            mode: DisplayMode::Model,
                            damage: damage.expect("the no-op case returned above"),
                            render_ms,
                        },
                        &mut partial_refreshes_since_full,
                    )?;
                    core::mem::swap(&mut frame, &mut render_frame);
                    zones = next_zones;
                    touch_available = recovered;
                    displayed_mode = DisplayMode::Model;
                }
            }
            previous_buttons[index] = pressed;
        }

        if touch_available {
            match touch.poll_event() {
                Ok(Some(TouchEvent::Down(point))) => {
                    consecutive_touch_failures = 0;
                    let (x, y) = (point.x, point.y);
                    log::info!("TOUCH x={x} y={y} track={}", point.track_id);
                    publish_touch_event(&shared, "down", Some((x, y)))?;
                    let previous_page = model.page;
                    let previous_modal = model.active_modal;
                    if local_event_damage(
                        &mut model,
                        DashboardEvent::Touch { x, y },
                        &zones,
                        displayed_mode,
                    )
                    .is_some()
                    {
                        let Some(revision) =
                            sync_model_if_current(&shared, &model, observed_revision)?
                        else {
                            log::info!(
                                "LOCAL_INPUT_DEFERRED expected_revision={} reason=newer_http_revision",
                                observed_revision
                            );
                            continue 'dashboard;
                        };
                        observed_revision = revision;
                        publish_model_transition(
                            previous_page,
                            previous_modal,
                            &model,
                            WsEventSource::Touch,
                        );
                        publish_ws_event(WsEvent::Render {
                            phase: WsRenderPhase::Accepted,
                            revision,
                        });
                        log::info!(
                            "LOCAL_INPUT_ACCEPTED source=touch x={x} y={y} revision={revision}"
                        );
                        let render_started = Instant::now();
                        let next_zones = DashboardRenderer::render(&mut render_frame, &model)?;
                        let damage = frame.damage_against(&render_frame);
                        let render_ms = render_started.elapsed().as_millis() as u64;
                        if !revision_is_current(&shared, observed_revision)? {
                            record_coalesced_revision(&shared, observed_revision)?;
                            log::info!(
                                "DISPLAY_REVISION_COALESCED revision={} source=touch",
                                observed_revision
                            );
                            continue 'dashboard;
                        }
                        if damage.is_none() {
                            complete_noop_revision(
                                &shared,
                                observed_revision,
                                DisplayMode::Model,
                                render_ms,
                            )?;
                            zones = next_zones;
                            displayed_mode = DisplayMode::Model;
                            log::info!(
                                "DISPLAY_REFRESH_SKIPPED revision={} source=touch reason=identical_pixels",
                                observed_revision
                            );
                            continue 'dashboard;
                        }
                        let (_, recovered) = refresh_local_input_with_feedback(
                            &mut status_led,
                            &mut display,
                            &render_frame,
                            &mut touch,
                            &shared,
                            RefreshIntent {
                                revision: observed_revision,
                                mode: DisplayMode::Model,
                                damage: damage.expect("the no-op case returned above"),
                                render_ms,
                            },
                            &mut partial_refreshes_since_full,
                        )?;
                        core::mem::swap(&mut frame, &mut render_frame);
                        zones = next_zones;
                        touch_available = recovered;
                        displayed_mode = DisplayMode::Model;
                    }
                }
                Ok(Some(TouchEvent::Move(point))) => {
                    consecutive_touch_failures = 0;
                    publish_touch_event(&shared, "move", Some((point.x, point.y)))?;
                }
                Ok(Some(TouchEvent::Up { last })) => {
                    consecutive_touch_failures = 0;
                    publish_touch_event(
                        &shared,
                        "up",
                        last.as_ref().map(|point| (point.x, point.y)),
                    )?;
                }
                Ok(_) => consecutive_touch_failures = 0,
                Err(error) => {
                    consecutive_touch_failures = consecutive_touch_failures.saturating_add(1);
                    if consecutive_touch_failures == 1 {
                        log::warn!("touch poll failed: {error}");
                    }
                    if consecutive_touch_failures >= 5 {
                        log::warn!(
                            "GT911_RECOVERY_SCHEDULED after {} consecutive poll failures: {}",
                            consecutive_touch_failures,
                            error
                        );
                        touch_available = false;
                        next_touch_recovery = Instant::now() + Duration::from_secs(2);
                        publish_touch_error(&shared, &error, false)?;
                    }
                }
            }
        } else if Instant::now() >= next_touch_recovery {
            match touch.initialize() {
                Ok(address) => {
                    let (max_x, max_y) = touch.raw_range();
                    log::info!(
                        "GT911_RECOVERED address=0x{address:02x} range={}x{}",
                        max_x,
                        max_y
                    );
                    publish_touch_ready(&shared, &touch, true)?;
                    consecutive_touch_failures = 0;
                    touch_available = true;
                }
                Err(error) => {
                    log::warn!("GT911_RECOVERY_RETRY error={error}");
                    publish_touch_error(&shared, &error, false)?;
                    next_touch_recovery = Instant::now() + Duration::from_secs(2);
                }
            }
        }
        FreeRtos::delay_ms(20);
    }
}

/// Apply the rendered UI's semantic hit test and account for the one input
/// behavior that intentionally lives outside the model: a physical button
/// always exits raw-frame mode. Touches never invent targets for a raw image.
fn local_event_damage(
    model: &mut DashboardModel,
    event: DashboardEvent,
    zones: &[e1003_ui::TouchZone],
    displayed_mode: DisplayMode,
) -> Option<DamageRect> {
    let update = model.handle_with_damage(event, zones);
    if update.action == DashboardAction::Redraw {
        // A redraw with no classified damage must fail safe to the full panel.
        return Some(update.damage.unwrap_or(DamageRect::FULL_SCREEN));
    }
    (matches!(displayed_mode, DisplayMode::Frame) && matches!(event, DashboardEvent::Button(_)))
        .then_some(DamageRect::FULL_SCREEN)
}

fn revision_is_current(shared: &Arc<Mutex<SharedDashboard>>, revision: u64) -> Result<bool> {
    Ok(shared
        .lock()
        .map_err(|_| anyhow!("dashboard state poisoned"))?
        .revision
        == revision)
}

fn record_coalesced_revision(shared: &Arc<Mutex<SharedDashboard>>, revision: u64) -> Result<()> {
    {
        let mut guard = shared
            .lock()
            .map_err(|_| anyhow!("dashboard state poisoned"))?;
        guard.display.coalesced_count = guard.display.coalesced_count.saturating_add(1);
    }
    publish_ws_event(WsEvent::Render {
        phase: WsRenderPhase::Coalesced,
        revision,
    });
    Ok(())
}

/// Complete a revision whose rendered pixels already match the panel.
///
/// Semantic state (model-vs-frame mode and touch zones) may still change even
/// when every packed Gray4 byte is identical, so the revision is published as
/// rendered without disturbing the panel or its post-refresh touch gate.
fn complete_noop_revision(
    shared: &Arc<Mutex<SharedDashboard>>,
    revision: u64,
    mode: DisplayMode,
    render_ms: u64,
) -> Result<()> {
    {
        let mut guard = shared
            .lock()
            .map_err(|_| anyhow!("dashboard state poisoned"))?;
        guard.display.mode = mode;
        guard.display.rendered_revision = revision;
        guard.display.refresh_in_progress = false;
        guard.display.no_op_count = guard.display.no_op_count.saturating_add(1);
        guard.display.last_refresh_ms = Some(0);
        guard.display.last_render_ms = Some(render_ms);
        guard.display.last_upload_ms = Some(0);
        guard.display.last_waveform_ms = Some(0);
        guard.display.last_standby_ms = Some(0);
        guard.display.last_touch_resume_ms = Some(0);
        guard.display.last_total_ms = Some(render_ms);
        guard.display.last_region = None;
        guard.display.last_error = None;
    }
    publish_ws_event(WsEvent::Render {
        phase: WsRenderPhase::NoOp,
        revision,
    });
    Ok(())
}

fn publish_model_transition(
    previous_page: e1003_ui::DashboardPage,
    previous_modal: Option<DashboardModalState>,
    model: &DashboardModel,
    source: WsEventSource,
) {
    if model.page != previous_page {
        publish_ws_event(WsEvent::Page {
            page: model.page,
            previous_page: Some(previous_page),
            source,
        });
    }
    if model.active_modal != previous_modal {
        let modal = model.active_modal.or(previous_modal);
        let (metric_index, widget_index) = match modal {
            Some(DashboardModalState::Metric(index)) => (Some(index), None),
            Some(DashboardModalState::Widget(index)) => (None, Some(index)),
            None => (None, None),
        };
        publish_ws_event(WsEvent::Modal {
            open: model.active_modal.is_some(),
            source,
            metric_index,
            widget_index,
        });
    }
}

fn sync_model_if_current(
    shared: &Arc<Mutex<SharedDashboard>>,
    model: &DashboardModel,
    expected_revision: u64,
) -> Result<Option<u64>> {
    let mut guard = shared
        .lock()
        .map_err(|_| anyhow!("dashboard state poisoned"))?;
    Ok(replace_model_if_revision_matches(
        &mut guard,
        model,
        expected_revision,
    ))
}

fn replace_model_if_revision_matches(
    state: &mut SharedDashboard,
    model: &DashboardModel,
    expected_revision: u64,
) -> Option<u64> {
    if state.revision != expected_revision {
        return None;
    }
    state.model = model.clone();
    state.pending_frame = None;
    state.revision = state.revision.wrapping_add(1);
    Some(state.revision)
}

struct DisplayRefreshMeasurements {
    elapsed_ms: u64,
    upload_ms: Option<u64>,
    waveform_ms: Option<u64>,
    standby_ms: u64,
    region: DisplayRegionTelemetry,
}

#[derive(Clone, Copy)]
struct RefreshIntent {
    revision: u64,
    mode: DisplayMode,
    damage: DamageRect,
    render_ms: u64,
}

fn requested_driver_region(damage: DamageRect, partials_since_full: u32) -> Gray4Region {
    if damage.is_full_screen() || partials_since_full >= FULL_REFRESH_AFTER_PARTIALS {
        return Gray4Region::FULL;
    }
    let Some(damage) = damage.clip_to_display() else {
        return Gray4Region::FULL;
    };
    let Ok(x) = u16::try_from(damage.x) else {
        return Gray4Region::FULL;
    };
    let Ok(y) = u16::try_from(damage.y) else {
        return Gray4Region::FULL;
    };
    let Ok(width) = u16::try_from(damage.width) else {
        return Gray4Region::FULL;
    };
    let Ok(height) = u16::try_from(damage.height) else {
        return Gray4Region::FULL;
    };
    Gray4Region::new(x, y, width, height)
}

fn refresh_display(
    display: &mut It8951<EspIt8951Io>,
    frame: &Gray4FrameBuffer,
    damage: DamageRect,
    partials_since_full: &mut u32,
) -> Result<DisplayRefreshMeasurements> {
    let requested = requested_driver_region(damage, *partials_since_full);
    log::info!(
        "DISPLAY_REFRESH_STARTED bytes={} requested={}x{}@{},{} cleanup_after={}",
        frame.as_bytes().len(),
        requested.width,
        requested.height,
        requested.x,
        requested.y,
        FULL_REFRESH_AFTER_PARTIALS
    );
    let started = Instant::now();
    let report = match display.refresh_gray4_region(frame.as_bytes(), requested) {
        Ok(report) => report,
        Err(error) => {
            // A failed application task must not leave the panel power rails on
            // indefinitely. Try the orderly path first, then force both enables
            // low even if the controller is no longer responding.
            let _ = display.sleep();
            let _ = display.power_off();
            return Err(anyhow!("16-gray refresh failed: {error}"));
        }
    };
    let standby_started = Instant::now();
    if let Err(error) = display.standby() {
        let _ = display.sleep();
        let _ = display.power_off();
        return Err(anyhow!("display standby failed: {error}"));
    }
    let standby_ms = standby_started.elapsed().as_millis() as u64;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let full = report.refreshed_logical.is_full();
    if full {
        *partials_since_full = 0;
    } else {
        *partials_since_full = partials_since_full.saturating_add(1);
    }
    let region = display_region(report);
    log::info!(
        "DISPLAY_REFRESH_COMPLETE elapsed_ms={elapsed_ms} upload_ms={} waveform_ms={} standby_ms={standby_ms} logical={}x{}@{},{} controller={}x{}@{},{} full={full} partials_since_full={}",
        report.upload_ms.unwrap_or(0),
        report.waveform_ms.unwrap_or(0),
        report.refreshed_logical.width,
        report.refreshed_logical.height,
        report.refreshed_logical.x,
        report.refreshed_logical.y,
        report.controller_area.width,
        report.controller_area.height,
        report.controller_area.x,
        report.controller_area.y,
        *partials_since_full,
    );
    Ok(DisplayRefreshMeasurements {
        elapsed_ms,
        upload_ms: report.upload_ms,
        waveform_ms: report.waveform_ms,
        standby_ms,
        region,
    })
}

fn display_region(report: Gray4RefreshReport) -> DisplayRegionTelemetry {
    DisplayRegionTelemetry {
        x: report.refreshed_logical.x,
        y: report.refreshed_logical.y,
        width: report.refreshed_logical.width,
        height: report.refreshed_logical.height,
        full: report.refreshed_logical.is_full(),
    }
}

fn refresh_and_recover_touch(
    display: &mut It8951<EspIt8951Io>,
    frame: &Gray4FrameBuffer,
    touch: &mut TouchPanel,
    shared: &Arc<Mutex<SharedDashboard>>,
    intent: RefreshIntent,
    partials_since_full: &mut u32,
) -> Result<(u64, bool)> {
    {
        let mut guard = shared
            .lock()
            .map_err(|_| anyhow!("dashboard state poisoned"))?;
        guard.display.mode = intent.mode;
        guard.display.refresh_in_progress = true;
        guard.display.last_error = None;
    }
    publish_ws_event(WsEvent::Render {
        phase: WsRenderPhase::Started,
        revision: intent.revision,
    });

    let measurements = match refresh_display(display, frame, intent.damage, partials_since_full) {
        Ok(measurements) => measurements,
        Err(error) => {
            {
                let mut guard = shared
                    .lock()
                    .map_err(|_| anyhow!("dashboard state poisoned"))?;
                guard.display.refresh_in_progress = false;
                guard.display.last_error = Some(bounded_message(&error));
            }
            publish_ws_event(WsEvent::Render {
                phase: WsRenderPhase::Failed,
                revision: intent.revision,
            });
            return Err(error);
        }
    };

    let touch_resume_started = Instant::now();
    let touch_ready = match touch.resume_after_refresh() {
        Ok(outcome) => {
            match outcome {
                ResumeOutcome::Fast { address } => {
                    log::info!("GT911_RESUMED address=0x{address:02x} mode=fast");
                }
                ResumeOutcome::Reinitialized {
                    previous_address,
                    address,
                } => log::info!(
                    "GT911_RESUMED previous=0x{previous_address:02x} address=0x{address:02x} mode=reset"
                ),
            }
            let increment_recovery = matches!(outcome, ResumeOutcome::Reinitialized { .. })
                && touch.telemetry().initializations > 1;
            publish_touch_ready(shared, touch, increment_recovery)?;
            true
        }
        Err(error) => {
            log::warn!("GT911_RESUME_FAILED error={error}");
            publish_touch_error(shared, &error, false)?;
            false
        }
    };
    let touch_resume_ms = touch_resume_started.elapsed().as_millis() as u64;
    let total_ms = intent
        .render_ms
        .saturating_add(measurements.elapsed_ms)
        .saturating_add(touch_resume_ms);

    {
        let mut guard = shared
            .lock()
            .map_err(|_| anyhow!("dashboard state poisoned"))?;
        guard.display.mode = intent.mode;
        guard.display.rendered_revision = intent.revision;
        guard.display.refresh_in_progress = false;
        guard.display.refresh_count = guard.display.refresh_count.saturating_add(1);
        guard.display.last_refresh_ms = Some(measurements.elapsed_ms);
        guard.display.last_render_ms = Some(intent.render_ms);
        guard.display.last_upload_ms = measurements.upload_ms;
        guard.display.last_waveform_ms = measurements.waveform_ms;
        guard.display.last_standby_ms = Some(measurements.standby_ms);
        guard.display.last_touch_resume_ms = Some(touch_resume_ms);
        guard.display.last_total_ms = Some(total_ms);
        guard.display.last_region = Some(measurements.region);
        if measurements.region.full {
            guard.display.full_refresh_count = guard.display.full_refresh_count.saturating_add(1);
        } else {
            guard.display.partial_refresh_count =
                guard.display.partial_refresh_count.saturating_add(1);
        }
        guard.display.last_error = None;
    }
    publish_ws_event(WsEvent::Render {
        phase: WsRenderPhase::Completed,
        revision: intent.revision,
    });
    Ok((measurements.elapsed_ms, touch_ready))
}

/// Give immediate acknowledgement before the several-second e-paper refresh.
///
/// The LED is active-low. Feedback is deliberately best-effort so a GPIO
/// problem cannot suppress an otherwise valid dashboard update, and the high
/// level is attempted even when the display refresh fails.
fn refresh_local_input_with_feedback(
    status_led: &mut PinDriver<'_, Output>,
    display: &mut It8951<EspIt8951Io>,
    frame: &Gray4FrameBuffer,
    touch: &mut TouchPanel,
    shared: &Arc<Mutex<SharedDashboard>>,
    intent: RefreshIntent,
    partials_since_full: &mut u32,
) -> Result<(u64, bool)> {
    if let Err(error) = status_led.set_low() {
        log::warn!("STATUS_LED_FEEDBACK_FAILED phase=on error={error}");
    }
    let refresh_result =
        refresh_and_recover_touch(display, frame, touch, shared, intent, partials_since_full);
    if let Err(error) = status_led.set_high() {
        log::warn!("STATUS_LED_FEEDBACK_FAILED phase=off error={error}");
    }
    refresh_result
}

fn publish_touch_ready(
    shared: &Arc<Mutex<SharedDashboard>>,
    touch: &TouchPanel,
    recovered: bool,
) -> Result<()> {
    let (max_x, max_y) = touch.raw_range();
    let driver = touch.telemetry();
    log::debug!(
        "GT911_TELEMETRY polls={} down={} move={} up={} armed={} gated_contacts={} rearmed={} i2c_failures={} retries={} fast_resumes={} reset_resumes={}",
        driver.polls,
        driver.down_events,
        driver.move_events,
        driver.up_events,
        touch.input_armed(),
        driver.gated_contacts,
        driver.rearm_completions,
        driver.i2c_failures,
        driver.i2c_retries,
        driver.fast_resumes,
        driver.reset_resumes
    );
    let mut guard = shared
        .lock()
        .map_err(|_| anyhow!("dashboard state poisoned"))?;
    guard.touch.enabled = true;
    guard.touch.address = Some(touch.address());
    guard.touch.max_x = Some(max_x);
    guard.touch.max_y = Some(max_y);
    guard.touch.last_error = None;
    if recovered {
        guard.touch.recovery_count = guard.touch.recovery_count.saturating_add(1);
    }
    Ok(())
}

fn publish_touch_event(
    shared: &Arc<Mutex<SharedDashboard>>,
    phase: &'static str,
    coordinates: Option<(u16, u16)>,
) -> Result<()> {
    {
        let mut guard = shared
            .lock()
            .map_err(|_| anyhow!("dashboard state poisoned"))?;
        guard.touch.enabled = true;
        guard.touch.event_count = guard.touch.event_count.saturating_add(1);
        guard.touch.last_phase = Some(phase.into());
        if let Some((x, y)) = coordinates {
            guard.touch.last_x = Some(x);
            guard.touch.last_y = Some(y);
        }
        guard.touch.last_error = None;
    }
    let phase = match phase {
        "down" => WsTouchPhase::Down,
        "move" => WsTouchPhase::Move,
        "up" => WsTouchPhase::Up,
        _ => return Err(anyhow!("unsupported touch phase")),
    };
    publish_ws_event(WsEvent::Touch {
        phase,
        x: coordinates.map(|(x, _)| x),
        y: coordinates.map(|(_, y)| y),
    });
    Ok(())
}

fn publish_touch_error(
    shared: &Arc<Mutex<SharedDashboard>>,
    error: &touch::TouchError,
    enabled: bool,
) -> Result<()> {
    let mut guard = shared
        .lock()
        .map_err(|_| anyhow!("dashboard state poisoned"))?;
    guard.touch.enabled = enabled;
    guard.touch.last_error = Some(bounded_message(error));
    Ok(())
}

fn bounded_message(value: &impl core::fmt::Display) -> String {
    value.to_string().chars().take(192).collect()
}

fn validate_memory_configuration() -> Result<()> {
    unsafe {
        let mut flash_size = 0_u32;
        let flash_result = sys::esp_flash_get_size(sys::esp_flash_default_chip, &mut flash_size);
        let psram_initialized = sys::esp_psram_is_initialized();
        let psram = sys::esp_psram_get_size();
        let psram_heap = sys::heap_caps_get_total_size(sys::MALLOC_CAP_SPIRAM);
        let free_psram = sys::heap_caps_get_free_size(sys::MALLOC_CAP_SPIRAM);
        log::info!(
            "MEMORY flash_bytes={} flash_probe={} psram_initialized={} psram_bytes={} psram_heap_bytes={} psram_free_bytes={}",
            flash_size,
            flash_result,
            psram_initialized,
            psram,
            psram_heap,
            free_psram
        );
        if flash_result != sys::ESP_OK {
            return Err(anyhow!(
                "flash-size probe failed with ESP-IDF error {flash_result}; refusing to power display"
            ));
        }
        if flash_size != EXPECTED_FLASH_BYTES {
            return Err(anyhow!(
                "expected exactly {EXPECTED_FLASH_BYTES} bytes of flash, detected {flash_size}; refusing to power display"
            ));
        }
        if !psram_initialized || psram < MIN_PSRAM_BYTES {
            return Err(anyhow!(
                "expected initialized PSRAM with at least {MIN_PSRAM_BYTES} physical bytes, detected {psram}; refusing to power display"
            ));
        }
    }
    Ok(())
}

fn validate_framebuffer_location(frame: &Gray4FrameBuffer) -> Result<()> {
    let bytes = frame.as_bytes();
    if bytes.is_empty() {
        return Err(anyhow!("framebuffer is empty; refusing to power display"));
    }
    unsafe {
        // Vec storage is contiguous, so checking both endpoints proves the
        // complete allocation is within one external-RAM address range.
        let first_external = sys::esp_ptr_external_ram(bytes.as_ptr().cast());
        let last_external = sys::esp_ptr_external_ram(bytes.as_ptr().add(bytes.len() - 1).cast());
        log::info!(
            "FRAMEBUFFER bytes={} first_external_psram={} last_external_psram={}",
            bytes.len(),
            first_external,
            last_external
        );
        if !first_external || !last_external {
            return Err(anyhow!(
                "framebuffer is not wholly backed by external PSRAM; refusing to power display"
            ));
        }
    }
    Ok(())
}

fn random_setup_token() -> String {
    const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let _entropy_window = BootloaderRandomGuard::enable();
    let mut random = [0_u8; SETUP_TOKEN_BYTES];
    unsafe {
        sys::esp_fill_random(random.as_mut_ptr().cast(), random.len());
    }
    random
        .iter()
        .map(|byte| ALPHABET[usize::from(*byte) & 31] as char)
        .collect()
}

/// Enables ESP32-S3's non-RF hardware entropy source for the exact early-boot
/// interval in which the setup token is generated.
///
/// Wi-Fi has deliberately not been initialized when `random_setup_token` runs.
/// ESP-IDF therefore requires this source to be enabled explicitly before
/// `esp_fill_random`. The drop guard makes the matching disable unconditional
/// before any later Wi-Fi, ADC, or other peripheral initialization.
struct BootloaderRandomGuard;

impl BootloaderRandomGuard {
    fn enable() -> Self {
        unsafe {
            sys::bootloader_random_enable();
        }
        Self
    }
}

impl Drop for BootloaderRandomGuard {
    fn drop(&mut self) {
        unsafe {
            sys::bootloader_random_disable();
        }
    }
}

// Compile-time ABI guards for the exact ESP-IDF 5.5.3 entropy-window symbols.
const _: unsafe extern "C" fn() = sys::bootloader_random_enable;
const _: unsafe extern "C" fn() = sys::bootloader_random_disable;

#[cfg(all(test, not(target_os = "espidf")))]
mod tests {
    use super::*;
    use e1003_ui::{DashboardModal, DashboardModalState, DashboardPage, TouchAction, TouchZone};
    use embedded_graphics::{geometry::Size, primitives::Rectangle};

    fn shared_dashboard(revision: u64) -> SharedDashboard {
        SharedDashboard {
            model: DashboardModel::default(),
            revision,
            pending_frame: Some(vec![0x5a; 8]),
            touch: NetworkTouchTelemetry::default(),
            display: DisplayTelemetry::default(),
        }
    }

    #[test]
    fn local_model_publish_is_compare_and_swap() {
        let mut state = shared_dashboard(7);
        let original_model = state.model.clone();
        let mut requested_model = original_model.clone();
        requested_model.page = e1003_ui::DashboardPage::Detail;

        assert_eq!(
            replace_model_if_revision_matches(&mut state, &requested_model, 6),
            None
        );
        assert_eq!(state.revision, 7);
        assert_eq!(state.model, original_model);
        assert_eq!(state.pending_frame.as_deref(), Some(&[0x5a; 8][..]));

        assert_eq!(
            replace_model_if_revision_matches(&mut state, &requested_model, 7),
            Some(8)
        );
        assert_eq!(state.revision, 8);
        assert_eq!(state.model, requested_model);
        assert!(state.pending_frame.is_none());
    }

    #[test]
    fn touch_dispatch_uses_rendered_zones_for_tabs_and_modal_dismissal() {
        let mut model = DashboardModel::default();
        model.metrics[0].modal = Some(DashboardModal {
            title: "Display".into(),
            ..DashboardModal::default()
        });
        let open_metric = [TouchZone {
            bounds: Rectangle::new(
                embedded_graphics::geometry::Point::new(100, 300),
                Size::new(500, 400),
            ),
            action: TouchAction::OpenMetric(0),
        }];

        assert_eq!(
            local_event_damage(
                &mut model,
                DashboardEvent::Touch { x: 200, y: 400 },
                &open_metric,
                DisplayMode::Model,
            ),
            Some(DamageRect::new(552, 462, 768, 480))
        );
        assert_eq!(model.active_modal, Some(DashboardModalState::Metric(0)));

        // Modal zones replace the underlying body zones. The backdrop closes
        // instead of leaking the tap through to the metric card below it.
        let modal_zones = [
            TouchZone {
                bounds: Rectangle::new(
                    embedded_graphics::geometry::Point::new(624, 1260),
                    Size::new(624, 144),
                ),
                action: TouchAction::Navigate(DashboardPage::Detail),
            },
            TouchZone {
                bounds: Rectangle::new(
                    embedded_graphics::geometry::Point::new(0, 0),
                    Size::new(1872, 1260),
                ),
                action: TouchAction::CloseModal,
            },
        ];
        assert_eq!(
            local_event_damage(
                &mut model,
                DashboardEvent::Touch { x: 200, y: 400 },
                &modal_zones,
                DisplayMode::Model,
            ),
            Some(DamageRect::new(552, 462, 768, 480))
        );
        assert_eq!(model.active_modal, None);

        model.active_modal = Some(DashboardModalState::Metric(0));
        assert_eq!(
            local_event_damage(
                &mut model,
                DashboardEvent::Touch { x: 800, y: 1350 },
                &modal_zones,
                DisplayMode::Model,
            ),
            Some(DamageRect::FULL_SCREEN)
        );
        assert_eq!(model.page, DashboardPage::Detail);
        assert_eq!(model.active_modal, None);
    }

    #[test]
    fn raw_frame_ignores_touch_but_any_button_restores_model_mode() {
        let mut model = DashboardModel::default();
        assert_eq!(
            local_event_damage(
                &mut model,
                DashboardEvent::Touch { x: 800, y: 1350 },
                &[],
                DisplayMode::Frame,
            ),
            None
        );
        assert_eq!(
            local_event_damage(
                &mut model,
                DashboardEvent::Button(0),
                &[],
                DisplayMode::Frame,
            ),
            Some(DamageRect::FULL_SCREEN)
        );
        assert_eq!(
            local_event_damage(
                &mut model,
                DashboardEvent::Button(0),
                &[],
                DisplayMode::Model,
            ),
            None
        );
    }

    #[test]
    fn refresh_policy_uses_damage_until_periodic_full_cleanup() {
        let modal = DamageRect::new(552, 462, 768, 480);
        assert_eq!(
            requested_driver_region(modal, 0),
            Gray4Region::new(552, 462, 768, 480)
        );
        assert_eq!(
            requested_driver_region(modal, FULL_REFRESH_AFTER_PARTIALS - 1),
            Gray4Region::new(552, 462, 768, 480)
        );
        assert_eq!(
            requested_driver_region(modal, FULL_REFRESH_AFTER_PARTIALS),
            Gray4Region::FULL
        );
        assert_eq!(
            requested_driver_region(DamageRect::FULL_SCREEN, 0),
            Gray4Region::FULL
        );
    }

    #[test]
    fn raw_frame_to_model_damage_must_come_from_actual_pixels() {
        let previous = DashboardModel::default();
        let mut next = previous.clone();
        next.active_modal = Some(DashboardModalState::Metric(0));
        assert_eq!(
            DashboardRenderer::damage_for_transition(&previous, &next),
            Some(DamageRect::new(552, 462, 768, 480))
        );

        let raw = Gray4FrameBuffer::try_new(Gray4::BLACK).unwrap();
        let mut rendered = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        DashboardRenderer::render(&mut rendered, &next).unwrap();
        assert_eq!(raw.damage_against(&rendered), Some(DamageRect::FULL_SCREEN));
    }
}

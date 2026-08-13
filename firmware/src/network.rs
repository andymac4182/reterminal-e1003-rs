use core::ffi::{c_char, c_int};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, c_void},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
        mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use e1003_ui::{DashboardModel, DashboardPage, E1003_FRAME_BYTES};
use embedded_svc::{
    http::{
        Headers, Method,
        server::{Connection, Request},
    },
    io::{Read, Write},
    wifi::{self, AccessPointConfiguration, AuthMethod, ClientConfiguration},
    ws::FrameType,
};
use esp_idf_svc::{
    eventloop::EspSystemEventLoop,
    hal::modem::Modem,
    handle::RawHandle,
    http::server::{
        EspHttpServer,
        ws::{EspHttpWsConnection, EspHttpWsDetachedSender},
    },
    ipv4::{
        ClientConfiguration as IpClientConfiguration, Configuration as IpConfiguration,
        DHCPClientSettings,
    },
    netif::{EspNetif, NetifConfiguration, NetifStack},
    wifi::{BlockingWifi, EspWifi, WifiDriver},
};

const INDEX_HTML: &str = include_str!("dashboard.html");
const MAX_MODEL_BYTES: usize = 16 * 1024;
const MAX_METRIC_CAPACITY: usize = 8;
const HOSTNAME: &str = "e1003-dashboard";
pub const SETUP_TOKEN_BYTES: usize = 12;
const SETUP_TOKEN_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const FRAME_MEDIA_TYPE: &str = "application/vnd.e1003.gray4";
const FRAME_READ_CHUNK_BYTES: usize = 16 * 1024;
const MODEL_UPLOAD_DEADLINE: Duration = Duration::from_secs(15);
const FRAME_UPLOAD_DEADLINE: Duration = Duration::from_secs(90);
const HEADER_PARSE_DEADLINE: Duration = Duration::from_secs(3);
const HEADER_WATCHDOG_INTERVAL: Duration = Duration::from_millis(25);
const HTTP_RESPONSE_DEADLINE: Duration = Duration::from_secs(5);
const HTTP_NATIVE_RECV_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_MAX_OPEN_SOCKETS: usize = 7;
const WS_PROTOCOL: &str = "e1003-dashboard.v1";
const WS_VERSION: u8 = 1;
const WS_PATH_PREFIX: &str = "/api/ws/";
const WS_MAX_MESSAGE_BYTES: usize = 20 * 1024;
const WS_MAX_CLIENTS: usize = 2;
const WS_EVENT_QUEUE_CAPACITY: usize = 32;
const WS_MIN_STATUS_INTERVAL_MS: u32 = 250;
const WS_MAX_STATUS_INTERVAL_MS: u32 = 60_000;
const WS_DEFAULT_STATUS_INTERVAL_MS: u32 = 1_000;
const WS_REQUEST_ID_MAX_BYTES: usize = 64;
const WS_ERROR_MESSAGE_MAX_CHARS: usize = 192;
const WS_SUBSCRIBE_DEADLINE: Duration = Duration::from_secs(5);
const WS_FRAME_RECEIVE_DEADLINE: Duration = Duration::from_secs(5);
const WS_PING_INTERVAL: Duration = Duration::from_secs(30);
const AUTH_SCHEME: &str = "Bearer ";
const AUTHORIZATION_BYTES: usize = AUTH_SCHEME.len() + SETUP_TOKEN_BYTES;
const AUTH_CHALLENGE: &str = "Bearer realm=\"e1003-dashboard\"";
const CONNECTION_CLOSE_HEADER: (&str, &str) = ("connection", "close");
const ROOT_RESPONSE_HEADERS: [(&str, &str); 5] = [
    ("content-type", "text/html; charset=utf-8"),
    ("cache-control", "no-store"),
    ("content-security-policy", "frame-ancestors 'none'"),
    ("x-frame-options", "DENY"),
    ("x-content-type-options", "nosniff"),
];

static WS_EVENT_SENDER: OnceLock<SyncSender<WsEvent>> = OnceLock::new();
static WS_DROPPED_EVENTS: AtomicU32 = AtomicU32::new(0);
static HTTP_SESSION_GENERATION: AtomicU32 = AtomicU32::new(1);

/// A source reported with semantic WebSocket interaction events.
#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WsEventSource {
    Touch,
    Button,
    Websocket,
    Model,
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WsTouchPhase {
    Down,
    Move,
    Up,
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WsRenderPhase {
    Accepted,
    Started,
    Completed,
    Failed,
    Coalesced,
    NoOp,
}

/// Bounded notifications accepted from the display loop.
///
/// [`publish_ws_event`] never waits for a socket or the broadcaster. When the
/// queue is full it drops the notification and increments status telemetry;
/// dashboard revision/status state remains authoritative.
#[derive(Clone, Debug)]
pub enum WsEvent {
    Touch {
        phase: WsTouchPhase,
        x: Option<u16>,
        y: Option<u16>,
    },
    Button {
        index: u8,
        pressed: bool,
    },
    Page {
        page: DashboardPage,
        previous_page: Option<DashboardPage>,
        source: WsEventSource,
    },
    Modal {
        open: bool,
        source: WsEventSource,
        metric_index: Option<u8>,
        widget_index: Option<u8>,
    },
    Render {
        phase: WsRenderPhase,
        revision: u64,
    },
}

/// Enqueue an outbound interaction notification without blocking the display
/// task. Returns false when networking is not ready or its bounded queue is
/// full.
pub fn publish_ws_event(event: WsEvent) -> bool {
    let Some(sender) = WS_EVENT_SENDER.get() else {
        return false;
    };
    match sender.try_send(event) {
        Ok(()) => true,
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
            WS_DROPPED_EVENTS.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

// These values are embedded only when deliberately supplied to the firmware
// build. They are never persisted in the preserved OpenDisplay NVS partition,
// returned through the API, or written to a log message.
const STATION_SSID: Option<&str> = option_env!("E1003_WIFI_SSID");
const STATION_PASSWORD: Option<&str> = option_env!("E1003_WIFI_PASSWORD");

/// Read-only touch-controller health and event telemetry exposed over HTTP.
///
/// Coordinates in `last_x`/`last_y` are display coordinates after the E1003
/// orientation transform. `max_x`/`max_y` are the raw limits reported by the
/// GT911 controller during initialization.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct TouchTelemetry {
    pub enabled: bool,
    pub address: Option<u8>,
    pub max_x: Option<u16>,
    pub max_y: Option<u16>,
    pub event_count: u64,
    pub last_x: Option<u16>,
    pub last_y: Option<u16>,
    pub last_phase: Option<String>,
    pub last_error: Option<String>,
    pub recovery_count: u64,
}

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DisplayMode {
    #[default]
    Model,
    Frame,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct DisplayTelemetry {
    pub rendered_revision: u64,
    pub mode: DisplayMode,
    pub refresh_in_progress: bool,
    pub refresh_count: u64,
    pub last_refresh_ms: Option<u64>,
    pub last_render_ms: Option<u64>,
    pub last_upload_ms: Option<u64>,
    pub last_waveform_ms: Option<u64>,
    pub last_standby_ms: Option<u64>,
    pub last_touch_resume_ms: Option<u64>,
    pub last_total_ms: Option<u64>,
    pub last_region: Option<DisplayRegionTelemetry>,
    pub full_refresh_count: u64,
    pub partial_refresh_count: u64,
    pub no_op_count: u64,
    pub coalesced_count: u64,
    pub last_error: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct DisplayRegionTelemetry {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub full: bool,
}

#[derive(Clone, serde::Serialize)]
struct DashboardStatus {
    accepted_revision: u64,
    rendered_revision: u64,
    mode: DisplayMode,
    page: DashboardPage,
    modal_open: bool,
    refresh_in_progress: bool,
    refresh_count: u64,
    last_refresh_ms: Option<u64>,
    last_render_ms: Option<u64>,
    last_upload_ms: Option<u64>,
    last_waveform_ms: Option<u64>,
    last_standby_ms: Option<u64>,
    last_touch_resume_ms: Option<u64>,
    last_total_ms: Option<u64>,
    last_region: Option<DisplayRegionTelemetry>,
    full_refresh_count: u64,
    partial_refresh_count: u64,
    no_op_count: u64,
    coalesced_count: u64,
    ws_dropped_event_count: u64,
    last_error: Option<String>,
    touch: TouchTelemetry,
}

#[derive(serde::Serialize)]
struct AcceptedRevision {
    queued: bool,
    revision: u64,
}

#[derive(Clone)]
pub struct SharedDashboard {
    pub model: DashboardModel,
    pub revision: u64,
    /// A complete native Gray4 frame waiting for the display task.
    ///
    /// The network task publishes this only after validating and receiving all
    /// 1,314,144 bytes. The display task takes ownership while holding the
    /// shared-state lock, then copies it into the PSRAM framebuffer.
    pub pending_frame: Option<Vec<u8>>,
    pub touch: TouchTelemetry,
    pub display: DisplayTelemetry,
}

pub type SharedState = Arc<Mutex<SharedDashboard>>;

pub struct DashboardNetwork {
    _wifi: BlockingWifi<EspWifi<'static>>,
    _server: EspHttpServer<'static>,
    _header_watchdog: HeaderWatchdog,
    _ws_broadcaster: WsBroadcaster,
}

impl Drop for DashboardNetwork {
    fn drop(&mut self) {
        // Both workers own only borrowed raw HTTPD handles. Stop and join them
        // while `_server` is still alive; field destruction follows this hook.
        self._ws_broadcaster.stop_and_join();
        self._header_watchdog.stop_and_join();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum WsEventKind {
    Touch,
    Button,
    Page,
    Modal,
    Render,
    Status,
}

impl WsEvent {
    const fn kind(&self) -> WsEventKind {
        match self {
            Self::Touch { .. } => WsEventKind::Touch,
            Self::Button { .. } => WsEventKind::Button,
            Self::Page { .. } => WsEventKind::Page,
            Self::Modal { .. } => WsEventKind::Modal,
            Self::Render { .. } => WsEventKind::Render,
        }
    }
}

struct WsClient {
    session: i32,
    generation: u32,
    sender: EspHttpWsDetachedSender,
    events: BTreeSet<WsEventKind>,
    status_interval: Duration,
    next_status: Instant,
    next_sequence: u64,
    subscribe_deadline: Instant,
    next_ping: Instant,
}

type WsClients = Arc<Mutex<Vec<WsClient>>>;

#[derive(Clone, Copy)]
struct HttpServerHandle(esp_idf_svc::sys::httpd_handle_t);

// The ESP-IDF server handle is stable for the broadcaster's lifetime. Native
// socket shutdowns are serialized against esp-idf-svc's synchronous close hook
// before a descriptor can be closed and reused.
unsafe impl Send for HttpServerHandle {}

#[derive(Clone, Copy)]
struct HttpSession {
    server: HttpServerHandle,
    socket: c_int,
    generation: u32,
}

impl HttpSession {
    fn from_request<C>(server: HttpServerHandle, request: &mut Request<C>) -> Self
    where
        C: Connection + RawHandle<Handle = *mut esp_idf_svc::sys::httpd_req_t>,
    {
        // SAFETY: the raw request belongs to this URI-handler invocation and
        // remains valid until the handler returns. ESP-IDF explicitly permits
        // httpd_req_to_sockfd from that context.
        let socket =
            unsafe { esp_idf_svc::sys::httpd_req_to_sockfd(request.connection().handle()) };
        let generation = next_http_session_generation();
        install_session_generation(server, socket, generation);
        mark_headers_complete(socket);
        let session = Self {
            server,
            socket,
            generation,
        };
        session.begin_response_deadline();
        session
    }

    const fn from_socket(server: HttpServerHandle, socket: c_int, generation: u32) -> Self {
        Self {
            server,
            socket,
            generation,
        }
    }

    fn begin_response_deadline(self) {
        if self.server.0.is_null() || self.socket < 0 || self.generation == 0 {
            return;
        }
        let deadline_us =
            monotonic_microseconds().saturating_add(HTTP_RESPONSE_DEADLINE.as_micros() as i64);
        let Some(deadlines) = HTTP_RESPONSE_DEADLINES.get() else {
            return;
        };
        deadlines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                self.socket,
                ResponseDeadline {
                    generation: self.generation,
                    deadline_us,
                },
            );
        // SAFETY: this runs in the URI handler for the current session. The
        // callback contains no borrowed Rust state and its map is process-wide.
        unsafe {
            let _ = esp_idf_svc::sys::httpd_sess_set_send_override(
                self.server.0,
                self.socket,
                Some(deadline_http_send),
            );
        }
    }

    fn refresh_response_deadline(self) {
        self.begin_response_deadline();
    }

    fn begin_http_receive_deadline(self, deadline: Duration) -> Result<()> {
        self.install_receive_deadline(ReceiveDeadline::http_body(
            self.generation,
            monotonic_microseconds().saturating_add(deadline.as_micros() as i64),
        ))
    }

    fn begin_websocket_receive_deadline(self) -> Result<()> {
        self.install_receive_deadline(ReceiveDeadline::websocket(self.generation))
    }

    fn install_websocket_send_observer(self) -> Result<()> {
        if self.server.0.is_null() || self.socket < 0 || self.generation == 0 {
            self.terminate_receive();
            return Err(anyhow!("invalid WebSocket session for send observer"));
        }
        // SAFETY: this is installed from the authenticated upgrade handler.
        // The callback owns no borrowed state and close-hook serialization
        // invalidates its generation-keyed map before descriptor reuse.
        let configured = unsafe {
            esp_idf_svc::sys::httpd_sess_set_send_override(
                self.server.0,
                self.socket,
                Some(websocket_http_send),
            )
        };
        if configured != esp_idf_svc::sys::ESP_OK {
            self.terminate_receive();
            return Err(anyhow!(
                "could not install WebSocket send observer: ESP-IDF error {configured}"
            ));
        }
        Ok(())
    }

    fn install_receive_deadline(self, deadline: ReceiveDeadline) -> Result<()> {
        if self.server.0.is_null() || self.socket < 0 || self.generation == 0 {
            self.terminate_receive();
            return Err(anyhow!("invalid HTTP session for receive deadline"));
        }
        let Some(deadlines) = HTTP_RECEIVE_DEADLINES.get() else {
            self.terminate_receive();
            return Err(anyhow!("HTTP receive deadline state is not initialized"));
        };
        deadlines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(self.socket, deadline);
        // SAFETY: this runs in the current URI/WS handler. The callback owns no
        // borrowed state; descriptor-keyed state is cleared synchronously by
        // the server close hook before close(fd) and descriptor reuse.
        let configured = unsafe {
            esp_idf_svc::sys::httpd_sess_set_recv_override(
                self.server.0,
                self.socket,
                Some(deadline_http_recv),
            )
        };
        if configured != esp_idf_svc::sys::ESP_OK {
            remove_receive_deadline(self.socket, self.generation);
            self.terminate_receive();
            return Err(anyhow!(
                "could not install HTTP receive deadline override: ESP-IDF error {configured}"
            ));
        }
        Ok(())
    }

    fn terminate_receive(self) {
        if self.server.0.is_null() || self.socket < 0 {
            return;
        }

        // The esp-idf-svc handler trampoline always returns ESP_OK, even when
        // the Rust handler fails. Without this override, httpd_req_delete()
        // subsequently drains every unread Content-Length byte on HTTPD's one
        // server task. Install a static fail-closed receiver before returning,
        // then shut down the read half so even a failed override cannot block.
        // The response write and the wrapper's terminating chunk still use the
        // unaffected send half; the next HTTPD receive removes the session.
        // SAFETY: both APIs are called during the active session, the callback
        // contains no borrowed state, and neither operation outlives `server`.
        remove_receive_deadline(self.socket, self.generation);
        unsafe {
            let _ = esp_idf_svc::sys::httpd_sess_set_recv_override(
                self.server.0,
                self.socket,
                Some(reject_terminal_session_recv),
            );
            let _ =
                esp_idf_svc::sys::lwip_shutdown(self.socket, esp_idf_svc::sys::SHUT_RD as c_int);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResponseDeadline {
    generation: u32,
    deadline_us: i64,
}

static HTTP_RESPONSE_DEADLINES: OnceLock<Arc<Mutex<BTreeMap<c_int, ResponseDeadline>>>> =
    OnceLock::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiveKind {
    HttpBody,
    WebSocket,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WsFramePhase {
    FirstByte,
    SecondByte,
    ExtendedLength {
        remaining: u8,
        value: u64,
        masked: bool,
    },
    Mask {
        remaining: u8,
        payload_length: u64,
    },
    Payload {
        remaining: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WsFrameReceive {
    deadline_us: Option<i64>,
    phase: WsFramePhase,
    synchronized: bool,
    saw_native_receive: bool,
}

impl WsFrameReceive {
    const fn initial() -> Self {
        Self {
            deadline_us: None,
            phase: WsFramePhase::FirstByte,
            synchronized: false,
            saw_native_receive: false,
        }
    }

    fn prepare(&mut self, now_us: i64) -> Option<Duration> {
        // `prepare` is invoked only by the native receive override. Seeing it
        // proves that HTTPD exhausted any handshake bytes in pending_data.
        self.saw_native_receive = true;
        let deadline_us = *self.deadline_us.get_or_insert_with(|| {
            now_us.saturating_add(WS_FRAME_RECEIVE_DEADLINE.as_micros() as i64)
        });
        remaining_until(deadline_us, now_us)
    }

    fn observe(&mut self, bytes: &[u8]) {
        // ESP-IDF can retain up to one parser block of bytes following the HTTP
        // upgrade. Those bytes bypass recv_fn, so the first callback can begin
        // in the middle of an attacker-controlled frame. Never infer a reset
        // from that unaligned suffix; the Rust handler (or IDF's automatic PONG
        // send) supplies the first proven complete-frame boundary instead.
        if !self.synchronized {
            return;
        }
        for &byte in bytes {
            self.phase = match self.phase {
                WsFramePhase::FirstByte => WsFramePhase::SecondByte,
                WsFramePhase::SecondByte => {
                    let masked = byte & 0x80 != 0;
                    match byte & 0x7f {
                        length @ 0..=125 => Self::after_length(masked, u64::from(length)),
                        126 => WsFramePhase::ExtendedLength {
                            remaining: 2,
                            value: 0,
                            masked,
                        },
                        127 => WsFramePhase::ExtendedLength {
                            remaining: 8,
                            value: 0,
                            masked,
                        },
                        _ => unreachable!("the WebSocket length field is seven bits"),
                    }
                }
                WsFramePhase::ExtendedLength {
                    remaining,
                    value,
                    masked,
                } => {
                    let value = value.checked_shl(8).unwrap_or(u64::MAX) | u64::from(byte);
                    if remaining == 1 {
                        Self::after_length(masked, value)
                    } else {
                        WsFramePhase::ExtendedLength {
                            remaining: remaining - 1,
                            value,
                            masked,
                        }
                    }
                }
                WsFramePhase::Mask {
                    remaining,
                    payload_length,
                } => {
                    if remaining == 1 {
                        if payload_length == 0 {
                            WsFramePhase::FirstByte
                        } else {
                            WsFramePhase::Payload {
                                remaining: payload_length,
                            }
                        }
                    } else {
                        WsFramePhase::Mask {
                            remaining: remaining - 1,
                            payload_length,
                        }
                    }
                }
                WsFramePhase::Payload { remaining } => WsFramePhase::Payload {
                    remaining: remaining.saturating_sub(1),
                },
            };
            if matches!(self.phase, WsFramePhase::Payload { remaining: 0 })
                || self.phase == WsFramePhase::FirstByte
            {
                self.finish_synchronized_frame();
            }
        }
    }

    fn complete_frame(&mut self) {
        // If at least one byte came through recv_fn, pending_data was exhausted
        // before that native read. A complete frame now establishes an exact
        // boundary for parsing every subsequent receive callback. If the frame
        // was wholly pending, remain unaligned; no blocking operation occurred
        // and a later native read will still start one non-resettable deadline.
        if self.saw_native_receive {
            self.synchronized = true;
        }
        self.deadline_us = None;
        self.phase = WsFramePhase::FirstByte;
        self.saw_native_receive = false;
    }

    fn finish_synchronized_frame(&mut self) {
        debug_assert!(self.synchronized);
        self.deadline_us = None;
        self.phase = WsFramePhase::FirstByte;
        self.saw_native_receive = false;
    }

    const fn after_length(masked: bool, payload_length: u64) -> WsFramePhase {
        if masked {
            WsFramePhase::Mask {
                remaining: 4,
                payload_length,
            }
        } else {
            // ESP-IDF rejects unmasked client frames immediately after parsing
            // this header, so no payload read belongs to this frame.
            WsFramePhase::FirstByte
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiveDeadlineMode {
    HttpBody { deadline_us: i64 },
    WebSocket(WsFrameReceive),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReceiveDeadline {
    generation: u32,
    mode: ReceiveDeadlineMode,
}

impl ReceiveDeadline {
    const fn http_body(generation: u32, deadline_us: i64) -> Self {
        Self {
            generation,
            mode: ReceiveDeadlineMode::HttpBody { deadline_us },
        }
    }

    const fn websocket(generation: u32) -> Self {
        Self {
            generation,
            mode: ReceiveDeadlineMode::WebSocket(WsFrameReceive::initial()),
        }
    }

    fn prepare(
        &mut self,
        current_generation: Option<u32>,
        now_us: i64,
    ) -> Option<(ReceiveKind, Duration)> {
        if current_generation != Some(self.generation) {
            return None;
        }
        match &mut self.mode {
            ReceiveDeadlineMode::HttpBody { deadline_us } => remaining_until(*deadline_us, now_us)
                .map(|remaining| (ReceiveKind::HttpBody, remaining)),
            ReceiveDeadlineMode::WebSocket(frame) => frame
                .prepare(now_us)
                .map(|remaining| (ReceiveKind::WebSocket, remaining)),
        }
    }

    fn record(&mut self, current_generation: Option<u32>, now_us: i64, bytes: &[u8]) -> bool {
        if current_generation != Some(self.generation) {
            return false;
        }
        match &mut self.mode {
            ReceiveDeadlineMode::HttpBody { deadline_us } => {
                remaining_until(*deadline_us, now_us).is_some()
            }
            ReceiveDeadlineMode::WebSocket(frame) => {
                let Some(deadline_us) = frame.deadline_us else {
                    return false;
                };
                if remaining_until(deadline_us, now_us).is_none() {
                    return false;
                }
                frame.observe(bytes);
                true
            }
        }
    }

    fn is_websocket_generation(&self, generation: u32) -> bool {
        self.generation == generation && matches!(self.mode, ReceiveDeadlineMode::WebSocket(_))
    }
}

fn checked_shutdown_eligible(
    expected_generation: u32,
    current_generation: Option<u32>,
    receive_deadline: Option<&ReceiveDeadline>,
) -> bool {
    session_generation_matches(expected_generation, current_generation)
        && receive_deadline
            .is_some_and(|deadline| deadline.is_websocket_generation(expected_generation))
}

static HTTP_RECEIVE_DEADLINES: OnceLock<Arc<Mutex<BTreeMap<c_int, ReceiveDeadline>>>> =
    OnceLock::new();

const fn remaining_until(deadline_us: i64, now_us: i64) -> Option<Duration> {
    if now_us >= deadline_us {
        return None;
    }
    Some(Duration::from_micros(
        deadline_us.saturating_sub(now_us) as u64
    ))
}

fn remove_receive_deadline(socket: c_int, generation: u32) {
    let Some(deadlines) = HTTP_RECEIVE_DEADLINES.get() else {
        return;
    };
    let mut guard = deadlines
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard
        .get(&socket)
        .is_some_and(|deadline| deadline.generation == generation)
    {
        guard.remove(&socket);
    }
}

fn complete_websocket_frame(socket: c_int, generation: u32) {
    let Some(deadlines) = HTTP_RECEIVE_DEADLINES.get() else {
        return;
    };
    let mut guard = deadlines
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(deadline) = guard.get_mut(&socket) else {
        return;
    };
    if deadline.generation != generation {
        return;
    }
    if let ReceiveDeadlineMode::WebSocket(frame) = &mut deadline.mode {
        frame.complete_frame();
    }
}

fn next_http_session_generation() -> u32 {
    loop {
        let generation = HTTP_SESSION_GENERATION.fetch_add(1, Ordering::Relaxed);
        if generation != 0 {
            return generation;
        }
    }
}

const fn generation_context(generation: u32) -> *mut c_void {
    generation as usize as *mut c_void
}

fn current_session_generation(server: HttpServerHandle, socket: c_int) -> Option<u32> {
    if server.0.is_null() || socket < 0 {
        return None;
    }
    // SAFETY: HTTPD owns the returned opaque context. This application stores
    // only a nonzero integer marker and never dereferences it.
    let context = unsafe { esp_idf_svc::sys::httpd_sess_get_ctx(server.0, socket) };
    let generation = context as usize as u32;
    (generation != 0).then_some(generation)
}

fn install_session_generation(server: HttpServerHandle, socket: c_int, generation: u32) {
    if server.0.is_null() || socket < 0 || generation == 0 {
        return;
    }
    // SAFETY: called from the active URI/WS handler. The no-op free callback is
    // required because the marker is an encoded integer, not heap storage.
    unsafe {
        esp_idf_svc::sys::httpd_sess_set_ctx(
            server.0,
            socket,
            generation_context(generation),
            Some(free_generation_context),
        );
    }
}

unsafe extern "C" fn free_generation_context(_context: *mut c_void) {}

fn monotonic_microseconds() -> i64 {
    // SAFETY: esp_timer_get_time is initialized before application main and is
    // monotonic for the current boot.
    unsafe { esp_idf_svc::sys::esp_timer_get_time() }
}

fn response_deadline_for(
    deadlines: &BTreeMap<c_int, ResponseDeadline>,
    socket: c_int,
    generation: Option<u32>,
    now_us: i64,
) -> Option<Duration> {
    let deadline = deadlines.get(&socket)?;
    if generation != Some(deadline.generation) || now_us >= deadline.deadline_us {
        return None;
    }
    Some(Duration::from_micros(
        deadline.deadline_us.saturating_sub(now_us) as u64,
    ))
}

fn response_timeout_components(remaining: Duration) -> Option<(i64, c_int)> {
    let remaining_us = remaining.as_micros().min(i64::MAX as u128) as i64;
    // ESP-IDF's pinned lwIP truncates timeval microseconds to milliseconds and
    // interprets a resulting zero timeout as unlimited. Fail closed instead of
    // allowing the final sub-millisecond slice to become an unbounded send.
    if remaining_us < 1_000 {
        return None;
    }
    Some((
        remaining_us / 1_000_000,
        (remaining_us % 1_000_000) as c_int,
    ))
}

fn receive_timeout_components(remaining: Duration) -> Option<(i64, c_int)> {
    let bounded = remaining.min(HTTP_NATIVE_RECV_TIMEOUT);
    let remaining_us = bounded.as_micros().min(i64::MAX as u128) as i64;
    // lwIP truncates timeval microseconds to milliseconds and treats zero as
    // no timeout. Never convert the final sub-millisecond budget into an
    // unlimited receive.
    if remaining_us < 1_000 {
        return None;
    }
    Some((
        remaining_us / 1_000_000,
        (remaining_us % 1_000_000) as c_int,
    ))
}

unsafe extern "C" fn deadline_http_send(
    server: esp_idf_svc::sys::httpd_handle_t,
    socket: c_int,
    buffer: *const c_char,
    length: usize,
    flags: c_int,
) -> c_int {
    if buffer.is_null() {
        return esp_idf_svc::sys::HTTPD_SOCK_ERR_INVALID;
    }
    let Some(deadlines) = HTTP_RESPONSE_DEADLINES.get() else {
        return esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL;
    };
    let server = HttpServerHandle(server);
    let remaining = {
        let guard = deadlines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        response_deadline_for(
            &guard,
            socket,
            current_session_generation(server, socket),
            monotonic_microseconds(),
        )
    };
    let Some(remaining) = remaining else {
        return esp_idf_svc::sys::HTTPD_SOCK_ERR_TIMEOUT;
    };

    // Bound this individual blocking send by the remaining aggregate budget.
    // The callback is re-entered for every partial HTTPD write, so intermittent
    // peer progress cannot reset the absolute deadline.
    let Some((seconds, microseconds)) = response_timeout_components(remaining) else {
        return esp_idf_svc::sys::HTTPD_SOCK_ERR_TIMEOUT;
    };
    let timeout = esp_idf_svc::sys::timeval {
        tv_sec: seconds,
        tv_usec: microseconds,
    };
    let configured = unsafe {
        esp_idf_svc::sys::lwip_setsockopt(
            socket,
            esp_idf_svc::sys::SOL_SOCKET as c_int,
            esp_idf_svc::sys::SO_SNDTIMEO as c_int,
            (&timeout as *const esp_idf_svc::sys::timeval).cast(),
            core::mem::size_of_val(&timeout) as esp_idf_svc::sys::socklen_t,
        )
    };
    if configured != 0 {
        return esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL;
    }
    let sent = unsafe { esp_idf_svc::sys::lwip_send(socket, buffer.cast(), length, flags) };
    if sent >= 0 {
        return c_int::try_from(sent).unwrap_or(esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL);
    }
    let error = unsafe { *esp_idf_svc::sys::__errno() };
    if matches!(
        error as u32,
        esp_idf_svc::sys::EAGAIN | esp_idf_svc::sys::EINTR | esp_idf_svc::sys::ETIMEDOUT
    ) {
        esp_idf_svc::sys::HTTPD_SOCK_ERR_TIMEOUT
    } else if matches!(
        error as u32,
        esp_idf_svc::sys::EINVAL
            | esp_idf_svc::sys::EBADF
            | esp_idf_svc::sys::EFAULT
            | esp_idf_svc::sys::ENOTSOCK
    ) {
        esp_idf_svc::sys::HTTPD_SOCK_ERR_INVALID
    } else {
        esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL
    }
}

const _: esp_idf_svc::sys::httpd_send_func_t = Some(deadline_http_send);

unsafe extern "C" fn websocket_http_send(
    server: esp_idf_svc::sys::httpd_handle_t,
    socket: c_int,
    buffer: *const c_char,
    length: usize,
    flags: c_int,
) -> c_int {
    if buffer.is_null() {
        return esp_idf_svc::sys::HTTPD_SOCK_ERR_INVALID;
    }

    // With esp-idf-svc's pinned control-frame policy, IDF consumes a peer PING
    // and only calls send_fn for its automatic PONG after the complete PING has
    // been received. That send is therefore a trustworthy first frame boundary
    // when upgrade-adjacent pending bytes made the receive callback unaligned.
    let first = if length == 0 {
        None
    } else {
        // SAFETY: the callback contract makes `buffer` readable for `length`.
        Some(unsafe { *buffer.cast::<u8>() })
    };
    if first.is_some_and(|byte| byte & 0x8f == 0x8a)
        && let Some(generation) = current_session_generation(HttpServerHandle(server), socket)
    {
        complete_websocket_frame(socket, generation);
    }

    let sent = unsafe { esp_idf_svc::sys::lwip_send(socket, buffer.cast(), length, flags) };
    if sent >= 0 {
        return c_int::try_from(sent).unwrap_or(esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL);
    }
    let error = unsafe { *esp_idf_svc::sys::__errno() };
    if matches!(
        error as u32,
        esp_idf_svc::sys::EAGAIN | esp_idf_svc::sys::EINTR | esp_idf_svc::sys::ETIMEDOUT
    ) {
        esp_idf_svc::sys::HTTPD_SOCK_ERR_TIMEOUT
    } else if matches!(
        error as u32,
        esp_idf_svc::sys::EINVAL
            | esp_idf_svc::sys::EBADF
            | esp_idf_svc::sys::EFAULT
            | esp_idf_svc::sys::ENOTSOCK
    ) {
        esp_idf_svc::sys::HTTPD_SOCK_ERR_INVALID
    } else {
        esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL
    }
}

const _: esp_idf_svc::sys::httpd_send_func_t = Some(websocket_http_send);

fn interrupt_expired_receive(socket: c_int, kind: ReceiveKind) {
    if kind != ReceiveKind::WebSocket {
        return;
    }
    // This callback executes as the receive function of the current HTTPD
    // session, so the descriptor cannot be closed/reused until it returns.
    // A direct shutdown interrupts any concurrent native wait without placing
    // work behind the already-blocked HTTPD task.
    unsafe {
        let _ = esp_idf_svc::sys::lwip_shutdown(socket, esp_idf_svc::sys::SHUT_RDWR as c_int);
    }
}

unsafe extern "C" fn deadline_http_recv(
    server: esp_idf_svc::sys::httpd_handle_t,
    socket: c_int,
    buffer: *mut c_char,
    length: usize,
    flags: c_int,
) -> c_int {
    if buffer.is_null() {
        return esp_idf_svc::sys::HTTPD_SOCK_ERR_INVALID;
    }
    let Some(deadlines) = HTTP_RECEIVE_DEADLINES.get() else {
        return esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL;
    };
    let server = HttpServerHandle(server);
    let current_generation = current_session_generation(server, socket);
    let prepared = {
        let mut guard = deadlines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(deadline) = guard.get_mut(&socket) else {
            return esp_idf_svc::sys::HTTPD_SOCK_ERR_TIMEOUT;
        };
        if current_generation != Some(deadline.generation) {
            return esp_idf_svc::sys::HTTPD_SOCK_ERR_TIMEOUT;
        }
        let kind = if matches!(deadline.mode, ReceiveDeadlineMode::WebSocket(_)) {
            ReceiveKind::WebSocket
        } else {
            ReceiveKind::HttpBody
        };
        (
            kind,
            deadline.prepare(current_generation, monotonic_microseconds()),
        )
    };
    let (kind, remaining) = prepared;
    let Some((prepared_kind, remaining)) = remaining else {
        interrupt_expired_receive(socket, kind);
        return esp_idf_svc::sys::HTTPD_SOCK_ERR_TIMEOUT;
    };
    debug_assert_eq!(kind, prepared_kind);

    // Every native receive gets the smaller of the fixed HTTPD five-second
    // timeout and the remaining aggregate budget. The absolute map deadline is
    // never refreshed by partial peer progress.
    let Some((seconds, microseconds)) = receive_timeout_components(remaining) else {
        interrupt_expired_receive(socket, kind);
        return esp_idf_svc::sys::HTTPD_SOCK_ERR_TIMEOUT;
    };
    let timeout = esp_idf_svc::sys::timeval {
        tv_sec: seconds,
        tv_usec: microseconds,
    };
    let configured = unsafe {
        esp_idf_svc::sys::lwip_setsockopt(
            socket,
            esp_idf_svc::sys::SOL_SOCKET as c_int,
            esp_idf_svc::sys::SO_RCVTIMEO as c_int,
            (&timeout as *const esp_idf_svc::sys::timeval).cast(),
            core::mem::size_of_val(&timeout) as esp_idf_svc::sys::socklen_t,
        )
    };
    if configured != 0 {
        interrupt_expired_receive(socket, kind);
        return esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL;
    }

    let received = unsafe { esp_idf_svc::sys::lwip_recv(socket, buffer.cast(), length, flags) };
    if received > 0 {
        let Ok(received_length) = usize::try_from(received) else {
            interrupt_expired_receive(socket, kind);
            return esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL;
        };
        if received_length > length {
            interrupt_expired_receive(socket, kind);
            return esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL;
        }
        // SAFETY: lwip_recv initialized exactly `received_length` bytes in the
        // caller-provided buffer and cannot return more than `length`.
        let bytes = unsafe { core::slice::from_raw_parts(buffer.cast::<u8>(), received_length) };
        let accepted = {
            let mut guard = deadlines
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.get_mut(&socket).is_some_and(|deadline| {
                deadline.record(
                    current_session_generation(server, socket),
                    monotonic_microseconds(),
                    bytes,
                )
            })
        };
        if !accepted {
            interrupt_expired_receive(socket, kind);
            return esp_idf_svc::sys::HTTPD_SOCK_ERR_TIMEOUT;
        }
        return c_int::try_from(received).unwrap_or(esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL);
    }
    if received == 0 {
        return 0;
    }

    let error = unsafe { *esp_idf_svc::sys::__errno() };
    if matches!(
        error as u32,
        esp_idf_svc::sys::EAGAIN | esp_idf_svc::sys::EINTR | esp_idf_svc::sys::ETIMEDOUT
    ) {
        interrupt_expired_receive(socket, kind);
        esp_idf_svc::sys::HTTPD_SOCK_ERR_TIMEOUT
    } else if matches!(
        error as u32,
        esp_idf_svc::sys::EINVAL
            | esp_idf_svc::sys::EBADF
            | esp_idf_svc::sys::EFAULT
            | esp_idf_svc::sys::ENOTSOCK
    ) {
        esp_idf_svc::sys::HTTPD_SOCK_ERR_INVALID
    } else {
        esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL
    }
}

const _: esp_idf_svc::sys::httpd_recv_func_t = Some(deadline_http_recv);

unsafe extern "C" fn reject_terminal_session_recv(
    _server: esp_idf_svc::sys::httpd_handle_t,
    _socket: c_int,
    _buffer: *mut c_char,
    _length: usize,
    _flags: c_int,
) -> c_int {
    esp_idf_svc::sys::HTTPD_SOCK_ERR_FAIL
}

// Compile-time ABI guard for the ESP-IDF receive override.
const _: esp_idf_svc::sys::httpd_recv_func_t = Some(reject_terminal_session_recv);

#[derive(Debug)]
struct PendingHeader {
    peer: Vec<u8>,
    first_seen: Instant,
    complete: bool,
}

impl PendingHeader {
    fn pending(peer: Vec<u8>, first_seen: Instant) -> Self {
        Self {
            peer,
            first_seen,
            complete: false,
        }
    }

    fn observe_peer(&mut self, peer: Vec<u8>, now: Instant) {
        if self.peer.is_empty() {
            self.peer = peer;
        } else if self.peer != peer {
            *self = Self::pending(peer, now);
        }
    }

    fn is_expired(&self, now: Instant) -> bool {
        !self.complete && now.saturating_duration_since(self.first_seen) >= HEADER_PARSE_DEADLINE
    }

    fn claim_expired(&mut self, expected_peer: &[u8], now: Instant) -> bool {
        if self.peer.as_slice() != expected_peer || !self.is_expired(now) {
            return false;
        }
        self.complete = true;
        true
    }

    fn record_shutdown_result(&mut self, result: c_int) {
        if result != 0 {
            self.complete = false;
        }
    }
}

static HEADER_ADMISSIONS: OnceLock<Arc<Mutex<BTreeMap<c_int, PendingHeader>>>> = OnceLock::new();

struct HeaderWatchdog {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

struct WsBroadcaster {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl WsBroadcaster {
    fn spawn(
        receiver: Receiver<WsEvent>,
        state: SharedState,
        clients: WsClients,
        server: HttpServerHandle,
    ) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("dashboard-ws".into())
            .stack_size(16 * 1024)
            .spawn(move || {
                run_ws_broadcaster(receiver, state, clients, server, &worker_stop);
            })
            .context("could not start WebSocket broadcaster")?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            log::error!("DASHBOARD_WS_BROADCASTER_PANICKED");
        }
    }
}

impl Drop for WsBroadcaster {
    fn drop(&mut self) {
        // This also protects startup `?` paths after the worker is created.
        self.stop_and_join();
    }
}

impl HeaderWatchdog {
    fn spawn(server: HttpServerHandle) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("http-admission".into())
            .stack_size(8 * 1024)
            .spawn(move || run_header_watchdog(server, &worker_stop))
            .context("could not start HTTP header admission watchdog")?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            log::error!("DASHBOARD_HTTP_HEADER_WATCHDOG_PANICKED");
        }
    }
}

impl Drop for HeaderWatchdog {
    fn drop(&mut self) {
        // This also protects every startup `?` after the worker is created:
        // locals unwind in reverse order, so the worker exits before HTTPD.
        self.stop_and_join();
    }
}

fn mark_headers_complete(socket: c_int) {
    if socket < 0 {
        return;
    }
    let Some(admissions) = HEADER_ADMISSIONS.get() else {
        return;
    };
    let peer = socket_peer_identity(socket).unwrap_or_default();
    let mut guard = admissions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = guard
        .entry(socket)
        .or_insert_with(|| PendingHeader::pending(peer.clone(), Instant::now()));
    entry.observe_peer(peer.clone(), Instant::now());
    if !peer.is_empty() {
        entry.peer = peer;
    }
    entry.complete = true;
}

fn forget_http_session(socket: c_int) {
    if socket < 0 {
        return;
    }
    // Keep the admission lock until every generation-bearing map has been
    // invalidated. Direct shutdown paths hold this same lock across their
    // generation proof and native call, so the close hook either follows a
    // completed operation or makes every later stale operation fail closed
    // before it returns to esp-idf-svc's close(fd).
    let _admissions = HEADER_ADMISSIONS.get().map(|admissions| {
        let mut guard = admissions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&socket);
        guard
    });
    if let Some(deadlines) = HTTP_RESPONSE_DEADLINES.get() {
        deadlines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&socket);
    }
    if let Some(deadlines) = HTTP_RECEIVE_DEADLINES.get() {
        deadlines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&socket);
    }
}

fn socket_peer_identity(socket: c_int) -> Option<Vec<u8>> {
    let mut peer = esp_idf_svc::sys::sockaddr_storage::default();
    let mut length = core::mem::size_of_val(&peer) as esp_idf_svc::sys::socklen_t;
    // SAFETY: `peer` is writable for `length` bytes and `socket` comes from
    // HTTPD's active-session list or the current request.
    let result = unsafe {
        esp_idf_svc::sys::lwip_getpeername(
            socket,
            (&mut peer as *mut esp_idf_svc::sys::sockaddr_storage).cast(),
            &mut length,
        )
    };
    if result != 0 || length == 0 || length as usize > core::mem::size_of_val(&peer) {
        return None;
    }
    // SAFETY: the initialized prefix is exactly the length returned by
    // getpeername. Copying it avoids retaining a pointer to stack storage.
    Some(unsafe {
        core::slice::from_raw_parts(
            (&peer as *const esp_idf_svc::sys::sockaddr_storage).cast::<u8>(),
            length as usize,
        )
        .to_vec()
    })
}

fn active_http_sessions(server: HttpServerHandle) -> Option<Vec<(c_int, Vec<u8>)>> {
    let mut sockets = [-1 as c_int; HTTP_MAX_OPEN_SOCKETS];
    let mut count = sockets.len();
    // SAFETY: the array has exactly `count` slots and HTTPD documents this API
    // for session inspection outside URI handlers.
    let result = unsafe {
        esp_idf_svc::sys::httpd_get_client_list(server.0, &mut count, sockets.as_mut_ptr())
    };
    if result != esp_idf_svc::sys::ESP_OK || count > sockets.len() {
        return None;
    }
    Some(
        sockets[..count]
            .iter()
            .map(|socket| (*socket, socket_peer_identity(*socket).unwrap_or_default()))
            .collect(),
    )
}

fn run_header_watchdog(server: HttpServerHandle, stop: &AtomicBool) {
    let admissions = HEADER_ADMISSIONS
        .get()
        .expect("header admission state initialized")
        .clone();
    while !stop.load(Ordering::Acquire) {
        let now = Instant::now();
        if let Some(active) = active_http_sessions(server) {
            let active_sockets = active
                .iter()
                .map(|(socket, _)| *socket)
                .collect::<BTreeSet<_>>();
            let mut expired = Vec::new();
            {
                let mut guard = admissions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.retain(|socket, _| active_sockets.contains(socket));
                for (socket, peer) in active {
                    let entry = guard
                        .entry(socket)
                        .or_insert_with(|| PendingHeader::pending(peer.clone(), now));
                    entry.observe_peer(peer, now);
                    if entry.is_expired(now) {
                        expired.push((socket, entry.peer.clone()));
                    }
                }
            }

            for (socket, expected_peer) in expired {
                // EspHttpServer's close callback takes this same mutex and
                // removes the admission before it closes/reuses the fd. Holding
                // the lock across the final peer proof and shutdown therefore
                // makes this descriptor operation generation-safe, including
                // same-peer/same-port reconnects.
                let shutdown = {
                    let mut guard = admissions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let peer_matches =
                        socket_peer_identity(socket).as_deref() == Some(expected_peer.as_slice());
                    let Some(entry) = guard.get_mut(&socket) else {
                        continue;
                    };
                    if !peer_matches || !entry.claim_expired(&expected_peer, Instant::now()) {
                        continue;
                    }
                    // `shutdown` interrupts HTTPD even while it is blocked
                    // waiting for the rest of the request headers. Ordinary
                    // HTTPD EOF handling invokes the close callback; never
                    // enqueue a later raw-fd close.
                    let result = unsafe {
                        esp_idf_svc::sys::lwip_shutdown(
                            socket,
                            esp_idf_svc::sys::SHUT_RDWR as c_int,
                        )
                    };
                    // A transient native failure must not turn a pending
                    // header into a permanently admitted session. Retry on the
                    // next watchdog pass while this exact fd remains protected
                    // by the close-hook mutex.
                    entry.record_shutdown_result(result);
                    result
                };
                if shutdown == 0 {
                    log::warn!("DASHBOARD_HTTP_HEADER_DEADLINE socket={socket}");
                } else {
                    log::warn!(
                        "DASHBOARD_HTTP_HEADER_SHUTDOWN_FAILED socket={socket} error={shutdown}"
                    );
                }
            }
        }
        thread::sleep(HEADER_WATCHDOG_INTERVAL);
    }
}
#[derive(serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
enum WsClientMessage {
    Subscribe {
        v: u8,
        events: Vec<WsEventKind>,
        status_interval_ms: u32,
    },
    ReplaceModel {
        v: u8,
        request_id: String,
        model: serde_json::Value,
    },
    UpdateMetric {
        v: u8,
        request_id: String,
        index: u8,
        patch: WsMetricPatch,
    },
}

impl WsClientMessage {
    const fn version(&self) -> u8 {
        match self {
            Self::Subscribe { v, .. }
            | Self::ReplaceModel { v, .. }
            | Self::UpdateMetric { v, .. } => *v,
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WsMetricPatch {
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    tone: Option<u8>,
}

impl WsMetricPatch {
    const fn is_empty(&self) -> bool {
        self.label.is_none() && self.value.is_none() && self.detail.is_none() && self.tone.is_none()
    }
}

#[derive(serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsServerMessage<'a> {
    Hello {
        v: u8,
        seq: u64,
        status: DashboardStatus,
    },
    Ack {
        v: u8,
        request_id: &'a str,
        revision: u64,
    },
    Error {
        v: u8,
        request_id: Option<&'a str>,
        code: &'a str,
        message: String,
    },
    Touch {
        v: u8,
        seq: u64,
        phase: WsTouchPhase,
        x: Option<u16>,
        y: Option<u16>,
    },
    Button {
        v: u8,
        seq: u64,
        index: u8,
        pressed: bool,
    },
    Page {
        v: u8,
        seq: u64,
        page: DashboardPage,
        previous_page: Option<DashboardPage>,
        source: WsEventSource,
    },
    Modal {
        v: u8,
        seq: u64,
        open: bool,
        source: WsEventSource,
        metric_index: Option<u8>,
        widget_index: Option<u8>,
    },
    Render {
        v: u8,
        seq: u64,
        phase: WsRenderPhase,
        revision: u64,
        status: DashboardStatus,
    },
    Status {
        v: u8,
        seq: u64,
        status: DashboardStatus,
    },
}

struct StationCredentials {
    ssid: &'static str,
    password: &'static str,
}

enum ActiveNetwork {
    Station {
        ssid: String,
        ip: core::net::Ipv4Addr,
    },
    AccessPoint {
        ssid: String,
        ip: core::net::Ipv4Addr,
    },
}

impl ActiveNetwork {
    fn model_status(&self, setup_token: &str) -> String {
        match self {
            Self::Station { ssid, ip } => {
                format!("Wi-Fi {ssid} / setup token {setup_token} / http://{ip}/")
            }
            Self::AccessPoint { ssid, ip } => {
                format!("Wi-Fi {ssid} / setup token {setup_token} / http://{ip}/")
            }
        }
    }

    fn log_ready(&self) {
        match self {
            // The station SSID and password are build-time credentials. Keep
            // both out of logs even though the SSID is shown locally.
            Self::Station { ip, .. } => log::info!(
                "STATION_READY ip={} hostname={} url=http://{}/",
                ip,
                HOSTNAME,
                ip
            ),
            Self::AccessPoint { ssid, ip } => {
                log::info!("SOFTAP_READY ssid={} url=http://{}/", ssid, ip)
            }
        }
    }

    fn http_url(&self) -> String {
        match self {
            Self::Station { ip, .. } | Self::AccessPoint { ip, .. } => {
                format!("http://{ip}/")
            }
        }
    }

    const fn ip(&self) -> core::net::Ipv4Addr {
        match self {
            Self::Station { ip, .. } | Self::AccessPoint { ip, .. } => *ip,
        }
    }
}

#[derive(Clone)]
struct ApiSecurity {
    setup_token: Arc<str>,
    device_ip: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestSecurityError {
    InvalidHost,
    InvalidOrigin,
    Unauthorized,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AllowedHost {
    DeviceIp,
    Hostname,
}

impl ApiSecurity {
    fn new(setup_token: &str, device_ip: core::net::Ipv4Addr) -> Self {
        Self {
            setup_token: Arc::from(setup_token),
            device_ip: device_ip.to_string(),
        }
    }

    fn validate_target(
        &self,
        host: Option<&str>,
        origin: Option<&str>,
    ) -> Result<(), RequestSecurityError> {
        let host = host
            .and_then(|value| parse_allowed_host(value, &self.device_ip))
            .ok_or(RequestSecurityError::InvalidHost)?;
        if let Some(origin) = origin {
            let origin = origin
                .strip_prefix("http://")
                .filter(|authority| {
                    !authority.is_empty()
                        && !authority
                            .bytes()
                            .any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@'))
                })
                .and_then(|authority| parse_allowed_host(authority, &self.device_ip))
                .ok_or(RequestSecurityError::InvalidOrigin)?;
            if origin != host {
                return Err(RequestSecurityError::InvalidOrigin);
            }
        }
        Ok(())
    }

    fn validate_api(
        &self,
        host: Option<&str>,
        origin: Option<&str>,
        authorization: Option<&str>,
    ) -> Result<(), RequestSecurityError> {
        self.validate_target(host, origin)?;
        let candidate = authorization
            .filter(|value| value.len() == AUTHORIZATION_BYTES)
            .and_then(|value| value.strip_prefix(AUTH_SCHEME))
            .ok_or(RequestSecurityError::Unauthorized)?;
        // The configured HTTP header cap bounds malformed requests globally;
        // reject anything except the documented fixed-size credential before
        // comparing its content.
        if candidate.len() != SETUP_TOKEN_BYTES {
            return Err(RequestSecurityError::Unauthorized);
        }
        if !constant_time_token_eq(&self.setup_token, candidate) {
            return Err(RequestSecurityError::Unauthorized);
        }
        Ok(())
    }
}

fn valid_setup_token(value: &str) -> bool {
    value.len() == SETUP_TOKEN_BYTES
        && value
            .bytes()
            .all(|byte| SETUP_TOKEN_ALPHABET.contains(&byte))
}

fn parse_allowed_host(value: &str, device_ip: &str) -> Option<AllowedHost> {
    if value.is_empty()
        || value != value.trim()
        || value
            .bytes()
            .any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@' | b','))
    {
        return None;
    }
    let authority = value.strip_suffix(":80").unwrap_or(value);
    if authority.contains(':') {
        return None;
    }
    if authority == device_ip {
        Some(AllowedHost::DeviceIp)
    } else if authority.eq_ignore_ascii_case(HOSTNAME) {
        Some(AllowedHost::Hostname)
    } else {
        None
    }
}

/// Compare against the fixed-length setup token without data-dependent exits.
///
/// Runtime depends only on the expected token length. Length is intentionally
/// public (the setup screen always shows twelve characters), but it is folded
/// into the result so prefixes and values with trailing bytes never match.
fn constant_time_token_eq(expected: &str, candidate: &str) -> bool {
    let expected = expected.as_bytes();
    let candidate = candidate.as_bytes();
    let mut difference = expected.len() ^ candidate.len();
    for (index, expected_byte) in expected.iter().copied().enumerate() {
        difference |= usize::from(expected_byte ^ candidate.get(index).copied().unwrap_or(0));
    }
    difference == 0
}

fn validate_request_target<C>(
    request: &Request<C>,
    security: &ApiSecurity,
) -> Result<(), RequestSecurityError>
where
    C: Connection,
{
    security.validate_target(request.header("Host"), request.header("Origin"))
}

fn validate_api_request<C>(
    request: &Request<C>,
    security: &ApiSecurity,
) -> Result<(), RequestSecurityError>
where
    C: Connection,
{
    security.validate_api(
        request.header("Host"),
        request.header("Origin"),
        request.header("Authorization"),
    )
}

fn body_metadata_requires_rejection(
    content_length: Option<&str>,
    has_content_encoding: bool,
    has_transfer_encoding: bool,
) -> bool {
    has_content_encoding
        || has_transfer_encoding
        || content_length.is_some_and(|value| value.parse::<u64>() != Ok(0))
}

fn request_body_requires_rejection<C>(request: &Request<C>) -> bool
where
    C: Connection,
{
    body_metadata_requires_rejection(
        request.header("Content-Length"),
        request.content_encoding().is_some(),
        request.transfer_encoding().is_some(),
    )
}

fn respond_and_close<C>(
    request: Request<C>,
    session: HttpSession,
    status: u16,
    message: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), C::Error>
where
    C: Connection,
{
    session.refresh_response_deadline();
    let mut response_headers = Vec::with_capacity(headers.len() + 1);
    response_headers.extend_from_slice(headers);
    response_headers.push(CONNECTION_CLOSE_HEADER);

    // Always terminate the receive side, including when constructing or
    // writing the response itself fails. Every explicit application rejection
    // uses this path, so rejected bodies can never fall through to IDF purge.
    let result = match request.into_response(status, message, &response_headers) {
        Ok(mut response) => response.write_all(body),
        Err(error) => Err(error),
    };
    session.terminate_receive();
    result
}

fn reject_unexpected_get_body<C>(request: Request<C>, session: HttpSession) -> Result<(), C::Error>
where
    C: Connection,
{
    respond_and_close(
        request,
        session,
        400,
        Some("Bad Request"),
        &[("content-type", "text/plain; charset=utf-8")],
        b"GET requests must not include a body or body encoding",
    )
}

fn reject_request<C>(
    request: Request<C>,
    session: HttpSession,
    error: RequestSecurityError,
) -> Result<(), C::Error>
where
    C: Connection,
{
    let (status, message, body) = match error {
        RequestSecurityError::Unauthorized => {
            (401, "Unauthorized", b"setup token required".as_slice())
        }
        RequestSecurityError::InvalidHost => (403, "Forbidden", b"invalid Host header".as_slice()),
        RequestSecurityError::InvalidOrigin => {
            (403, "Forbidden", b"invalid Origin header".as_slice())
        }
    };
    let mut headers = vec![
        ("content-type", "text/plain; charset=utf-8"),
        ("cache-control", "no-store"),
    ];
    if error == RequestSecurityError::Unauthorized {
        headers.push(("www-authenticate", AUTH_CHALLENGE));
    }
    respond_and_close(request, session, status, Some(message), &headers, body)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyReadOutcome {
    Complete,
    EndedEarly,
    DeadlineExceeded,
}

fn read_body_with_deadline<R>(
    reader: &mut R,
    body: &mut [u8],
    chunk_bytes: usize,
    deadline: Duration,
) -> Result<BodyReadOutcome, R::Error>
where
    R: Read,
{
    let started = Instant::now();
    read_body_with_clock(reader, body, chunk_bytes, deadline, || started.elapsed())
}

fn read_body_with_clock<R, F>(
    reader: &mut R,
    body: &mut [u8],
    chunk_bytes: usize,
    deadline: Duration,
    mut elapsed: F,
) -> Result<BodyReadOutcome, R::Error>
where
    R: Read,
    F: FnMut() -> Duration,
{
    let chunk_bytes = chunk_bytes.max(1);
    let mut received = 0;
    while received < body.len() {
        if elapsed() >= deadline {
            return Ok(BodyReadOutcome::DeadlineExceeded);
        }
        let end = received.saturating_add(chunk_bytes).min(body.len());
        let count = reader.read(&mut body[received..end])?;
        // A socket read can itself wait; enforce the aggregate budget after
        // every blocking call as well as before starting the next one.
        if elapsed() >= deadline {
            return Ok(BodyReadOutcome::DeadlineExceeded);
        }
        if count == 0 {
            return Ok(BodyReadOutcome::EndedEarly);
        }
        received += count;
    }
    Ok(BodyReadOutcome::Complete)
}

impl DashboardNetwork {
    pub fn start(
        modem: Modem<'static>,
        fallback_ssid: &str,
        setup_token: &str,
        state: SharedState,
    ) -> Result<Self> {
        if !valid_setup_token(setup_token) {
            return Err(anyhow!(
                "setup token must be {SETUP_TOKEN_BYTES} characters from the display alphabet"
            ));
        }
        let system_loop = EspSystemEventLoop::take()?;
        // Use volatile Wi-Fi driver storage so neither the station credential
        // nor fallback-AP state modifies the preserved OpenDisplay NVS data.
        let driver = WifiDriver::new(modem, system_loop.clone(), None)?;
        let station_netif = EspNetif::new_with_conf(&NetifConfiguration {
            ip_configuration: Some(IpConfiguration::Client(IpClientConfiguration::DHCP(
                DHCPClientSettings {
                    hostname: Some(
                        HOSTNAME
                            .try_into()
                            .expect("the fixed DHCP hostname fits ESP-IDF's limit"),
                    ),
                },
            ))),
            ..NetifConfiguration::wifi_default_client()
        })?;
        let access_point_netif = EspNetif::new(NetifStack::Ap)?;
        let wifi = EspWifi::wrap_all(driver, station_netif, access_point_netif)?;
        let mut wifi = BlockingWifi::wrap(wifi, system_loop)?;

        let active = match compiled_station_credentials() {
            Some(credentials) => match start_station(&mut wifi, &credentials) {
                Ok(active) => active,
                Err(error) => {
                    // Deliberately redact the credential. Errors in this path
                    // contain only ESP-IDF status and fixed validation text.
                    log::warn!("STATION_WIFI_FALLBACK reason={error:#}");
                    stop_for_reconfiguration(&mut wifi)?;
                    start_access_point(&mut wifi, fallback_ssid, setup_token)?
                }
            },
            None => start_access_point(&mut wifi, fallback_ssid, setup_token)?,
        };

        // Publish the actual reachable network, rather than an optimistic
        // station address, before the HTTP handlers can accept a model update.
        {
            let mut guard = state
                .lock()
                .map_err(|_| anyhow!("dashboard state poisoned"))?;
            guard.model.status = active.model_status(setup_token);
        }

        let api_security = ApiSecurity::new(setup_token, active.ip());

        // The exact, per-boot capability URI prevents ordinary cross-origin
        // browser scripts from guessing a write-capable endpoint. It is not a
        // LAN-peer authentication mechanism and never appears in logs/model.
        let ws_path = format!("{WS_PATH_PREFIX}{}", random_ws_capability());
        let ws_capability = serde_json::to_vec(&serde_json::json!({
            "v": WS_VERSION,
            "path": ws_path.clone(),
            "protocol": WS_PROTOCOL,
        }))?;
        let clients: WsClients = Arc::new(Mutex::new(Vec::with_capacity(WS_MAX_CLIENTS)));
        let ws_state = Arc::clone(&state);
        let ws_clients = Arc::clone(&clients);
        let ws_security = api_security.clone();

        let mut server = EspHttpServer::new(&esp_idf_svc::http::server::Configuration {
            stack_size: 12 * 1024,
            max_uri_handlers: 10,
            // CONFIG_LWIP_MAX_SOCKETS defaults to 10 and HTTPD reserves three
            // control/listen sockets, so seven is the hard maximum.
            max_open_sockets: HTTP_MAX_OPEN_SOCKETS,
            ..Default::default()
        })?;
        let http_server_handle = HttpServerHandle(server.handle());
        HEADER_ADMISSIONS
            .get_or_init(|| Arc::new(Mutex::new(BTreeMap::new())))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        HTTP_RESPONSE_DEADLINES
            .get_or_init(|| Arc::new(Mutex::new(BTreeMap::new())))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        HTTP_RECEIVE_DEADLINES
            .get_or_init(|| Arc::new(Mutex::new(BTreeMap::new())))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();

        // esp-idf-svc logs every registered WebSocket URI at Info. This one is
        // a secret capability, so permanently suppress Info for that exact
        // dependency target before registration. Register the WS route first:
        // its server-wide close hook clears descriptor-keyed admission state
        // synchronously before every HTTPD close/reuse.
        let ws_log_target = CString::new("esp_idf_svc::http::server::ws")?;
        unsafe {
            esp_idf_svc::sys::esp_log_level_set(
                ws_log_target.as_ptr(),
                esp_idf_svc::sys::esp_log_level_t_ESP_LOG_WARN,
            );
        }
        server.ws_handler(&ws_path, Some(WS_PROTOCOL), move |ws| {
            handle_ws_connection(ws, &ws_state, &ws_clients, &ws_security)
        })?;

        let header_watchdog = HeaderWatchdog::spawn(http_server_handle)?;
        let root_security = api_security.clone();
        server.fn_handler::<anyhow::Error, _>("/", Method::Get, move |mut request| {
            let session = HttpSession::from_request(http_server_handle, &mut request);
            if let Err(error) = validate_request_target(&request, &root_security) {
                reject_request(request, session, error)?;
                return Ok(());
            }
            if request_body_requires_rejection(&request) {
                reject_unexpected_get_body(request, session)?;
                return Ok(());
            }
            respond_and_close(
                request,
                session,
                200,
                Some("OK"),
                &ROOT_RESPONSE_HEADERS,
                INDEX_HTML.as_bytes(),
            )?;
            Ok(())
        })?;

        let token_security = api_security.clone();
        server.fn_handler::<anyhow::Error, _>(
            "/api/ws-token",
            Method::Get,
            move |mut request| {
                let session = HttpSession::from_request(http_server_handle, &mut request);
                if let Err(error) = validate_api_request(&request, &token_security) {
                    reject_request(request, session, error)?;
                    return Ok(());
                }
                if request_body_requires_rejection(&request) {
                    reject_unexpected_get_body(request, session)?;
                    return Ok(());
                }
                respond_and_close(
                    request,
                    session,
                    200,
                    Some("OK"),
                    &[
                        ("content-type", "application/json"),
                        ("cache-control", "no-store"),
                        ("x-content-type-options", "nosniff"),
                    ],
                    &ws_capability,
                )?;
                Ok(())
            },
        )?;

        let get_state = Arc::clone(&state);
        let get_security = api_security.clone();
        server.fn_handler::<anyhow::Error, _>(
            "/api/dashboard",
            Method::Get,
            move |mut request| {
                let session = HttpSession::from_request(http_server_handle, &mut request);
                if let Err(error) = validate_api_request(&request, &get_security) {
                    reject_request(request, session, error)?;
                    return Ok(());
                }
                if request_body_requires_rejection(&request) {
                    reject_unexpected_get_body(request, session)?;
                    return Ok(());
                }
                let json = {
                    let guard = get_state
                        .lock()
                        .map_err(|_| anyhow::anyhow!("dashboard state poisoned"))?;
                    serde_json::to_vec(&guard.model)?
                };
                respond_and_close(
                    request,
                    session,
                    200,
                    Some("OK"),
                    &[
                        ("content-type", "application/json"),
                        // The authenticated model intentionally includes the
                        // volatile setup token rendered on the panel.
                        // Never permit an intermediary or browser cache to
                        // retain that credential-bearing JSON response.
                        ("cache-control", "no-store"),
                    ],
                    &json,
                )?;
                Ok(())
            },
        )?;

        let touch_state = Arc::clone(&state);
        let touch_security = api_security.clone();
        server.fn_handler::<anyhow::Error, _>("/api/touch", Method::Get, move |mut request| {
            let session = HttpSession::from_request(http_server_handle, &mut request);
            if let Err(error) = validate_api_request(&request, &touch_security) {
                reject_request(request, session, error)?;
                return Ok(());
            }
            if request_body_requires_rejection(&request) {
                reject_unexpected_get_body(request, session)?;
                return Ok(());
            }
            let json = {
                let guard = touch_state
                    .lock()
                    .map_err(|_| anyhow::anyhow!("dashboard state poisoned"))?;
                serde_json::to_vec(&guard.touch)?
            };
            respond_and_close(
                request,
                session,
                200,
                Some("OK"),
                &[
                    ("content-type", "application/json"),
                    ("cache-control", "no-store"),
                ],
                &json,
            )?;
            Ok(())
        })?;

        let status_state = Arc::clone(&state);
        let status_security = api_security.clone();
        server.fn_handler::<anyhow::Error, _>("/api/status", Method::Get, move |mut request| {
            let session = HttpSession::from_request(http_server_handle, &mut request);
            if let Err(error) = validate_api_request(&request, &status_security) {
                reject_request(request, session, error)?;
                return Ok(());
            }
            if request_body_requires_rejection(&request) {
                reject_unexpected_get_body(request, session)?;
                return Ok(());
            }
            let json = {
                let guard = status_state
                    .lock()
                    .map_err(|_| anyhow::anyhow!("dashboard state poisoned"))?;
                serde_json::to_vec(&dashboard_status(&guard))?
            };
            respond_and_close(
                request,
                session,
                200,
                Some("OK"),
                &[
                    ("content-type", "application/json"),
                    ("cache-control", "no-store"),
                ],
                &json,
            )?;
            Ok(())
        })?;

        let put_state = Arc::clone(&state);
        let put_security = api_security.clone();
        server.fn_handler::<anyhow::Error, _>(
            "/api/dashboard",
            Method::Put,
            move |mut request| {
                let session = HttpSession::from_request(http_server_handle, &mut request);
                if let Err(error) = validate_api_request(&request, &put_security) {
                    reject_request(request, session, error)?;
                    return Ok(());
                }
                if request.content_encoding().is_some() || request.transfer_encoding().is_some() {
                    respond_and_close(
                        request,
                        session,
                        415,
                        Some("Unsupported Media Type"),
                        &[],
                        b"dashboard updates must not use content or transfer encoding",
                    )?;
                    return Ok(());
                }
                let declared_length = request.content_len().unwrap_or(0);
                if declared_length == 0 || declared_length > MAX_MODEL_BYTES as u64 {
                    respond_and_close(
                        request,
                        session,
                        413,
                        Some("Payload Too Large"),
                        &[],
                        b"dashboard JSON must be 1-16384 bytes",
                    )?;
                    return Ok(());
                }
                let length = declared_length as usize;
                let mut body = Vec::new();
                if body.try_reserve_exact(length).is_err() {
                    respond_and_close(
                        request,
                        session,
                        503,
                        Some("Service Unavailable"),
                        &[],
                        b"not enough memory to receive dashboard JSON",
                    )?;
                    return Ok(());
                }
                body.resize(length, 0);
                if session
                    .begin_http_receive_deadline(MODEL_UPLOAD_DEADLINE)
                    .is_err()
                {
                    respond_and_close(
                        request,
                        session,
                        503,
                        Some("Service Unavailable"),
                        &[],
                        b"could not enforce dashboard upload deadline",
                    )?;
                    return Ok(());
                }
                let body_result = read_body_with_deadline(
                    &mut request,
                    &mut body,
                    FRAME_READ_CHUNK_BYTES,
                    MODEL_UPLOAD_DEADLINE,
                );
                // No route reads again after the declared body. Remove the
                // deadline state and make cleanup reads fail closed before
                // parsing, mutating state, or constructing any response.
                session.terminate_receive();
                match body_result {
                    Err(_) => {
                        respond_and_close(
                            request,
                            session,
                            408,
                            Some("Request Timeout"),
                            &[],
                            b"dashboard upload receive failed",
                        )?;
                        return Ok(());
                    }
                    Ok(BodyReadOutcome::Complete) => {}
                    Ok(BodyReadOutcome::EndedEarly) => {
                        respond_and_close(
                            request,
                            session,
                            400,
                            Some("Bad Request"),
                            &[],
                            b"dashboard JSON ended before Content-Length bytes",
                        )?;
                        return Ok(());
                    }
                    Ok(BodyReadOutcome::DeadlineExceeded) => {
                        respond_and_close(
                            request,
                            session,
                            408,
                            Some("Request Timeout"),
                            &[],
                            b"dashboard upload deadline exceeded",
                        )?;
                        return Ok(());
                    }
                }
                // Reject oversized arrays while decoding so hostile JSON
                // cannot allocate an unbounded Vec before model validation.
                let parsed = match serde_json::from_slice::<serde_json::Value>(&body) {
                    Ok(value) => value,
                    Err(error) => {
                        respond_and_close(
                            request,
                            session,
                            400,
                            Some("Bad Request"),
                            &[],
                            error.to_string().as_bytes(),
                        )?;
                        return Ok(());
                    }
                };
                let metric_count = parsed
                    .get("metrics")
                    .and_then(serde_json::Value::as_array)
                    .map(Vec::len);
                if metric_count.is_some_and(|count| count > MAX_METRIC_CAPACITY) {
                    respond_and_close(
                        request,
                        session,
                        422,
                        Some("Unprocessable Content"),
                        &[],
                        b"metrics has more than 8 entries",
                    )?;
                    return Ok(());
                }
                match serde_json::from_value::<DashboardModel>(parsed) {
                    Ok(model) => match model.validate() {
                        Ok(()) => {
                            let (revision, previous_page, page, modal_was_open) = {
                                let mut guard = put_state
                                    .lock()
                                    .map_err(|_| anyhow::anyhow!("dashboard state poisoned"))?;
                                let previous_page = guard.model.page;
                                let modal_was_open = guard.model.active_modal.is_some();
                                guard.model = model;
                                // A model and a raw frame are two complete
                                // display states. Preserve latest-write-wins
                                // semantics across both endpoints.
                                guard.pending_frame = None;
                                guard.revision = guard.revision.wrapping_add(1);
                                // A previous terminal refresh error must not be
                                // attributed to this newly accepted revision.
                                guard.display.last_error = None;
                                (
                                    guard.revision,
                                    previous_page,
                                    guard.model.page,
                                    modal_was_open,
                                )
                            };
                            if page != previous_page {
                                publish_ws_event(WsEvent::Page {
                                    page,
                                    previous_page: Some(previous_page),
                                    source: WsEventSource::Model,
                                });
                            }
                            if modal_was_open {
                                publish_ws_event(WsEvent::Modal {
                                    open: false,
                                    source: WsEventSource::Model,
                                    metric_index: None,
                                    widget_index: None,
                                });
                            }
                            publish_ws_event(WsEvent::Render {
                                phase: WsRenderPhase::Accepted,
                                revision,
                            });
                            let accepted = serde_json::to_vec(&AcceptedRevision {
                                queued: true,
                                revision,
                            })?;
                            respond_and_close(
                                request,
                                session,
                                202,
                                Some("Accepted"),
                                &[("content-type", "application/json")],
                                &accepted,
                            )?;
                        }
                        Err(error) => {
                            respond_and_close(
                                request,
                                session,
                                422,
                                Some("Unprocessable Content"),
                                &[],
                                error.to_string().as_bytes(),
                            )?;
                        }
                    },
                    Err(error) => {
                        respond_and_close(
                            request,
                            session,
                            400,
                            Some("Bad Request"),
                            &[],
                            error.to_string().as_bytes(),
                        )?;
                    }
                }
                Ok(())
            },
        )?;

        let frame_state = Arc::clone(&state);
        let frame_security = api_security.clone();
        server.fn_handler::<anyhow::Error, _>("/api/frame", Method::Put, move |mut request| {
            let session = HttpSession::from_request(http_server_handle, &mut request);
            if let Err(error) = validate_api_request(&request, &frame_security) {
                reject_request(request, session, error)?;
                return Ok(());
            }
            if request.content_type() != Some(FRAME_MEDIA_TYPE) {
                respond_and_close(
                    request,
                    session,
                    415,
                    Some("Unsupported Media Type"),
                    &[],
                    b"content-type must be application/vnd.e1003.gray4",
                )?;
                return Ok(());
            }
            if request.content_encoding().is_some() || request.transfer_encoding().is_some() {
                respond_and_close(
                    request,
                    session,
                    415,
                    Some("Unsupported Media Type"),
                    &[],
                    b"frame uploads must not use content or transfer encoding",
                )?;
                return Ok(());
            }
            if request.content_len() != Some(E1003_FRAME_BYTES as u64) {
                respond_and_close(
                    request,
                    session,
                    413,
                    Some("Payload Too Large"),
                    &[],
                    b"frame must be exactly 1314144 bytes",
                )?;
                return Ok(());
            }

            let mut frame = Vec::new();
            if frame.try_reserve_exact(E1003_FRAME_BYTES).is_err() {
                respond_and_close(
                    request,
                    session,
                    503,
                    Some("Service Unavailable"),
                    &[],
                    b"not enough memory to receive a frame",
                )?;
                return Ok(());
            }
            frame.resize(E1003_FRAME_BYTES, 0);

            if session
                .begin_http_receive_deadline(FRAME_UPLOAD_DEADLINE)
                .is_err()
            {
                respond_and_close(
                    request,
                    session,
                    503,
                    Some("Service Unavailable"),
                    &[],
                    b"could not enforce frame upload deadline",
                )?;
                return Ok(());
            }
            let frame_result = read_body_with_deadline(
                &mut request,
                &mut frame,
                FRAME_READ_CHUNK_BYTES,
                FRAME_UPLOAD_DEADLINE,
            );
            session.terminate_receive();
            match frame_result {
                Err(_) => {
                    respond_and_close(
                        request,
                        session,
                        408,
                        Some("Request Timeout"),
                        &[],
                        b"frame upload receive failed",
                    )?;
                    return Ok(());
                }
                Ok(BodyReadOutcome::Complete) => {}
                Ok(BodyReadOutcome::DeadlineExceeded) => {
                    respond_and_close(
                        request,
                        session,
                        408,
                        Some("Request Timeout"),
                        &[],
                        b"frame upload deadline exceeded",
                    )?;
                    return Ok(());
                }
                Ok(BodyReadOutcome::EndedEarly) => {
                    respond_and_close(
                        request,
                        session,
                        400,
                        Some("Bad Request"),
                        &[],
                        b"frame body ended before 1314144 bytes",
                    )?;
                    return Ok(());
                }
            }

            let (revision, modal_was_open) = {
                let mut guard = frame_state
                    .lock()
                    .map_err(|_| anyhow::anyhow!("dashboard state poisoned"))?;
                // Raw frames have no semantic touch zones. Drop transient
                // overlay state so status cannot report an interactive modal
                // after this frame supersedes the model renderer.
                let modal_was_open = guard.model.active_modal.take().is_some();
                guard.pending_frame = Some(frame);
                guard.revision = guard.revision.wrapping_add(1);
                guard.display.last_error = None;
                (guard.revision, modal_was_open)
            };
            if modal_was_open {
                publish_ws_event(WsEvent::Modal {
                    open: false,
                    source: WsEventSource::Model,
                    metric_index: None,
                    widget_index: None,
                });
            }
            publish_ws_event(WsEvent::Render {
                phase: WsRenderPhase::Accepted,
                revision,
            });
            log::info!("FRAME_UPLOAD_ACCEPTED bytes={E1003_FRAME_BYTES} revision={revision}");
            let accepted = serde_json::to_vec(&AcceptedRevision {
                queued: true,
                revision,
            })?;
            respond_and_close(
                request,
                session,
                202,
                Some("Accepted"),
                &[("content-type", "application/json")],
                &accepted,
            )?;
            Ok(())
        })?;

        let (event_sender, event_receiver) = sync_channel(WS_EVENT_QUEUE_CAPACITY);
        let broadcaster_state = Arc::clone(&state);
        let broadcaster_clients = Arc::clone(&clients);
        let ws_broadcaster = WsBroadcaster::spawn(
            event_receiver,
            broadcaster_state,
            broadcaster_clients,
            http_server_handle,
        )?;
        WS_EVENT_SENDER
            .set(event_sender)
            .map_err(|_| anyhow!("WebSocket event bus already initialized"))?;

        active.log_ready();
        log::info!("DASHBOARD_HTTP_READY url={}", active.http_url());
        log::info!("DASHBOARD_WS_READY protocol={WS_PROTOCOL} max_clients={WS_MAX_CLIENTS}");

        Ok(Self {
            _wifi: wifi,
            _server: server,
            _header_watchdog: header_watchdog,
            _ws_broadcaster: ws_broadcaster,
        })
    }
}

fn random_ws_capability() -> String {
    let mut random = [0_u8; SETUP_TOKEN_BYTES];
    unsafe {
        esp_idf_svc::sys::esp_fill_random(random.as_mut_ptr().cast(), random.len());
    }
    random
        .iter()
        .map(|byte| SETUP_TOKEN_ALPHABET[usize::from(*byte) & 31] as char)
        .collect()
}

fn dashboard_status(state: &SharedDashboard) -> DashboardStatus {
    DashboardStatus {
        accepted_revision: state.revision,
        rendered_revision: state.display.rendered_revision,
        mode: state.display.mode,
        page: state.model.page,
        modal_open: state.model.active_modal.is_some(),
        refresh_in_progress: state.display.refresh_in_progress,
        refresh_count: state.display.refresh_count,
        last_refresh_ms: state.display.last_refresh_ms,
        last_render_ms: state.display.last_render_ms,
        last_upload_ms: state.display.last_upload_ms,
        last_waveform_ms: state.display.last_waveform_ms,
        last_standby_ms: state.display.last_standby_ms,
        last_touch_resume_ms: state.display.last_touch_resume_ms,
        last_total_ms: state.display.last_total_ms,
        last_region: state.display.last_region,
        full_refresh_count: state.display.full_refresh_count,
        partial_refresh_count: state.display.partial_refresh_count,
        no_op_count: state.display.no_op_count,
        coalesced_count: state.display.coalesced_count,
        ws_dropped_event_count: u64::from(WS_DROPPED_EVENTS.load(Ordering::Relaxed)),
        last_error: state.display.last_error.clone(),
        touch: state.touch.clone(),
    }
}

fn snapshot_status(state: &SharedState) -> Result<DashboardStatus> {
    let guard = state
        .lock()
        .map_err(|_| anyhow!("dashboard state poisoned"))?;
    Ok(dashboard_status(&guard))
}

fn ws_request_header(ws: &EspHttpWsConnection, name: &str) -> Option<String> {
    let EspHttpWsConnection::New(_, raw_request) = ws else {
        return None;
    };
    let name = CString::new(name).ok()?;
    let length = unsafe {
        esp_idf_svc::sys::httpd_req_get_hdr_value_len(*raw_request, name.as_ptr().cast())
    };
    if length == 0 {
        return None;
    }
    let mut value = vec![0_u8; length + 1];
    let result = unsafe {
        esp_idf_svc::sys::httpd_req_get_hdr_value_str(
            *raw_request,
            name.as_ptr().cast(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if result != esp_idf_svc::sys::ESP_OK {
        return None;
    }
    let end = value.iter().position(|byte| *byte == 0).unwrap_or(length);
    String::from_utf8(value[..end].to_vec()).ok()
}

fn close_ws_session(ws: &mut EspHttpWsConnection) -> Result<()> {
    let socket = ws.session();
    let server = match ws {
        EspHttpWsConnection::New(server, _) | EspHttpWsConnection::Receiving(server, _, _) => {
            Some(HttpServerHandle(*server))
        }
        EspHttpWsConnection::Closed(_) => None,
    };
    let result = ws.send(FrameType::Close, &[]);
    if let Some(server) = server {
        HttpSession::from_socket(
            server,
            socket,
            current_session_generation(server, socket).unwrap_or(0),
        )
        .terminate_receive();
    }
    result?;
    Ok(())
}

fn note_ws_activity(clients: &WsClients, session: i32) -> Result<()> {
    let mut guard = clients
        .lock()
        .map_err(|_| anyhow!("WebSocket client state poisoned"))?;
    if let Some(client) = guard.iter_mut().find(|client| client.session == session) {
        client.next_ping = Instant::now() + WS_PING_INTERVAL;
    }
    Ok(())
}

fn handle_ws_connection(
    ws: &mut EspHttpWsConnection,
    state: &SharedState,
    clients: &WsClients,
    security: &ApiSecurity,
) -> Result<()> {
    let session = ws.session();
    if ws.is_closed() {
        // esp-idf-svc installs this WS close handler as a server-wide close
        // hook and invokes it synchronously before close(fd). Removing all
        // descriptor-keyed state here prevents any replacement session,
        // including one from the same peer/port, inheriting an admission or
        // response deadline.
        forget_http_session(session);
        clients
            .lock()
            .map_err(|_| anyhow!("WebSocket client state poisoned"))?
            .retain(|client| client.session != session);
        return Ok(());
    }

    if ws.is_new() {
        let server = match ws {
            EspHttpWsConnection::New(server, _) => HttpServerHandle(*server),
            _ => unreachable!("is_new matched a non-new WebSocket"),
        };
        let generation = next_http_session_generation();
        install_session_generation(server, session, generation);
        mark_headers_complete(session);
        let host = ws_request_header(ws, "Host");
        let origin = ws_request_header(ws, "Origin");
        if let Err(error) = security.validate_target(host.as_deref(), origin.as_deref()) {
            log::warn!("DASHBOARD_WS_REJECTED reason={error:?}");
            let _ = send_ws_message(
                ws,
                &WsServerMessage::Error {
                    v: WS_VERSION,
                    request_id: None,
                    code: "forbidden",
                    message: "invalid WebSocket request origin".into(),
                },
            );
            close_ws_session(ws)?;
            return Ok(());
        }
        let content_length = ws_request_header(ws, "Content-Length");
        if body_metadata_requires_rejection(
            content_length.as_deref(),
            ws_request_header(ws, "Content-Encoding").is_some(),
            ws_request_header(ws, "Transfer-Encoding").is_some(),
        ) {
            let _ = send_ws_message(
                ws,
                &WsServerMessage::Error {
                    v: WS_VERSION,
                    request_id: None,
                    code: "unexpected_body",
                    message: "WebSocket upgrade requests must not include a body".into(),
                },
            );
            close_ws_session(ws)?;
            return Ok(());
        }
        let at_capacity = clients
            .lock()
            .map_err(|_| anyhow!("WebSocket client state poisoned"))?
            .len()
            >= WS_MAX_CLIENTS;
        if at_capacity {
            let _ = send_ws_message(
                ws,
                &WsServerMessage::Error {
                    v: WS_VERSION,
                    request_id: None,
                    code: "too_many_clients",
                    message: "dashboard WebSocket client limit reached".into(),
                },
            );
            close_ws_session(ws)?;
            return Ok(());
        }

        // ESP-IDF parses the next frame's first byte before entering this Rust
        // handler. Install the persistent generation-bound override during the
        // authenticated upgrade so that first byte and the subsequent probe
        // and payload reads all share one frame deadline.
        let http_session = HttpSession::from_socket(server, session, generation);
        http_session.begin_websocket_receive_deadline()?;

        let detached = ws.create_detached_sender()?;
        let now = Instant::now();
        clients
            .lock()
            .map_err(|_| anyhow!("WebSocket client state poisoned"))?
            .push(WsClient {
                session,
                generation,
                sender: detached,
                events: BTreeSet::new(),
                status_interval: Duration::from_millis(WS_DEFAULT_STATUS_INTERVAL_MS.into()),
                next_status: Instant::now()
                    + Duration::from_millis(WS_DEFAULT_STATUS_INTERVAL_MS.into()),
                next_sequence: 2,
                subscribe_deadline: now + WS_SUBSCRIBE_DEADLINE,
                next_ping: now + WS_PING_INTERVAL,
            });
        let hello = WsServerMessage::Hello {
            v: WS_VERSION,
            seq: 1,
            status: snapshot_status(state)?,
        };
        if let Err(error) = send_ws_message(ws, &hello) {
            remove_ws_client(clients, session, generation);
            return Err(error);
        }
        // Install only after Hello: an outbound automatic PONG is then a proof
        // that IDF consumed a complete peer PING, while the handshake's Hello
        // cannot falsely synchronize upgrade-adjacent pending frame bytes.
        if let Err(error) = http_session.install_websocket_send_observer() {
            remove_ws_client(clients, session, generation);
            return Err(error);
        }
        return Ok(());
    }

    let server = match ws {
        EspHttpWsConnection::Receiving(server, _, _) => HttpServerHandle(*server),
        _ => return Err(anyhow!("invalid active WebSocket connection state")),
    };
    let generation = current_session_generation(server, session)
        .ok_or_else(|| anyhow!("active WebSocket session has no generation"))?;
    let (frame_type, length) = ws.recv(&mut [])?;
    note_ws_activity(clients, session)?;
    if length == 0 {
        // The header, mask, and empty payload are a complete frame. This also
        // establishes alignment if the upgrade parser supplied its prefix from
        // pending_data and the remainder passed through the native override.
        complete_websocket_frame(session, generation);
    }
    match frame_type {
        FrameType::Ping => {
            if length != 0 {
                close_ws_session(ws)?;
                return Ok(());
            }
            ws.send(FrameType::Pong, &[])?;
            return Ok(());
        }
        FrameType::Pong => {
            if length != 0 {
                close_ws_session(ws)?;
            }
            return Ok(());
        }
        FrameType::Close | FrameType::SocketClose => {
            clients
                .lock()
                .map_err(|_| anyhow!("WebSocket client state poisoned"))?
                .retain(|client| client.session != session);
            close_ws_session(ws)?;
            return Ok(());
        }
        _ => {}
    }
    if frame_type != FrameType::Text(false) {
        // Fragmented text, continuation, and binary application messages are
        // deliberately unsupported. Close rather than retaining a probed but
        // unconsumed frame in ESP-IDF's per-session state.
        let _ = send_ws_message(
            ws,
            &WsServerMessage::Error {
                v: WS_VERSION,
                request_id: None,
                code: "unsupported_frame",
                message: "only complete JSON text messages are supported".into(),
            },
        );
        close_ws_session(ws)?;
        return Ok(());
    }
    if length == 0 || length > WS_MAX_MESSAGE_BYTES + 1 {
        let _ = send_ws_message(
            ws,
            &WsServerMessage::Error {
                v: WS_VERSION,
                request_id: None,
                code: "message_too_large",
                message: format!("maximum application message is {WS_MAX_MESSAGE_BYTES} bytes"),
            },
        );
        close_ws_session(ws)?;
        return Ok(());
    }

    // Heap allocation is intentional: the HTTPD task has a 12 KiB stack and
    // the application limit is 20 KiB. The first recv above is the one allowed
    // length probe; this second call consumes the frame exactly once.
    let mut buffer = vec![0_u8; length];
    let (received_type, received) = ws.recv(&mut buffer)?;
    if received == length {
        complete_websocket_frame(session, generation);
    }
    if received_type != FrameType::Text(false)
        || received != length
        || buffer.last() != Some(&0)
        || buffer[..length - 1].contains(&0)
    {
        send_ws_error(ws, None, "invalid_text", "invalid WebSocket text framing")?;
        return Ok(());
    }
    let json = match core::str::from_utf8(&buffer[..length - 1]) {
        Ok(json) => json,
        Err(_) => {
            send_ws_error(ws, None, "invalid_utf8", "message is not valid UTF-8")?;
            return Ok(());
        }
    };
    let message = match serde_json::from_str::<WsClientMessage>(json) {
        Ok(message) => message,
        Err(error) => {
            send_ws_error(ws, None, "invalid_json", &bounded_ws_message(&error))?;
            return Ok(());
        }
    };
    if message.version() != WS_VERSION {
        send_ws_error(
            ws,
            None,
            "unsupported_version",
            "only protocol version 1 is supported",
        )?;
        return Ok(());
    }

    match message {
        WsClientMessage::Subscribe {
            events,
            status_interval_ms,
            ..
        } => {
            if events.is_empty()
                || events.len() > 6
                || !(WS_MIN_STATUS_INTERVAL_MS..=WS_MAX_STATUS_INTERVAL_MS)
                    .contains(&status_interval_ms)
            {
                send_ws_error(
                    ws,
                    None,
                    "invalid_subscription",
                    "events must contain 1-6 kinds and status interval must be 250-60000 ms",
                )?;
                return Ok(());
            }
            let event_set = events.into_iter().collect::<BTreeSet<_>>();
            let mut guard = clients
                .lock()
                .map_err(|_| anyhow!("WebSocket client state poisoned"))?;
            let Some(client) = guard.iter_mut().find(|client| client.session == session) else {
                return Ok(());
            };
            client.events = event_set;
            client.status_interval = Duration::from_millis(status_interval_ms.into());
            client.next_status = Instant::now() + client.status_interval;
        }
        WsClientMessage::ReplaceModel {
            request_id, model, ..
        } => handle_ws_replace_model(ws, state, &request_id, model)?,
        WsClientMessage::UpdateMetric {
            request_id,
            index,
            patch,
            ..
        } => handle_ws_update_metric(ws, state, &request_id, index, patch)?,
    }
    Ok(())
}

fn valid_ws_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= WS_REQUEST_ID_MAX_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn handle_ws_replace_model(
    ws: &mut EspHttpWsConnection,
    state: &SharedState,
    request_id: &str,
    value: serde_json::Value,
) -> Result<()> {
    if !valid_ws_request_id(request_id) {
        send_ws_error(
            ws,
            None,
            "invalid_request_id",
            "request_id must be 1-64 ASCII letters, digits, underscores, or hyphens",
        )?;
        return Ok(());
    }
    let encoded_length = serde_json::to_vec(&value)?.len();
    if encoded_length == 0 || encoded_length > MAX_MODEL_BYTES {
        send_ws_error(
            ws,
            Some(request_id),
            "model_too_large",
            "model must encode to 1-16384 bytes",
        )?;
        return Ok(());
    }
    let metric_count = value
        .get("metrics")
        .and_then(serde_json::Value::as_array)
        .map(Vec::len);
    if metric_count.is_some_and(|count| count > MAX_METRIC_CAPACITY) {
        send_ws_error(
            ws,
            Some(request_id),
            "invalid_model",
            "metrics has more than 8 entries",
        )?;
        return Ok(());
    }
    let model = match serde_json::from_value::<DashboardModel>(value) {
        Ok(model) => model,
        Err(error) => {
            send_ws_error(
                ws,
                Some(request_id),
                "invalid_model",
                &bounded_ws_message(&error),
            )?;
            return Ok(());
        }
    };
    if let Err(error) = model.validate() {
        send_ws_error(
            ws,
            Some(request_id),
            "invalid_model",
            &bounded_ws_message(&error),
        )?;
        return Ok(());
    }
    let revision = publish_ws_model(state, model, WsEventSource::Websocket)?;
    send_ws_message(
        ws,
        &WsServerMessage::Ack {
            v: WS_VERSION,
            request_id,
            revision,
        },
    )?;
    Ok(())
}

fn handle_ws_update_metric(
    ws: &mut EspHttpWsConnection,
    state: &SharedState,
    request_id: &str,
    index: u8,
    patch: WsMetricPatch,
) -> Result<()> {
    if !valid_ws_request_id(request_id) {
        send_ws_error(
            ws,
            None,
            "invalid_request_id",
            "request_id must be 1-64 ASCII letters, digits, underscores, or hyphens",
        )?;
        return Ok(());
    }
    if patch.is_empty() {
        send_ws_error(
            ws,
            Some(request_id),
            "invalid_metric_patch",
            "at least one metric field is required",
        )?;
        return Ok(());
    }
    if patch.tone.is_some_and(|tone| tone > 15) {
        send_ws_error(
            ws,
            Some(request_id),
            "invalid_metric_patch",
            "tone must be 0-15",
        )?;
        return Ok(());
    }

    // Clone, patch, and validate outside the shared lock. The compare-and-swap
    // retry preserves atomic latest-wins semantics against HTTP/local writers.
    let mut attempts = 0_u8;
    let revision = loop {
        attempts = attempts.saturating_add(1);
        let (mut model, expected_revision) = {
            let guard = state
                .lock()
                .map_err(|_| anyhow!("dashboard state poisoned"))?;
            (guard.model.clone(), guard.revision)
        };
        let Some(metric) = model.metrics.get_mut(usize::from(index)) else {
            send_ws_error(
                ws,
                Some(request_id),
                "metric_not_found",
                "metric index is outside the current model",
            )?;
            return Ok(());
        };
        if let Some(label) = &patch.label {
            metric.label.clone_from(label);
        }
        if let Some(value) = &patch.value {
            metric.value.clone_from(value);
        }
        if let Some(detail) = &patch.detail {
            metric.detail.clone_from(detail);
        }
        if let Some(tone) = patch.tone {
            metric.tone = tone;
        }
        if let Err(error) = model.validate() {
            send_ws_error(
                ws,
                Some(request_id),
                "invalid_metric_patch",
                &bounded_ws_message(&error),
            )?;
            return Ok(());
        }
        let mut guard = state
            .lock()
            .map_err(|_| anyhow!("dashboard state poisoned"))?;
        if guard.revision != expected_revision {
            if attempts < 4 {
                continue;
            }
            send_ws_error(
                ws,
                Some(request_id),
                "revision_conflict",
                "dashboard changed while applying metric patch; retry request",
            )?;
            return Ok(());
        }
        guard.model = model;
        guard.pending_frame = None;
        guard.revision = guard.revision.wrapping_add(1);
        guard.display.last_error = None;
        break guard.revision;
    };
    publish_ws_event(WsEvent::Render {
        phase: WsRenderPhase::Accepted,
        revision,
    });
    send_ws_message(
        ws,
        &WsServerMessage::Ack {
            v: WS_VERSION,
            request_id,
            revision,
        },
    )?;
    Ok(())
}

fn publish_ws_model(
    state: &SharedState,
    model: DashboardModel,
    source: WsEventSource,
) -> Result<u64> {
    let mut guard = state
        .lock()
        .map_err(|_| anyhow!("dashboard state poisoned"))?;
    let previous_page = guard.model.page;
    let modal_was_open = guard.model.active_modal.is_some();
    guard.model = model;
    guard.pending_frame = None;
    guard.revision = guard.revision.wrapping_add(1);
    guard.display.last_error = None;
    let page = guard.model.page;
    let revision = guard.revision;
    drop(guard);
    if page != previous_page {
        publish_ws_event(WsEvent::Page {
            page,
            previous_page: Some(previous_page),
            source,
        });
    }
    if modal_was_open {
        publish_ws_event(WsEvent::Modal {
            open: false,
            source,
            metric_index: None,
            widget_index: None,
        });
    }
    publish_ws_event(WsEvent::Render {
        phase: WsRenderPhase::Accepted,
        revision,
    });
    Ok(revision)
}

fn send_ws_error(
    ws: &mut EspHttpWsConnection,
    request_id: Option<&str>,
    code: &str,
    message: &str,
) -> Result<()> {
    send_ws_message(
        ws,
        &WsServerMessage::Error {
            v: WS_VERSION,
            request_id,
            code,
            message: message.chars().take(WS_ERROR_MESSAGE_MAX_CHARS).collect(),
        },
    )
}

fn send_ws_message(ws: &mut EspHttpWsConnection, message: &WsServerMessage<'_>) -> Result<()> {
    let encoded = serde_json::to_vec(message)?;
    if encoded.len() > WS_MAX_MESSAGE_BYTES {
        return Err(anyhow!("outbound WebSocket message exceeded fixed bound"));
    }
    ws.send(FrameType::Text(false), &encoded)?;
    Ok(())
}

fn bounded_ws_message(value: &impl core::fmt::Display) -> String {
    value
        .to_string()
        .chars()
        .take(WS_ERROR_MESSAGE_MAX_CHARS)
        .collect()
}

fn remove_ws_client(clients: &WsClients, session: i32, generation: u32) {
    if let Ok(mut guard) = clients.lock() {
        guard.retain(|client| client.session != session || client.generation != generation);
    }
}

struct PendingWsSend {
    session: i32,
    generation: u32,
    sender: EspHttpWsDetachedSender,
    frame_type: FrameType,
    encoded: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckedShutdownOutcome {
    Shutdown,
    StaleGeneration,
    Failed(c_int),
}

fn direct_checked_websocket_shutdown(
    server: HttpServerHandle,
    socket: c_int,
    generation: u32,
) -> CheckedShutdownOutcome {
    let Some(admissions) = HEADER_ADMISSIONS.get() else {
        return CheckedShutdownOutcome::Failed(esp_idf_svc::sys::ESP_ERR_INVALID_STATE);
    };
    // The esp-idf-svc close hook takes this same mutex before close(fd). Holding
    // it across the generation proof and shutdown prevents descriptor reuse
    // between the check and the native operation. Unlike queued HTTPD work,
    // shutdown can interrupt an HTTPD task blocked in the frame recv override.
    let _guard = admissions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tracked = HTTP_RECEIVE_DEADLINES.get().and_then(|deadlines| {
        deadlines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&socket)
            .copied()
    });
    if !checked_shutdown_eligible(
        generation,
        current_session_generation(server, socket),
        tracked.as_ref(),
    ) {
        return CheckedShutdownOutcome::StaleGeneration;
    }
    let result =
        unsafe { esp_idf_svc::sys::lwip_shutdown(socket, esp_idf_svc::sys::SHUT_RDWR as c_int) };
    if result == 0 {
        CheckedShutdownOutcome::Shutdown
    } else {
        CheckedShutdownOutcome::Failed(result)
    }
}

fn session_generation_matches(expected: u32, current: Option<u32>) -> bool {
    expected != 0 && current == Some(expected)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WsLifecycleAction {
    Keep,
    Ping,
    Close,
}

fn ws_lifecycle_action(
    subscribed: bool,
    subscribe_deadline: Instant,
    next_ping: Instant,
    now: Instant,
) -> WsLifecycleAction {
    if !subscribed && now >= subscribe_deadline {
        return WsLifecycleAction::Close;
    }
    if now >= next_ping {
        return WsLifecycleAction::Ping;
    }
    WsLifecycleAction::Keep
}

fn run_ws_broadcaster(
    receiver: Receiver<WsEvent>,
    state: SharedState,
    clients: WsClients,
    server: HttpServerHandle,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::Acquire) {
        let event = match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(event) => Some(event),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        };
        if stop.load(Ordering::Acquire) {
            return;
        }
        let now = Instant::now();
        let status = match snapshot_status(&state) {
            Ok(status) => status,
            Err(error) => {
                log::warn!("DASHBOARD_WS_STATUS_FAILED error={error:#}");
                continue;
            }
        };
        let mut pending = Vec::new();
        let mut expired = Vec::new();
        {
            let Ok(mut guard) = clients.lock() else {
                log::error!("DASHBOARD_WS_CLIENT_STATE_POISONED");
                return;
            };
            for client in &mut *guard {
                match ws_lifecycle_action(
                    !client.events.is_empty(),
                    client.subscribe_deadline,
                    client.next_ping,
                    now,
                ) {
                    WsLifecycleAction::Close => {
                        expired.push((client.session, client.generation));
                        continue;
                    }
                    WsLifecycleAction::Ping => {
                        // The pinned esp-idf-svc wrapper does not surface PONG
                        // control frames, so userspace cannot maintain a sound
                        // pong timer. Periodic sends still surface dead sockets;
                        // failures and HTTPD close callbacks remove the
                        // generation without holding the dashboard or client
                        // lock across I/O.
                        client.next_ping = now + WS_PING_INTERVAL;
                        pending.push(PendingWsSend {
                            session: client.session,
                            generation: client.generation,
                            sender: client.sender.clone(),
                            frame_type: FrameType::Ping,
                            encoded: Vec::new(),
                        });
                    }
                    WsLifecycleAction::Keep => {}
                }
                let due_status =
                    client.events.contains(&WsEventKind::Status) && now >= client.next_status;
                let selected_event = event
                    .as_ref()
                    .filter(|event| client.events.contains(&event.kind()));
                if selected_event.is_none() && !due_status {
                    continue;
                }
                if let Some(event) = selected_event {
                    let sequence = client.next_sequence;
                    client.next_sequence = client.next_sequence.wrapping_add(1);
                    let message = ws_event_message(event, sequence, status.clone());
                    if let Ok(encoded) = serde_json::to_vec(&message)
                        && encoded.len() <= WS_MAX_MESSAGE_BYTES
                    {
                        pending.push(PendingWsSend {
                            session: client.session,
                            generation: client.generation,
                            sender: client.sender.clone(),
                            frame_type: FrameType::Text(false),
                            encoded,
                        });
                    } else {
                        WS_DROPPED_EVENTS.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if due_status {
                    let sequence = client.next_sequence;
                    client.next_sequence = client.next_sequence.wrapping_add(1);
                    client.next_status = now + client.status_interval;
                    let message = WsServerMessage::Status {
                        v: WS_VERSION,
                        seq: sequence,
                        status: status.clone(),
                    };
                    if let Ok(encoded) = serde_json::to_vec(&message)
                        && encoded.len() <= WS_MAX_MESSAGE_BYTES
                    {
                        pending.push(PendingWsSend {
                            session: client.session,
                            generation: client.generation,
                            sender: client.sender.clone(),
                            frame_type: FrameType::Text(false),
                            encoded,
                        });
                    } else {
                        WS_DROPPED_EVENTS.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            guard.retain(|client| {
                !expired.iter().any(|(session, generation)| {
                    *session == client.session && *generation == client.generation
                })
            });
        }

        // Expired subscriptions are force-stopped before any detached send.
        // In particular, never queue a best-effort Close frame in front of the
        // shutdown: a client dripping a frame may have the HTTPD task blocked,
        // and detached sends synchronously wait for queued HTTPD work.
        for (session, generation) in expired {
            if stop.load(Ordering::Acquire) {
                return;
            }
            if let CheckedShutdownOutcome::Failed(result) =
                direct_checked_websocket_shutdown(server, session, generation)
            {
                log::warn!("DASHBOARD_WS_CLOSE_FAILED session={session} error={result}");
            }
        }

        // Never hold the session-map or dashboard-state lock across this call:
        // detached send synchronously queues work to the HTTPD task.
        for mut send in pending {
            if stop.load(Ordering::Acquire) {
                return;
            }
            if send.sender.send(send.frame_type, &send.encoded).is_err() {
                WS_DROPPED_EVENTS.fetch_add(1, Ordering::Relaxed);
                remove_ws_client(&clients, send.session, send.generation);
            }
        }

        // Drain a bounded burst without another 100 ms wait. This keeps touch
        // move events prompt while preserving backpressure at the producer.
        for _ in 0..7 {
            if stop.load(Ordering::Acquire) {
                return;
            }
            match receiver.try_recv() {
                Ok(extra) => {
                    // Feed it through the same loop without recursive sends by
                    // placing it back only when room is available is impossible
                    // with Receiver, so handle on the next iteration using a
                    // local one-item queue.
                    broadcast_one_event(&extra, &state, &clients, stop);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }
    }
}

fn broadcast_one_event(
    event: &WsEvent,
    state: &SharedState,
    clients: &WsClients,
    stop: &AtomicBool,
) {
    if stop.load(Ordering::Acquire) {
        return;
    }
    let Ok(status) = snapshot_status(state) else {
        WS_DROPPED_EVENTS.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let mut pending = Vec::new();
    {
        let Ok(mut guard) = clients.lock() else {
            return;
        };
        for client in &mut *guard {
            if !client.events.contains(&event.kind()) {
                continue;
            }
            let seq = client.next_sequence;
            client.next_sequence = client.next_sequence.wrapping_add(1);
            let Ok(encoded) = serde_json::to_vec(&ws_event_message(event, seq, status.clone()))
            else {
                continue;
            };
            if encoded.len() > WS_MAX_MESSAGE_BYTES {
                WS_DROPPED_EVENTS.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            pending.push(PendingWsSend {
                session: client.session,
                generation: client.generation,
                sender: client.sender.clone(),
                frame_type: FrameType::Text(false),
                encoded,
            });
        }
    }
    for mut send in pending {
        if stop.load(Ordering::Acquire) {
            return;
        }
        if send.sender.send(send.frame_type, &send.encoded).is_err() {
            WS_DROPPED_EVENTS.fetch_add(1, Ordering::Relaxed);
            remove_ws_client(clients, send.session, send.generation);
        }
    }
}

fn ws_event_message(
    event: &WsEvent,
    seq: u64,
    status: DashboardStatus,
) -> WsServerMessage<'static> {
    match *event {
        WsEvent::Touch { phase, x, y } => WsServerMessage::Touch {
            v: WS_VERSION,
            seq,
            phase,
            x,
            y,
        },
        WsEvent::Button { index, pressed } => WsServerMessage::Button {
            v: WS_VERSION,
            seq,
            index,
            pressed,
        },
        WsEvent::Page {
            page,
            previous_page,
            source,
        } => WsServerMessage::Page {
            v: WS_VERSION,
            seq,
            page,
            previous_page,
            source,
        },
        WsEvent::Modal {
            open,
            source,
            metric_index,
            widget_index,
        } => WsServerMessage::Modal {
            v: WS_VERSION,
            seq,
            open,
            source,
            metric_index,
            widget_index,
        },
        WsEvent::Render { phase, revision } => WsServerMessage::Render {
            v: WS_VERSION,
            seq,
            phase,
            revision,
            status,
        },
    }
}

fn compiled_station_credentials() -> Option<StationCredentials> {
    match (STATION_SSID, STATION_PASSWORD) {
        (Some(ssid), Some(password)) if !ssid.is_empty() && !password.is_empty() => {
            Some(StationCredentials { ssid, password })
        }
        (None, None) => {
            log::info!("STATION_WIFI_DISABLED reason=credentials-not-built-in");
            None
        }
        _ => {
            // Never reveal which secret field, its contents, or its length.
            log::warn!("STATION_WIFI_DISABLED reason=incomplete-build-credentials");
            None
        }
    }
}

fn start_station(
    wifi: &mut BlockingWifi<EspWifi<'static>>,
    credentials: &StationCredentials,
) -> Result<ActiveNetwork> {
    let configuration = wifi::Configuration::Client(ClientConfiguration {
        ssid: credentials
            .ssid
            .try_into()
            .context("station SSID must be at most 32 bytes")?,
        auth_method: AuthMethod::WPA2WPA3Personal,
        password: credentials
            .password
            .try_into()
            .context("station password must be at most 64 bytes")?,
        ..Default::default()
    });
    wifi.set_configuration(&configuration)?;
    wifi.start()?;
    log::info!("STATION_WIFI_CONNECTING");
    wifi.connect()?;
    wifi.wait_netif_up()?;
    let ip = wifi.wifi().sta_netif().get_ip_info()?.ip;
    Ok(ActiveNetwork::Station {
        ssid: credentials.ssid.to_owned(),
        ip,
    })
}

fn start_access_point(
    wifi: &mut BlockingWifi<EspWifi<'static>>,
    ssid: &str,
    password: &str,
) -> Result<ActiveNetwork> {
    let configuration = wifi::Configuration::AccessPoint(AccessPointConfiguration {
        ssid: ssid.try_into().context("dashboard SSID is too long")?,
        ssid_hidden: false,
        auth_method: AuthMethod::WPA2Personal,
        password: password
            .try_into()
            .context("dashboard password must be 8-64 bytes")?,
        channel: 6,
        max_connections: 4,
        ..Default::default()
    });
    wifi.set_configuration(&configuration)?;
    wifi.start()?;
    wifi.wait_netif_up()?;
    let ip = wifi.wifi().ap_netif().get_ip_info()?.ip;
    Ok(ActiveNetwork::AccessPoint {
        ssid: ssid.to_owned(),
        ip,
    })
}

fn stop_for_reconfiguration(wifi: &mut BlockingWifi<EspWifi<'static>>) -> Result<()> {
    if wifi.is_started().unwrap_or(false) {
        wifi.stop().context("could not stop failed station mode")?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(dead_code)]
mod tests {
    use core::{convert::Infallible, net::Ipv4Addr};

    use embedded_svc::io::ErrorType;

    use super::*;

    const TOKEN: &str = "23456789ABCD";

    struct ChunkReader<'a> {
        bytes: &'a [u8],
        offset: usize,
        max_chunk: usize,
    }

    impl ErrorType for ChunkReader<'_> {
        type Error = Infallible;
    }

    impl Read for ChunkReader<'_> {
        fn read(&mut self, output: &mut [u8]) -> core::result::Result<usize, Self::Error> {
            let remaining = &self.bytes[self.offset..];
            let count = output.len().min(self.max_chunk).min(remaining.len());
            output[..count].copy_from_slice(&remaining[..count]);
            self.offset += count;
            Ok(count)
        }
    }

    fn security() -> ApiSecurity {
        ApiSecurity::new(TOKEN, Ipv4Addr::new(192, 168, 4, 1))
    }

    #[test]
    fn setup_token_is_fixed_size_and_compared_without_prefix_matches() {
        assert_eq!(SETUP_TOKEN_BYTES, 12);
        assert_eq!(AUTHORIZATION_BYTES, 19);
        assert!(valid_setup_token(TOKEN));
        assert!(!valid_setup_token("23456789ABC"));
        assert!(!valid_setup_token("23456789ABCDE"));
        assert!(!valid_setup_token("23456789ABCI"));
        assert!(!valid_setup_token("23456789abcd"));

        assert!(constant_time_token_eq(TOKEN, TOKEN));
        assert!(!constant_time_token_eq(TOKEN, "23456789ABCE"));
        assert!(!constant_time_token_eq(TOKEN, "23456789ABC"));
        assert!(!constant_time_token_eq(TOKEN, &"A".repeat(2_048)));
    }

    #[test]
    fn api_auth_requires_exact_bearer_credential() {
        let security = security();
        assert_eq!(
            security.validate_api(Some("192.168.4.1"), None, Some("Bearer 23456789ABCD")),
            Ok(())
        );
        assert_eq!(
            security.validate_api(Some("192.168.4.1"), None, None),
            Err(RequestSecurityError::Unauthorized)
        );
        assert_eq!(
            security.validate_api(Some("192.168.4.1"), None, Some("bearer 23456789ABCD")),
            Err(RequestSecurityError::Unauthorized)
        );
        let oversized = format!("Bearer {}", "A".repeat(2_048));
        assert_eq!(
            security.validate_api(Some("192.168.4.1"), None, Some(&oversized)),
            Err(RequestSecurityError::Unauthorized)
        );
    }

    #[test]
    fn host_and_browser_origin_must_be_the_same_allowed_target() {
        let security = security();
        assert_eq!(
            security.validate_target(Some("192.168.4.1:80"), Some("http://192.168.4.1:80")),
            Ok(())
        );
        assert_eq!(
            security.validate_target(Some("E1003-DASHBOARD"), Some("http://e1003-dashboard")),
            Ok(())
        );
        // CLI clients remain supported by omitting Origin.
        assert_eq!(security.validate_target(Some("192.168.4.1"), None), Ok(()));
        assert_eq!(
            security.validate_target(Some("attacker.example"), None),
            Err(RequestSecurityError::InvalidHost)
        );
        assert_eq!(
            security.validate_target(Some("192.168.4.1"), Some("http://attacker.example")),
            Err(RequestSecurityError::InvalidOrigin)
        );
        assert_eq!(
            security.validate_target(Some("192.168.4.1"), Some("http://e1003-dashboard")),
            Err(RequestSecurityError::InvalidOrigin)
        );
        assert_eq!(
            security.validate_target(Some("192.168.4.1"), Some("https://192.168.4.1")),
            Err(RequestSecurityError::InvalidOrigin)
        );
        assert_eq!(
            security.validate_target(Some("192.168.4.1.attacker.example"), None),
            Err(RequestSecurityError::InvalidHost)
        );
    }

    #[test]
    fn unexpected_get_body_metadata_is_terminal() {
        assert!(!body_metadata_requires_rejection(None, false, false));
        assert!(!body_metadata_requires_rejection(Some("0"), false, false));
        assert!(body_metadata_requires_rejection(Some("1"), false, false));
        assert!(body_metadata_requires_rejection(
            Some("not-a-length"),
            false,
            false
        ));
        assert!(body_metadata_requires_rejection(None, true, false));
        assert!(body_metadata_requires_rejection(None, false, true));
        assert_eq!(CONNECTION_CLOSE_HEADER, ("connection", "close"));
    }

    #[test]
    fn root_response_denies_framing_and_caching() {
        assert!(
            ROOT_RESPONSE_HEADERS.contains(&("content-security-policy", "frame-ancestors 'none'"))
        );
        assert!(ROOT_RESPONSE_HEADERS.contains(&("x-frame-options", "DENY")));
        assert!(ROOT_RESPONSE_HEADERS.contains(&("x-content-type-options", "nosniff")));
        assert!(ROOT_RESPONSE_HEADERS.contains(&("cache-control", "no-store")));
    }

    #[test]
    fn http_metadata_build_limits_remain_bounded() {
        let defaults = include_str!("../sdkconfig.defaults");
        assert!(defaults.contains("CONFIG_HTTPD_MAX_REQ_HDR_LEN=1024"));
        assert!(defaults.contains("CONFIG_HTTPD_MAX_URI_LEN=96"));
    }

    #[test]
    fn bounded_body_reader_handles_chunks_eof_and_aggregate_deadline() {
        let mut complete_reader = ChunkReader {
            bytes: b"abcdef",
            offset: 0,
            max_chunk: 2,
        };
        let mut complete = [0_u8; 6];
        assert_eq!(
            read_body_with_clock(
                &mut complete_reader,
                &mut complete,
                3,
                Duration::from_secs(15),
                || Duration::ZERO,
            ),
            Ok(BodyReadOutcome::Complete)
        );
        assert_eq!(&complete, b"abcdef");

        let mut short_reader = ChunkReader {
            bytes: b"ab",
            offset: 0,
            max_chunk: 2,
        };
        let mut short = [0_u8; 4];
        assert_eq!(
            read_body_with_clock(
                &mut short_reader,
                &mut short,
                2,
                Duration::from_secs(15),
                || Duration::ZERO,
            ),
            Ok(BodyReadOutcome::EndedEarly)
        );

        let mut slow_reader = ChunkReader {
            bytes: b"abcdef",
            offset: 0,
            max_chunk: 1,
        };
        let mut slow = [0_u8; 6];
        let mut checks = 0_u8;
        assert_eq!(
            read_body_with_clock(
                &mut slow_reader,
                &mut slow,
                1,
                Duration::from_secs(15),
                || {
                    checks += 1;
                    if checks >= 4 {
                        Duration::from_secs(15)
                    } else {
                        Duration::ZERO
                    }
                },
            ),
            Ok(BodyReadOutcome::DeadlineExceeded)
        );
        assert_eq!(&slow[..2], b"ab");

        let mut late_final_reader = ChunkReader {
            bytes: b"z",
            offset: 0,
            max_chunk: 1,
        };
        let mut late_final = [0_u8; 1];
        let mut checks = 0_u8;
        assert_eq!(
            read_body_with_clock(
                &mut late_final_reader,
                &mut late_final,
                1,
                Duration::from_secs(15),
                || {
                    checks += 1;
                    if checks == 1 {
                        Duration::ZERO
                    } else {
                        Duration::from_secs(15)
                    }
                },
            ),
            Ok(BodyReadOutcome::DeadlineExceeded)
        );
    }

    #[test]
    fn websocket_lifecycle_expires_unsubscribed_and_schedules_keepalives() {
        let now = Instant::now();
        let subscribe_deadline = now + WS_SUBSCRIBE_DEADLINE;
        let next_ping = now + WS_PING_INTERVAL;

        assert_eq!(
            ws_lifecycle_action(false, subscribe_deadline, next_ping, now),
            WsLifecycleAction::Keep
        );
        assert_eq!(
            ws_lifecycle_action(false, subscribe_deadline, next_ping, subscribe_deadline),
            WsLifecycleAction::Close
        );
        assert_eq!(
            ws_lifecycle_action(true, subscribe_deadline, next_ping, next_ping),
            WsLifecycleAction::Ping
        );
        assert_eq!(
            ws_lifecycle_action(
                true,
                subscribe_deadline,
                next_ping,
                next_ping + WS_PING_INTERVAL,
            ),
            WsLifecycleAction::Ping
        );
    }

    #[test]
    fn header_admission_has_one_absolute_deadline_and_is_generation_safe() {
        let started = Instant::now();
        let mut admission = PendingHeader::pending(vec![1, 2, 3], started);

        assert!(!admission.is_expired(started + HEADER_PARSE_DEADLINE / 2));
        assert!(admission.is_expired(started + HEADER_PARSE_DEADLINE));

        admission.complete = true;
        assert!(!admission.is_expired(started + HEADER_PARSE_DEADLINE * 2));

        let reused = started + Duration::from_secs(10);
        admission.observe_peer(vec![4, 5, 6], reused);
        assert!(!admission.complete);
        assert_eq!(admission.first_seen, reused);
        assert!(!admission.is_expired(reused + HEADER_PARSE_DEADLINE / 2));
        assert!(admission.is_expired(reused + HEADER_PARSE_DEADLINE));
    }

    #[test]
    fn close_cleanup_prevents_same_peer_descriptor_reuse_inheritance() {
        let admissions = HEADER_ADMISSIONS.get_or_init(|| Arc::new(Mutex::new(BTreeMap::new())));
        let deadlines =
            HTTP_RESPONSE_DEADLINES.get_or_init(|| Arc::new(Mutex::new(BTreeMap::new())));
        let socket = 37;
        let peer = vec![1, 2, 3];
        let started = Instant::now();

        let mut completed = PendingHeader::pending(peer.clone(), started);
        completed.complete = true;
        admissions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(socket, completed);
        deadlines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                socket,
                ResponseDeadline {
                    generation: 7,
                    deadline_us: 99,
                },
            );

        // This is invoked by esp-idf-svc's server close hook before close(fd),
        // so the replacement cannot exist until both entries are gone.
        forget_http_session(socket);
        assert!(
            !admissions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(&socket)
        );
        assert!(
            !deadlines
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(&socket)
        );

        let replacement = PendingHeader::pending(peer, started + Duration::from_secs(1));
        assert!(!replacement.complete);
    }

    #[test]
    fn expired_header_is_claimed_only_after_identity_is_reproven() {
        let started = Instant::now();
        let expired = started + HEADER_PARSE_DEADLINE;
        let mut admission = PendingHeader::pending(vec![1, 2, 3], started);

        // An unavailable or changed peer identity leaves the original absolute
        // deadline pending so the next watchdog inventory retries it.
        assert!(!admission.claim_expired(&[], expired));
        assert!(!admission.claim_expired(&[4, 5, 6], expired));
        assert!(!admission.complete);
        assert!(admission.is_expired(expired));

        assert!(admission.claim_expired(&[1, 2, 3], expired));
        assert!(admission.complete);
        assert!(!admission.claim_expired(&[1, 2, 3], expired));

        admission.record_shutdown_result(-1);
        assert!(!admission.complete);
        assert!(admission.claim_expired(&[1, 2, 3], expired));
        admission.record_shutdown_result(0);
        assert!(admission.complete);
    }

    #[test]
    fn response_deadline_is_absolute_and_generation_bound() {
        let mut deadlines = BTreeMap::new();
        deadlines.insert(
            4,
            ResponseDeadline {
                generation: 11,
                deadline_us: 5_000_000,
            },
        );

        assert_eq!(
            response_deadline_for(&deadlines, 4, Some(11), 1_000_000),
            Some(Duration::from_secs(4))
        );
        // Intermittent progress does not refresh the fixed deadline.
        assert_eq!(
            response_deadline_for(&deadlines, 4, Some(11), 4_750_000),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            response_deadline_for(&deadlines, 4, Some(11), 5_000_000),
            None
        );
        assert_eq!(
            response_deadline_for(&deadlines, 4, Some(12), 1_000_000),
            None
        );
        assert_eq!(
            response_timeout_components(Duration::from_micros(999)),
            None
        );
        assert_eq!(
            response_timeout_components(Duration::from_millis(1)),
            Some((0, 1_000))
        );
    }

    #[test]
    fn receive_deadline_shrinks_is_generation_bound_and_fails_closed_sub_millisecond() {
        let mut http = ReceiveDeadline::http_body(11, 5_000_000);
        assert_eq!(
            http.prepare(Some(11), 1_000_000),
            Some((ReceiveKind::HttpBody, Duration::from_secs(4)))
        );
        assert_eq!(
            http.prepare(Some(11), 4_750_000),
            Some((ReceiveKind::HttpBody, Duration::from_millis(250)))
        );
        assert_eq!(http.prepare(Some(12), 1_000_000), None);
        assert_eq!(http.prepare(Some(11), 5_000_000), None);

        assert_eq!(
            receive_timeout_components(Duration::from_secs(30)),
            Some((5, 0))
        );
        assert_eq!(receive_timeout_components(Duration::from_micros(999)), None);
        assert_eq!(
            receive_timeout_components(Duration::from_millis(1)),
            Some((0, 1_000))
        );
    }

    #[test]
    fn websocket_frame_drip_cannot_reset_its_absolute_deadline() {
        let mut receive = ReceiveDeadline::websocket(21);
        assert_eq!(
            receive.prepare(Some(21), 1_000_000),
            Some((ReceiveKind::WebSocket, WS_FRAME_RECEIVE_DEADLINE))
        );
        assert!(receive.record(Some(21), 1_100_000, &[0x81]));
        assert_eq!(
            receive.prepare(Some(21), 5_500_000),
            Some((ReceiveKind::WebSocket, Duration::from_millis(500)))
        );
        // One byte of peer progress near expiry leaves the original deadline.
        assert!(receive.record(Some(21), 5_600_000, &[0xfe]));
        assert_eq!(receive.prepare(Some(21), 6_000_000), None);
        assert_eq!(receive.prepare(Some(22), 1_100_000), None);
    }

    #[test]
    fn websocket_pending_suffix_cannot_infer_an_attacker_chosen_frame_boundary() {
        let mut receive = ReceiveDeadline::websocket(31);
        assert!(receive.prepare(Some(31), 10_000).is_some());
        // A callback can start in the middle of upgrade-adjacent pending data.
        // Bytes resembling an entire zero-length frame must not reset the
        // original deadline before a complete IDF/Rust frame proves alignment.
        assert!(receive.record(Some(31), 20_000, &[0x81]));
        assert!(receive.record(Some(31), 30_000, &[0x80, 1, 2, 3, 4]));
        assert_eq!(
            receive.prepare(Some(31), 4_510_000),
            Some((ReceiveKind::WebSocket, Duration::from_millis(500)))
        );
        let ReceiveDeadlineMode::WebSocket(frame) = &mut receive.mode else {
            panic!("expected WebSocket receive state");
        };
        frame.complete_frame();

        let ReceiveDeadlineMode::WebSocket(frame) = receive.mode else {
            panic!("expected WebSocket receive state");
        };
        assert!(frame.synchronized);
        assert_eq!(frame.deadline_us, None);
    }

    #[test]
    fn synchronized_websocket_deadline_covers_header_mask_and_payload_then_resets() {
        let mut receive = ReceiveDeadline::websocket(32);
        let ReceiveDeadlineMode::WebSocket(frame) = &mut receive.mode else {
            panic!("expected WebSocket receive state");
        };
        // Simulate one wholly native, successfully consumed frame establishing
        // the exact boundary after HTTPD's pending buffer was exhausted.
        frame.saw_native_receive = true;
        frame.complete_frame();

        assert!(receive.prepare(Some(32), 10_000).is_some());
        assert!(receive.record(Some(32), 20_000, &[0x81]));
        assert!(receive.record(Some(32), 30_000, &[0x83, 1, 2]));
        assert!(receive.record(Some(32), 40_000, &[3, 4, b'a']));
        assert!(receive.record(Some(32), 50_000, b"bc"));

        let ReceiveDeadlineMode::WebSocket(frame) = receive.mode else {
            panic!("expected WebSocket receive state");
        };
        assert_eq!(
            frame,
            WsFrameReceive {
                synchronized: true,
                ..WsFrameReceive::initial()
            }
        );
        // The next frame starts a fresh deadline only after the prior complete
        // masked frame was fully consumed.
        assert_eq!(
            receive.prepare(Some(32), 1_000_000),
            Some((ReceiveKind::WebSocket, WS_FRAME_RECEIVE_DEADLINE))
        );
    }

    #[test]
    fn direct_ws_shutdown_requires_the_original_generation() {
        assert!(session_generation_matches(21, Some(21)));
        assert!(!session_generation_matches(21, Some(22)));
        assert!(!session_generation_matches(21, None));
        assert!(!session_generation_matches(0, Some(0)));

        let websocket = ReceiveDeadline::websocket(21);
        let replacement = ReceiveDeadline::websocket(22);
        let body = ReceiveDeadline::http_body(21, 99);
        assert!(checked_shutdown_eligible(21, Some(21), Some(&websocket)));
        assert!(!checked_shutdown_eligible(21, Some(22), Some(&websocket)));
        assert!(!checked_shutdown_eligible(21, Some(21), Some(&replacement)));
        assert!(!checked_shutdown_eligible(21, Some(21), Some(&body)));
        assert!(!checked_shutdown_eligible(21, Some(21), None));
    }
}

//! HTTP client for the native Rust E1003 dashboard firmware.
//!
//! This protocol is deliberately separate from the OpenDisplay TCP protocol.
//! It can replace the bounded dashboard model or send one complete,
//! uncompressed packed Gray4 framebuffer over trusted-LAN HTTP.

use std::{fmt, io, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep, timeout},
};

use crate::{image::E1003_FRAME_BYTES, protocol::escape_terminal_text};

pub const DASHBOARD_MODEL_PATH: &str = "/api/dashboard";
pub const DASHBOARD_FRAME_PATH: &str = "/api/frame";
pub const DASHBOARD_STATUS_PATH: &str = "/api/status";
pub const DASHBOARD_WS_TOKEN_PATH: &str = "/api/ws-token";
pub const DASHBOARD_FRAME_MEDIA_TYPE: &str = "application/vnd.e1003.gray4";
pub const MAX_DASHBOARD_MODEL_BYTES: usize = 16 * 1024;
pub const MAX_DASHBOARD_TOKEN_BYTES: usize = 128;

const WRITE_CHUNK_BYTES: usize = 16 * 1024;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const STATUS_POLL_INTERVAL: Duration = Duration::from_millis(250);
const MAX_WS_TOKEN_RESPONSE_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardUploadReport {
    pub frame_bytes: usize,
    pub accepted_revision: u64,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashboardAccepted {
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DashboardDisplayMode {
    Model,
    Frame,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DashboardPage {
    #[default]
    Overview,
    Detail,
    Settings,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DashboardTouchStatus {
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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DashboardStatus {
    pub accepted_revision: u64,
    pub rendered_revision: u64,
    pub mode: DashboardDisplayMode,
    #[serde(default)]
    pub page: DashboardPage,
    #[serde(default)]
    pub modal_open: bool,
    pub refresh_in_progress: bool,
    pub refresh_count: u64,
    pub last_refresh_ms: Option<u64>,
    #[serde(default)]
    pub last_render_ms: Option<u64>,
    #[serde(default)]
    pub last_upload_ms: Option<u64>,
    #[serde(default)]
    pub last_waveform_ms: Option<u64>,
    #[serde(default)]
    pub last_standby_ms: Option<u64>,
    #[serde(default)]
    pub last_touch_resume_ms: Option<u64>,
    #[serde(default)]
    pub last_total_ms: Option<u64>,
    #[serde(default)]
    pub last_region: Option<DashboardRefreshRegion>,
    #[serde(default)]
    pub full_refresh_count: u64,
    #[serde(default)]
    pub partial_refresh_count: u64,
    #[serde(default)]
    pub no_op_count: u64,
    #[serde(default)]
    pub coalesced_count: u64,
    #[serde(default)]
    pub ws_dropped_event_count: u64,
    pub last_error: Option<String>,
    pub touch: DashboardTouchStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct DashboardRefreshRegion {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub full: bool,
}

pub enum DashboardUploadError {
    InvalidFrameLength { expected: usize, actual: usize },
    InvalidModelLength { maximum: usize, actual: usize },
    InvalidHost,
    InvalidToken,
    InvalidTimeout,
    Io(io::Error),
    Json(serde_json::Error),
    Timeout(Duration),
    ResponseTooLarge,
    InvalidResponse(&'static str),
    Rejected { status: u16, body: String },
    RenderFailed { revision: u64, message: String },
}

impl fmt::Debug for DashboardUploadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl fmt::Display for DashboardUploadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFrameLength { expected, actual } => write!(
                formatter,
                "native E1003 frame must be exactly {expected} bytes, got {actual}"
            ),
            Self::InvalidModelLength { maximum, actual } => write!(
                formatter,
                "dashboard JSON must be 1-{maximum} bytes, got {actual}"
            ),
            Self::InvalidHost => {
                formatter.write_str("dashboard host is empty or contains an invalid HTTP character")
            }
            Self::InvalidToken => formatter
                .write_str("dashboard setup token must be 1-128 bytes of bearer-token characters"),
            Self::InvalidTimeout => {
                formatter.write_str("dashboard operation timeout must be greater than zero")
            }
            Self::Io(error) => write!(formatter, "dashboard HTTP I/O failed: {error}"),
            Self::Json(error) => write!(formatter, "dashboard returned invalid JSON: {error}"),
            Self::Timeout(duration) => {
                write!(
                    formatter,
                    "dashboard operation timed out after {duration:?}"
                )
            }
            Self::ResponseTooLarge => {
                formatter.write_str("dashboard HTTP response exceeded 65536 bytes")
            }
            Self::InvalidResponse(reason) => {
                write!(formatter, "invalid dashboard HTTP response: {reason}")
            }
            Self::Rejected { status, body } if body.is_empty() => {
                write!(
                    formatter,
                    "dashboard rejected the request with HTTP {status}"
                )
            }
            Self::Rejected { status, body } => write!(
                formatter,
                "dashboard rejected the request with HTTP {status}: {}",
                escape_terminal_text(body)
            ),
            Self::RenderFailed { revision, message } => {
                write!(
                    formatter,
                    "dashboard failed to render revision {revision}: {}",
                    escape_terminal_text(message)
                )
            }
        }
    }
}

impl std::error::Error for DashboardUploadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for DashboardUploadError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for DashboardUploadError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

/// Upload one exact native Gray4 framebuffer to the Rust dashboard firmware.
///
/// The timeout covers connect, bounded-chunk request transmission, and the
/// complete HTTP response. The returned revision was accepted by the device;
/// call [`wait_dashboard_revision`] when panel completion matters.
pub async fn upload_dashboard_frame(
    host: &str,
    port: u16,
    frame: &[u8],
    operation_timeout: Duration,
    progress: Option<&mut dyn FnMut(usize, usize)>,
) -> Result<DashboardUploadReport, DashboardUploadError> {
    upload_dashboard_frame_inner(host, port, None, frame, operation_timeout, progress).await
}

/// Upload one exact native Gray4 framebuffer using setup-token authentication.
pub async fn upload_dashboard_frame_with_token(
    host: &str,
    port: u16,
    token: &str,
    frame: &[u8],
    operation_timeout: Duration,
    progress: Option<&mut dyn FnMut(usize, usize)>,
) -> Result<DashboardUploadReport, DashboardUploadError> {
    upload_dashboard_frame_inner(host, port, Some(token), frame, operation_timeout, progress).await
}

async fn upload_dashboard_frame_inner(
    host: &str,
    port: u16,
    token: Option<&str>,
    frame: &[u8],
    operation_timeout: Duration,
    progress: Option<&mut dyn FnMut(usize, usize)>,
) -> Result<DashboardUploadReport, DashboardUploadError> {
    if frame.len() != E1003_FRAME_BYTES {
        return Err(DashboardUploadError::InvalidFrameLength {
            expected: E1003_FRAME_BYTES,
            actual: frame.len(),
        });
    }
    validate_target(host, operation_timeout)?;
    validate_optional_token(token)?;

    let started = Instant::now();
    let response = run_with_timeout(
        operation_timeout,
        request_inner(
            host,
            port,
            "PUT",
            DASHBOARD_FRAME_PATH,
            Some(DASHBOARD_FRAME_MEDIA_TYPE),
            token,
            frame,
            progress,
        ),
    )
    .await?;
    let accepted = parse_accepted(response)?;
    Ok(DashboardUploadReport {
        frame_bytes: frame.len(),
        accepted_revision: accepted.revision,
        elapsed_ms: started.elapsed().as_millis(),
    })
}

/// Upload one complete, device-validated dashboard JSON document.
///
/// The host deliberately does not depend on `e1003-ui` or reinterpret the
/// schema. It enforces the transport bound and leaves schema validation to the
/// same firmware endpoint used by the browser editor.
pub async fn upload_dashboard_model(
    host: &str,
    port: u16,
    json: &[u8],
    operation_timeout: Duration,
) -> Result<DashboardAccepted, DashboardUploadError> {
    upload_dashboard_model_inner(host, port, None, json, operation_timeout).await
}

/// Upload one dashboard JSON document using setup-token authentication.
pub async fn upload_dashboard_model_with_token(
    host: &str,
    port: u16,
    token: &str,
    json: &[u8],
    operation_timeout: Duration,
) -> Result<DashboardAccepted, DashboardUploadError> {
    upload_dashboard_model_inner(host, port, Some(token), json, operation_timeout).await
}

async fn upload_dashboard_model_inner(
    host: &str,
    port: u16,
    token: Option<&str>,
    json: &[u8],
    operation_timeout: Duration,
) -> Result<DashboardAccepted, DashboardUploadError> {
    if json.is_empty() || json.len() > MAX_DASHBOARD_MODEL_BYTES {
        return Err(DashboardUploadError::InvalidModelLength {
            maximum: MAX_DASHBOARD_MODEL_BYTES,
            actual: json.len(),
        });
    }
    validate_target(host, operation_timeout)?;
    validate_optional_token(token)?;
    let response = run_with_timeout(
        operation_timeout,
        request_inner(
            host,
            port,
            "PUT",
            DASHBOARD_MODEL_PATH,
            Some("application/json"),
            token,
            json,
            None,
        ),
    )
    .await?;
    parse_accepted(response)
}

/// Read the device's accepted/rendered revision and touch telemetry.
pub async fn dashboard_status(
    host: &str,
    port: u16,
    operation_timeout: Duration,
) -> Result<DashboardStatus, DashboardUploadError> {
    dashboard_status_inner(host, port, None, operation_timeout).await
}

/// Read dashboard status using setup-token authentication.
pub async fn dashboard_status_with_token(
    host: &str,
    port: u16,
    token: &str,
    operation_timeout: Duration,
) -> Result<DashboardStatus, DashboardUploadError> {
    dashboard_status_inner(host, port, Some(token), operation_timeout).await
}

async fn dashboard_status_inner(
    host: &str,
    port: u16,
    token: Option<&str>,
    operation_timeout: Duration,
) -> Result<DashboardStatus, DashboardUploadError> {
    validate_target(host, operation_timeout)?;
    validate_optional_token(token)?;
    let response = run_with_timeout(
        operation_timeout,
        request_inner(
            host,
            port,
            "GET",
            DASHBOARD_STATUS_PATH,
            None,
            token,
            &[],
            None,
        ),
    )
    .await?;
    require_status(response.status, 200, &response.body)?;
    Ok(serde_json::from_slice(&response.body)?)
}

/// Fetch the volatile per-boot WebSocket path capability.
///
/// This value is intentionally opaque and does not implement `Debug` or
/// `Display`: callers should pass it directly to the WebSocket handshake and
/// fetch a fresh value after a reconnect or device reboot.
pub(crate) async fn dashboard_ws_capability(
    host: &str,
    port: u16,
    token: Option<&str>,
    operation_timeout: Duration,
) -> Result<DashboardWsCapability, DashboardUploadError> {
    validate_target(host, operation_timeout)?;
    validate_optional_token(token)?;
    let response = run_with_timeout(
        operation_timeout,
        request_inner(
            host,
            port,
            "GET",
            DASHBOARD_WS_TOKEN_PATH,
            None,
            token,
            &[],
            None,
        ),
    )
    .await?;
    require_status(response.status, 200, &response.body)?;
    if response.body.len() > MAX_WS_TOKEN_RESPONSE_BYTES {
        return Err(DashboardUploadError::InvalidResponse(
            "WebSocket token response is too large",
        ));
    }
    let token: WsTokenResponse = serde_json::from_slice(&response.body)?;
    if token.v != 1 || token.protocol != "e1003-dashboard.v1" || !valid_ws_path(&token.path) {
        return Err(DashboardUploadError::InvalidResponse(
            "WebSocket token response has an invalid capability",
        ));
    }
    Ok(DashboardWsCapability {
        path: token.path,
        protocol: token.protocol,
    })
}

pub(crate) struct DashboardWsCapability {
    path: String,
    protocol: String,
}

impl DashboardWsCapability {
    pub(crate) fn path(&self) -> &str {
        &self.path
    }
    pub(crate) fn protocol(&self) -> &str {
        &self.protocol
    }
}

#[derive(Deserialize)]
struct WsTokenResponse {
    v: u8,
    path: String,
    protocol: String,
}

fn valid_ws_path(value: &str) -> bool {
    const PREFIX: &str = "/api/ws/";
    let Some(token) = value.strip_prefix(PREFIX) else {
        return false;
    };
    token.len() == 12
        && token
            .bytes()
            .all(|byte| matches!(byte, b'2'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z'))
}

/// Poll until the display task reports that `revision` finished rendering.
///
/// A higher revision also satisfies the wait because the firmware deliberately
/// implements latest-write-wins queueing. The timeout covers every status
/// request and poll delay together.
pub async fn wait_dashboard_revision(
    host: &str,
    port: u16,
    revision: u64,
    operation_timeout: Duration,
) -> Result<DashboardStatus, DashboardUploadError> {
    wait_dashboard_revision_inner(host, port, None, revision, operation_timeout).await
}

/// Poll for a rendered revision using setup-token authentication.
pub async fn wait_dashboard_revision_with_token(
    host: &str,
    port: u16,
    token: &str,
    revision: u64,
    operation_timeout: Duration,
) -> Result<DashboardStatus, DashboardUploadError> {
    wait_dashboard_revision_inner(host, port, Some(token), revision, operation_timeout).await
}

async fn wait_dashboard_revision_inner(
    host: &str,
    port: u16,
    token: Option<&str>,
    revision: u64,
    operation_timeout: Duration,
) -> Result<DashboardStatus, DashboardUploadError> {
    validate_target(host, operation_timeout)?;
    validate_optional_token(token)?;
    let started = Instant::now();
    loop {
        let remaining = operation_timeout
            .checked_sub(started.elapsed())
            .ok_or(DashboardUploadError::Timeout(operation_timeout))?;
        let status = dashboard_status_inner(host, port, token, remaining).await?;
        if status.rendered_revision >= revision {
            return Ok(status);
        }
        if !status.refresh_in_progress
            && let Some(message) = status.last_error
        {
            return Err(DashboardUploadError::RenderFailed { revision, message });
        }
        let remaining = operation_timeout
            .checked_sub(started.elapsed())
            .ok_or(DashboardUploadError::Timeout(operation_timeout))?;
        sleep(STATUS_POLL_INTERVAL.min(remaining)).await;
    }
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

#[derive(Deserialize)]
struct AcceptedResponse {
    queued: bool,
    revision: u64,
}

async fn run_with_timeout<T>(
    duration: Duration,
    future: impl Future<Output = Result<T, DashboardUploadError>>,
) -> Result<T, DashboardUploadError> {
    match timeout(duration, future).await {
        Ok(result) => result,
        Err(_) => Err(DashboardUploadError::Timeout(duration)),
    }
}

#[allow(clippy::too_many_arguments)]
async fn request_inner(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    token: Option<&str>,
    body: &[u8],
    mut progress: Option<&mut dyn FnMut(usize, usize)>,
) -> Result<HttpResponse, DashboardUploadError> {
    let mut stream = TcpStream::connect((host, port)).await?;
    stream.set_nodelay(true)?;

    let host_header = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let content_type_header = content_type
        .map(|value| format!("Content-Type: {value}\r\n"))
        .unwrap_or_default();
    let authorization_header = token
        .map(|value| format!("Authorization: Bearer {value}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         {authorization_header}\
         {content_type_header}\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    stream.write_all(request.as_bytes()).await?;

    let mut sent = 0;
    for chunk in body.chunks(WRITE_CHUNK_BYTES) {
        stream.write_all(chunk).await?;
        sent += chunk.len();
        if let Some(callback) = progress.as_mut() {
            callback(sent, body.len());
        }
    }
    stream.flush().await?;

    read_http_response(&mut stream).await
}

async fn read_http_response(stream: &mut TcpStream) -> Result<HttpResponse, DashboardUploadError> {
    let mut response = Vec::new();
    let mut chunk = [0_u8; 2048];
    loop {
        if let Some(parsed) = try_parse_http_response(&response, false)? {
            return Ok(parsed);
        }
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return try_parse_http_response(&response, true)?.ok_or(
                DashboardUploadError::InvalidResponse("response ended before it was complete"),
            );
        }
        if response.len().saturating_add(count) > MAX_RESPONSE_BYTES {
            return Err(DashboardUploadError::ResponseTooLarge);
        }
        response.extend_from_slice(&chunk[..count]);
    }
}

fn validate_target(host: &str, operation_timeout: Duration) -> Result<(), DashboardUploadError> {
    if !valid_host(host) {
        return Err(DashboardUploadError::InvalidHost);
    }
    if operation_timeout.is_zero() {
        return Err(DashboardUploadError::InvalidTimeout);
    }
    Ok(())
}

fn validate_optional_token(token: Option<&str>) -> Result<(), DashboardUploadError> {
    if token.is_some_and(|value| !valid_bearer_token(value)) {
        return Err(DashboardUploadError::InvalidToken);
    }
    Ok(())
}

pub(crate) fn valid_bearer_token(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_DASHBOARD_TOKEN_BYTES {
        return false;
    }
    let core = value.trim_end_matches('=');
    !core.is_empty()
        && core.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'/' && byte != b'\\')
}

fn parse_accepted(response: HttpResponse) -> Result<DashboardAccepted, DashboardUploadError> {
    require_status(response.status, 202, &response.body)?;
    let accepted: AcceptedResponse = serde_json::from_slice(&response.body)?;
    if !accepted.queued {
        return Err(DashboardUploadError::InvalidResponse(
            "202 response did not queue the request",
        ));
    }
    Ok(DashboardAccepted {
        revision: accepted.revision,
    })
}

fn require_status(actual: u16, expected: u16, body: &[u8]) -> Result<(), DashboardUploadError> {
    if actual == expected {
        return Ok(());
    }
    Err(DashboardUploadError::Rejected {
        status: actual,
        body: String::from_utf8_lossy(body).trim().to_owned(),
    })
}

fn try_parse_http_response(
    response: &[u8],
    eof: bool,
) -> Result<Option<HttpResponse>, DashboardUploadError> {
    let Some(header_end) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return if eof {
            Err(DashboardUploadError::InvalidResponse(
                "missing header terminator",
            ))
        } else {
            Ok(None)
        };
    };
    let headers = std::str::from_utf8(&response[..header_end])
        .map_err(|_| DashboardUploadError::InvalidResponse("headers are not UTF-8"))?;
    let mut lines = headers.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(DashboardUploadError::InvalidResponse("missing status line"))?;
    let mut status_parts = status_line.split_ascii_whitespace();
    let protocol = status_parts
        .next()
        .ok_or(DashboardUploadError::InvalidResponse(
            "missing HTTP version",
        ))?;
    if protocol != "HTTP/1.1" && protocol != "HTTP/1.0" {
        return Err(DashboardUploadError::InvalidResponse(
            "unsupported HTTP version",
        ));
    }
    let status = status_parts
        .next()
        .ok_or(DashboardUploadError::InvalidResponse("missing HTTP status"))?
        .parse::<u16>()
        .map_err(|_| DashboardUploadError::InvalidResponse("invalid HTTP status"))?;

    let mut content_length = None;
    let mut transfer_encoding = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(DashboardUploadError::InvalidResponse(
                "malformed response header",
            ));
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(DashboardUploadError::InvalidResponse(
                    "duplicate content-length",
                ));
            }
            let length = value
                .parse::<usize>()
                .map_err(|_| DashboardUploadError::InvalidResponse("bad content-length"))?;
            if length > MAX_RESPONSE_BYTES {
                return Err(DashboardUploadError::ResponseTooLarge);
            }
            content_length = Some(length);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_encoding.is_some() {
                return Err(DashboardUploadError::InvalidResponse(
                    "duplicate transfer-encoding",
                ));
            }
            transfer_encoding = Some(value);
        }
    }
    if transfer_encoding.is_some() && content_length.is_some() {
        return Err(DashboardUploadError::InvalidResponse(
            "response has both transfer-encoding and content-length",
        ));
    }

    let wire_body = &response[header_end + 4..];
    let body = if let Some(encoding) = transfer_encoding {
        let mut codings = encoding.split(',').map(str::trim);
        if !codings
            .next()
            .is_some_and(|coding| coding.eq_ignore_ascii_case("chunked"))
            || codings.next().is_some()
        {
            return Err(DashboardUploadError::InvalidResponse(
                "unsupported transfer-encoding",
            ));
        }
        let Some((decoded, consumed)) = try_decode_chunked(wire_body, eof)? else {
            return Ok(None);
        };
        if consumed != wire_body.len() {
            return Err(DashboardUploadError::InvalidResponse(
                "data follows the chunked response body",
            ));
        }
        decoded
    } else if let Some(length) = content_length {
        if wire_body.len() < length {
            if !eof {
                return Ok(None);
            }
            return Err(DashboardUploadError::InvalidResponse(
                "response body length does not match content-length",
            ));
        }
        if wire_body.len() > length {
            return Err(DashboardUploadError::InvalidResponse(
                "response body exceeds content-length",
            ));
        }
        wire_body.to_vec()
    } else {
        if !eof {
            return Ok(None);
        }
        wire_body.to_vec()
    };
    Ok(Some(HttpResponse { status, body }))
}

fn try_decode_chunked(
    wire: &[u8],
    eof: bool,
) -> Result<Option<(Vec<u8>, usize)>, DashboardUploadError> {
    let mut remaining = wire;
    let mut consumed = 0;
    let mut decoded = Vec::new();
    loop {
        let Some(line_end) = remaining.windows(2).position(|window| window == b"\r\n") else {
            return if eof {
                Err(DashboardUploadError::InvalidResponse(
                    "truncated chunk size",
                ))
            } else {
                Ok(None)
            };
        };
        let size_text = std::str::from_utf8(&remaining[..line_end])
            .map_err(|_| DashboardUploadError::InvalidResponse("chunk size is not ASCII"))?;
        let size_token = size_text.split(';').next().unwrap_or_default();
        if size_token.is_empty() || !size_token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(DashboardUploadError::InvalidResponse("invalid chunk size"));
        }
        let size = usize::from_str_radix(size_token, 16)
            .map_err(|_| DashboardUploadError::InvalidResponse("invalid chunk size"))?;
        let line_bytes = line_end + 2;
        consumed += line_bytes;
        remaining = &remaining[line_bytes..];
        if size == 0 {
            // ESP-IDF emits the ordinary empty trailer block. Other conforming
            // servers may send zero or more `name: value` trailers.
            let Some(trailer_bytes) = complete_chunked_trailer_len(remaining) else {
                return if eof {
                    Err(DashboardUploadError::InvalidResponse(
                        "truncated chunked trailers",
                    ))
                } else {
                    Ok(None)
                };
            };
            if !valid_chunked_trailers(&remaining[..trailer_bytes]) {
                return Err(DashboardUploadError::InvalidResponse(
                    "invalid chunked trailers",
                ));
            }
            consumed += trailer_bytes;
            return Ok(Some((decoded, consumed)));
        }
        let Some(chunk_bytes) = size.checked_add(2) else {
            return Err(DashboardUploadError::ResponseTooLarge);
        };
        if remaining.len() < chunk_bytes {
            return if eof {
                Err(DashboardUploadError::InvalidResponse(
                    "truncated chunk data",
                ))
            } else {
                Ok(None)
            };
        }
        if &remaining[size..chunk_bytes] != b"\r\n" {
            return Err(DashboardUploadError::InvalidResponse(
                "chunk data is not CRLF-terminated",
            ));
        }
        if decoded.len().saturating_add(size) > MAX_RESPONSE_BYTES {
            return Err(DashboardUploadError::ResponseTooLarge);
        }
        decoded.extend_from_slice(&remaining[..size]);
        consumed += chunk_bytes;
        remaining = &remaining[chunk_bytes..];
    }
}

fn complete_chunked_trailer_len(wire: &[u8]) -> Option<usize> {
    if wire.starts_with(b"\r\n") {
        return Some(2);
    }
    wire.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|offset| offset + 4)
}

fn valid_chunked_trailers(wire: &[u8]) -> bool {
    if wire == b"\r\n" {
        return true;
    }
    let Some(trailers) = wire.strip_suffix(b"\r\n\r\n") else {
        return false;
    };
    if trailers.is_empty() {
        return false;
    }

    let mut remaining = trailers;
    while let Some(line_end) = remaining.windows(2).position(|window| window == b"\r\n") {
        if !valid_trailer_line(&remaining[..line_end]) {
            return false;
        }
        remaining = &remaining[line_end + 2..];
    }
    valid_trailer_line(remaining)
}

fn valid_trailer_line(line: &[u8]) -> bool {
    let Some(colon) = line.iter().position(|byte| *byte == b':') else {
        return false;
    };
    colon > 0
        && line[..colon].iter().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    *byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
        && line[colon + 1..]
            .iter()
            .all(|byte| *byte == b'\t' || (b' '..=b'~').contains(byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn read_request(socket: &mut TcpStream) -> (String, Vec<u8>) {
        let mut received = Vec::new();
        let mut scratch = [0_u8; 4096];
        let header_end = loop {
            let count = socket.read(&mut scratch).await.unwrap();
            assert!(count > 0, "client closed before sending HTTP headers");
            received.extend_from_slice(&scratch[..count]);
            if let Some(offset) = received.windows(4).position(|window| window == b"\r\n\r\n") {
                break offset;
            }
        };
        let headers = String::from_utf8(received[..header_end].to_vec()).unwrap();
        let length = headers
            .lines()
            .find_map(|line| {
                line.strip_prefix("Content-Length: ")
                    .and_then(|value| value.parse::<usize>().ok())
            })
            .unwrap();
        let mut body = received[header_end + 4..].to_vec();
        body.resize(length, 0);
        let already_read = received.len() - header_end - 4;
        socket.read_exact(&mut body[already_read..]).await.unwrap();
        (headers, body)
    }

    fn response(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    async fn write_fragmented(socket: &mut TcpStream, bytes: &[u8], fragment_size: usize) {
        for fragment in bytes.chunks(fragment_size) {
            socket.write_all(fragment).await.unwrap();
            tokio::task::yield_now().await;
        }
    }

    fn status_json(accepted: u64, rendered: u64) -> String {
        format!(
            "{{\"accepted_revision\":{accepted},\"rendered_revision\":{rendered},\"mode\":\"frame\",\"page\":\"detail\",\"modal_open\":true,\"refresh_in_progress\":{},\"refresh_count\":1,\"last_refresh_ms\":4321,\"last_error\":null,\"touch\":{{\"enabled\":true,\"address\":93,\"max_x\":4095,\"max_y\":4095,\"event_count\":2,\"last_x\":100,\"last_y\":200,\"last_phase\":\"release\",\"last_error\":null,\"recovery_count\":0}}}}",
            rendered < accepted
        )
    }

    #[test]
    fn status_interaction_fields_default_for_older_firmware() {
        let old = status_json(4, 4)
            .replace("\"page\":\"detail\",", "")
            .replace("\"modal_open\":true,", "");
        let status: DashboardStatus = serde_json::from_str(&old).unwrap();
        assert_eq!(status.page, DashboardPage::Overview);
        assert!(!status.modal_open);
        assert_eq!(status.last_upload_ms, None);
        assert_eq!(status.last_waveform_ms, None);
        assert_eq!(status.last_region, None);
        assert_eq!(status.full_refresh_count, 0);
        assert_eq!(status.partial_refresh_count, 0);
        assert_eq!(status.no_op_count, 0);
        assert_eq!(status.coalesced_count, 0);
        assert_eq!(status.ws_dropped_event_count, 0);
    }

    #[tokio::test]
    async fn streams_exact_frame_and_parses_chunked_revision() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = vec![0xa5; E1003_FRAME_BYTES];
        let server_expected = expected.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (headers, body) = read_request(&mut socket).await;
            assert!(headers.starts_with("PUT /api/frame HTTP/1.1\r\n"));
            assert!(headers.contains("Content-Type: application/vnd.e1003.gray4\r\n"));
            assert!(headers.contains("Content-Length: 1314144\r\n"));
            assert_eq!(body, server_expected);
            socket
                .write_all(b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1c\r\n{\"queued\":true,\"revision\":7}\r\n0\r\n\r\n")
                .await
                .unwrap();
        });

        let mut last_progress = (0, 0);
        let mut progress = |sent, total| last_progress = (sent, total);
        let report = upload_dashboard_frame(
            "127.0.0.1",
            address.port(),
            &expected,
            Duration::from_secs(10),
            Some(&mut progress),
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert_eq!(report.frame_bytes, E1003_FRAME_BYTES);
        assert_eq!(report.accepted_revision, 7);
        assert_eq!(last_progress, (E1003_FRAME_BYTES, E1003_FRAME_BYTES));
    }

    #[tokio::test]
    async fn model_upload_is_bounded_pass_through() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = br#"{"title":"Different future schema"}"#.to_vec();
        let server_expected = expected.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (headers, body) = read_request(&mut socket).await;
            assert!(headers.starts_with("PUT /api/dashboard HTTP/1.1\r\n"));
            assert!(headers.contains("Content-Type: application/json\r\n"));
            assert_eq!(body, server_expected);
            socket
                .write_all(&response(
                    "202 Accepted",
                    "{\"queued\":true,\"revision\":11}",
                ))
                .await
                .unwrap();
        });

        let accepted = upload_dashboard_model(
            "127.0.0.1",
            address.port(),
            &expected,
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert_eq!(accepted.revision, 11);
    }

    #[tokio::test]
    async fn authenticated_http_requests_send_one_bounded_bearer_header() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = br#"{"title":"Authenticated"}"#.to_vec();
        let server_expected = expected.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (headers, body) = read_request(&mut socket).await;
            assert_eq!(
                headers
                    .lines()
                    .filter(|line| line.starts_with("Authorization:"))
                    .collect::<Vec<_>>(),
                ["Authorization: Bearer setup-token_123"]
            );
            assert_eq!(body, server_expected);
            socket
                .write_all(&response(
                    "202 Accepted",
                    "{\"queued\":true,\"revision\":12}",
                ))
                .await
                .unwrap();
        });

        let accepted = upload_dashboard_model_with_token(
            "127.0.0.1",
            address.port(),
            "setup-token_123",
            &expected,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(accepted.revision, 12);
        server.await.unwrap();
    }

    #[test]
    fn setup_tokens_are_bounded_and_cannot_inject_headers() {
        assert!(valid_bearer_token("abc-._~+/=="));
        assert!(valid_bearer_token(&"a".repeat(MAX_DASHBOARD_TOKEN_BYTES)));
        assert!(!valid_bearer_token(""));
        assert!(!valid_bearer_token("token\r\nForged: yes"));
        assert!(!valid_bearer_token(
            &"a".repeat(MAX_DASHBOARD_TOKEN_BYTES + 1)
        ));
        assert!(!valid_bearer_token("abc=def"));
    }

    #[test]
    fn untrusted_http_and_render_errors_are_terminal_safe() {
        let rejected = DashboardUploadError::Rejected {
            status: 400,
            body: "bad\n\x1b[2J\x1b]8;;https://example.invalid\x1b\\link\x1b]52;c;Zm9yZ2Vk\x07"
                .into(),
        }
        .to_string();
        assert!(!rejected.contains('\n'));
        assert!(!rejected.contains('\x1b'));
        assert!(!rejected.contains('\x07'));
        assert!(rejected.contains(r"\n\u{1b}[2J"));
        assert!(!format!("{rejected:?}").contains('\x1b'));

        let render = DashboardUploadError::RenderFailed {
            revision: 4,
            message: "forged\x1b]52;c;Zm9yZ2Vk\x07".into(),
        }
        .to_string();
        assert!(!render.contains('\x1b'));
        assert!(!render.contains('\x07'));
    }

    #[tokio::test]
    async fn websocket_capability_is_bounded_and_opaque() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (headers, body) = read_request(&mut socket).await;
            assert!(headers.starts_with("GET /api/ws-token HTTP/1.1\r\n"));
            assert!(body.is_empty());
            socket
                .write_all(&response(
                    "200 OK",
                    r#"{"v":1,"path":"/api/ws/23456789ABCD","protocol":"e1003-dashboard.v1"}"#,
                ))
                .await
                .unwrap();
        });

        let capability =
            dashboard_ws_capability("127.0.0.1", address.port(), None, Duration::from_secs(5))
                .await
                .unwrap();
        server.await.unwrap();
        assert_eq!(capability.path(), "/api/ws/23456789ABCD");
        assert_eq!(capability.protocol(), "e1003-dashboard.v1");
    }

    #[test]
    fn websocket_capability_path_uses_the_exact_safe_alphabet() {
        assert!(valid_ws_path("/api/ws/23456789ABCD"));
        assert!(!valid_ws_path("/api/ws/123456789ABC"));
        assert!(!valid_ws_path("/api/ws/23456789ABCI"));
        assert!(!valid_ws_path("/api/ws/23456789ABCD/extra"));
    }

    #[tokio::test]
    async fn content_length_response_finishes_while_server_keeps_connection_open() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = br#"{"title":"Keep alive"}"#.to_vec();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut socket).await;
            let body = "{\"queued\":true,\"revision\":21}";
            let response = format!(
                "HTTP/1.1 202 Accepted\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                body.len()
            );
            write_fragmented(&mut socket, response.as_bytes(), 3).await;
            sleep(Duration::from_secs(2)).await;
        });

        let accepted = upload_dashboard_model(
            "127.0.0.1",
            address.port(),
            &expected,
            Duration::from_millis(500),
        )
        .await
        .unwrap();
        assert_eq!(accepted.revision, 21);
        assert!(
            !server.is_finished(),
            "server should still hold the socket open"
        );
        server.abort();
    }

    #[tokio::test]
    async fn fragmented_chunked_response_with_trailers_finishes_without_eof() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = br#"{"title":"Chunked"}"#.to_vec();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut socket).await;
            let first = "{\"queued\":true,";
            let second = "\"revision\":22}";
            let response = format!(
                "HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:x}\r\n{first}\r\n{:x}\r\n{second}\r\n0\r\nX-Trace: accepted\r\nX-Device: e1003\r\n\r\n",
                first.len(),
                second.len()
            );
            write_fragmented(&mut socket, response.as_bytes(), 2).await;
            sleep(Duration::from_secs(2)).await;
        });

        let accepted = upload_dashboard_model(
            "127.0.0.1",
            address.port(),
            &expected,
            Duration::from_millis(500),
        )
        .await
        .unwrap();
        assert_eq!(accepted.revision, 22);
        assert!(
            !server.is_finished(),
            "server should still hold the socket open"
        );
        server.abort();
    }

    #[tokio::test]
    async fn eof_framed_response_remains_supported() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = br#"{"title":"EOF"}"#.to_vec();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut socket).await;
            socket
                .write_all(
                    b"HTTP/1.0 202 Accepted\r\nConnection: close\r\n\r\n{\"queued\":true,\"revision\":23}",
                )
                .await
                .unwrap();
        });

        let accepted = upload_dashboard_model(
            "127.0.0.1",
            address.port(),
            &expected,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert_eq!(accepted.revision, 23);
    }

    #[test]
    fn incremental_parser_waits_for_complete_framed_messages() {
        let content_length = response("202 Accepted", "{\"queued\":true,\"revision\":31}");
        for end in 0..content_length.len() {
            assert!(
                try_parse_http_response(&content_length[..end], false)
                    .unwrap()
                    .is_none(),
                "content-length response completed at prefix {end}"
            );
        }
        let parsed = try_parse_http_response(&content_length, false)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.status, 202);

        let chunked = b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-End: yes\r\n\r\n";
        for end in 0..chunked.len() {
            assert!(
                try_parse_http_response(&chunked[..end], false)
                    .unwrap()
                    .is_none(),
                "chunked response completed at prefix {end}"
            );
        }
        let parsed = try_parse_http_response(chunked, false).unwrap().unwrap();
        assert_eq!(parsed.body, b"hello world");
    }

    #[test]
    fn malformed_response_framing_is_rejected() {
        let cases: &[(&[u8], &str)] = &[
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
                "duplicate content-length",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nx",
                "both transfer-encoding and content-length",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nx",
                "unsupported transfer-encoding",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
                "does not match content-length",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcd",
                "exceeds content-length",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcX\n0\r\n\r\n",
                "not CRLF-terminated",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabc",
                "truncated chunk data",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-End: yes\r\n",
                "truncated chunked trailers",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nBad trailer\r\n\r\n",
                "invalid chunked trailers",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nextra",
                "data follows the chunked response body",
            ),
            (
                b"HTTP/1.1 200 OK\r\nBroken\r\n\r\n",
                "malformed response header",
            ),
        ];

        for (wire, expected) in cases {
            let error = try_parse_http_response(wire, true).unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "expected {expected:?}, got {error}"
            );
        }
    }

    #[tokio::test]
    async fn wait_polls_until_the_target_revision_is_rendered() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for rendered in [3, 4] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let (headers, body) = read_request(&mut socket).await;
                assert!(headers.starts_with("GET /api/status HTTP/1.1\r\n"));
                assert!(body.is_empty());
                socket
                    .write_all(&response("200 OK", &status_json(4, rendered)))
                    .await
                    .unwrap();
            }
        });

        let status =
            wait_dashboard_revision("127.0.0.1", address.port(), 4, Duration::from_secs(2))
                .await
                .unwrap();
        server.await.unwrap();
        assert_eq!(status.rendered_revision, 4);
        assert_eq!(status.page, DashboardPage::Detail);
        assert!(status.modal_open);
        assert_eq!(status.touch.event_count, 2);
    }

    #[tokio::test]
    async fn wait_surfaces_terminal_render_error_without_timing_out() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut socket).await;
            let body = status_json(8, 7)
                .replace(
                    "\"refresh_in_progress\":true",
                    "\"refresh_in_progress\":false",
                )
                .replace("\"last_error\":null", "\"last_error\":\"IT8951 timeout\"");
            socket.write_all(&response("200 OK", &body)).await.unwrap();
        });

        let error = wait_dashboard_revision("127.0.0.1", address.port(), 8, Duration::from_secs(2))
            .await
            .unwrap_err();
        server.await.unwrap();
        assert!(matches!(
            error,
            DashboardUploadError::RenderFailed { revision: 8, .. }
        ));
        assert!(error.to_string().contains("IT8951 timeout"));
    }

    #[tokio::test]
    async fn rejects_bad_lengths_before_connecting() {
        let frame_error =
            upload_dashboard_frame("127.0.0.1", 9, &[0; 32], Duration::from_secs(1), None)
                .await
                .unwrap_err();
        assert!(matches!(
            frame_error,
            DashboardUploadError::InvalidFrameLength {
                expected: E1003_FRAME_BYTES,
                actual: 32
            }
        ));
        let model_error = upload_dashboard_model(
            "127.0.0.1",
            9,
            &vec![b'x'; MAX_DASHBOARD_MODEL_BYTES + 1],
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            model_error,
            DashboardUploadError::InvalidModelLength { .. }
        ));
    }

    #[tokio::test]
    async fn surfaces_http_rejection_body() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut socket).await;
            socket
                .write_all(&response("415 Unsupported Media Type", "wrong type"))
                .await
                .unwrap();
        });

        let frame = vec![0xff; E1003_FRAME_BYTES];
        let error = upload_dashboard_frame(
            "127.0.0.1",
            address.port(),
            &frame,
            Duration::from_secs(10),
            None,
        )
        .await
        .unwrap_err();
        server.await.unwrap();
        assert!(matches!(
            error,
            DashboardUploadError::Rejected { status: 415, .. }
        ));
        assert!(error.to_string().contains("wrong type"));
    }

    #[tokio::test]
    async fn total_operation_has_a_bounded_timeout() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut socket).await;
            sleep(Duration::from_secs(1)).await;
        });

        let frame = vec![0xff; E1003_FRAME_BYTES];
        let error = upload_dashboard_frame(
            "127.0.0.1",
            address.port(),
            &frame,
            Duration::from_millis(50),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, DashboardUploadError::Timeout(_)));
        server.abort();
    }
}

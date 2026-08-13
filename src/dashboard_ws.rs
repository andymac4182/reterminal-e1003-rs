//! Versioned WebSocket client for live E1003 dashboard events and data.
//!
//! The HTTP client remains available as a compatibility fallback. This module
//! is deliberately bounded: the handshake has a deadline, every application
//! message is at most 20 KiB, and full replacement models remain capped at the
//! same 16 KiB accepted by the HTTP endpoint.

use std::{fmt, io, time::Duration};

use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{self, ClientRequestBuilder, Message, http::Uri, protocol::WebSocketConfig},
};

use crate::dashboard::{
    DashboardAccepted, DashboardPage, DashboardStatus, MAX_DASHBOARD_MODEL_BYTES,
    dashboard_ws_capability, valid_bearer_token,
};
use crate::protocol::escape_terminal_text;

pub const DASHBOARD_WS_PATH_PREFIX: &str = "/api/ws/";
pub const DASHBOARD_WS_PROTOCOL: &str = "e1003-dashboard.v1";
pub const DASHBOARD_WS_VERSION: u8 = 1;
pub const MAX_DASHBOARD_WS_MESSAGE_BYTES: usize = 20 * 1024;
pub const MIN_STATUS_INTERVAL_MS: u32 = 250;
pub const MAX_STATUS_INTERVAL_MS: u32 = 60_000;
const MAX_METRIC_INDEX: u8 = 7;
const MAX_METRIC_LABEL_BYTES: usize = 48;
const MAX_METRIC_VALUE_BYTES: usize = 64;
const MAX_METRIC_DETAIL_BYTES: usize = 128;

type DashboardSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub enum DashboardWebSocketError {
    InvalidHost,
    InvalidToken,
    InvalidTimeout,
    InvalidStatusInterval {
        minimum: u32,
        maximum: u32,
        actual: u32,
    },
    InvalidMetricPatch(&'static str),
    InvalidModelLength {
        maximum: usize,
        actual: usize,
    },
    MessageTooLarge {
        maximum: usize,
        actual: usize,
    },
    Protocol(&'static str),
    Server {
        code: String,
        message: String,
    },
    TokenFetch,
    Timeout(Duration),
    Io(io::Error),
    WebSocket(tungstenite::Error),
    Json(serde_json::Error),
}

impl fmt::Debug for DashboardWebSocketError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl fmt::Display for DashboardWebSocketError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHost => formatter.write_str("dashboard host is empty or invalid"),
            Self::InvalidToken => formatter
                .write_str("dashboard setup token must be 1-128 bytes of bearer-token characters"),
            Self::InvalidTimeout => {
                formatter.write_str("dashboard WebSocket timeout must be greater than zero")
            }
            Self::InvalidStatusInterval {
                minimum,
                maximum,
                actual,
            } => write!(
                formatter,
                "status interval must be {minimum}-{maximum} ms, got {actual}"
            ),
            Self::InvalidMetricPatch(reason) => write!(formatter, "invalid metric patch: {reason}"),
            Self::InvalidModelLength { maximum, actual } => write!(
                formatter,
                "dashboard model must encode to 1-{maximum} bytes, got {actual}"
            ),
            Self::MessageTooLarge { maximum, actual } => write!(
                formatter,
                "dashboard WebSocket message exceeds {maximum} bytes (got {actual})"
            ),
            Self::Protocol(reason) => {
                write!(formatter, "dashboard WebSocket protocol error: {reason}")
            }
            Self::Server { code, message } => {
                write!(
                    formatter,
                    "dashboard rejected request ({}): {}",
                    escape_terminal_text(code),
                    escape_terminal_text(message)
                )
            }
            Self::TokenFetch => {
                formatter.write_str("could not fetch the dashboard WebSocket capability")
            }
            Self::Timeout(duration) => write!(
                formatter,
                "dashboard WebSocket timed out after {duration:?}"
            ),
            Self::Io(error) => write!(formatter, "dashboard WebSocket I/O failed: {error}"),
            Self::WebSocket(error) => write!(
                formatter,
                "dashboard WebSocket failed: {}",
                escape_terminal_text(&error.to_string())
            ),
            Self::Json(error) => write!(
                formatter,
                "dashboard WebSocket returned invalid JSON: {error}"
            ),
        }
    }
}

impl std::error::Error for DashboardWebSocketError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for DashboardWebSocketError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<tungstenite::Error> for DashboardWebSocketError {
    fn from(value: tungstenite::Error) -> Self {
        Self::WebSocket(value)
    }
}

impl From<serde_json::Error> for DashboardWebSocketError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DashboardEventKind {
    Touch,
    Button,
    Page,
    Modal,
    Render,
    Status,
}

impl DashboardEventKind {
    pub const ALL: [Self; 6] = [
        Self::Touch,
        Self::Button,
        Self::Page,
        Self::Modal,
        Self::Render,
        Self::Status,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DashboardSubscription {
    pub events: Vec<DashboardEventKind>,
    pub status_interval_ms: u32,
}

impl Default for DashboardSubscription {
    fn default() -> Self {
        Self {
            events: DashboardEventKind::ALL.to_vec(),
            status_interval_ms: 1_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct DashboardMetricPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tone: Option<u8>,
}

impl DashboardMetricPatch {
    pub fn is_empty(&self) -> bool {
        self.label.is_none() && self.value.is_none() && self.detail.is_none() && self.tone.is_none()
    }

    pub fn validate(&self, index: u8) -> Result<(), DashboardWebSocketError> {
        if index > MAX_METRIC_INDEX {
            return Err(DashboardWebSocketError::InvalidMetricPatch(
                "index must be 0-7",
            ));
        }
        if self.is_empty() {
            return Err(DashboardWebSocketError::InvalidMetricPatch(
                "at least one field is required",
            ));
        }
        if self.tone.is_some_and(|tone| tone > 15) {
            return Err(DashboardWebSocketError::InvalidMetricPatch(
                "tone must be 0-15",
            ));
        }
        validate_patch_string(self.label.as_deref(), MAX_METRIC_LABEL_BYTES, "label")?;
        validate_patch_string(self.value.as_deref(), MAX_METRIC_VALUE_BYTES, "value")?;
        validate_patch_string(self.detail.as_deref(), MAX_METRIC_DETAIL_BYTES, "detail")?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DashboardTouchPhase {
    Down,
    Move,
    Up,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DashboardEventSource {
    Touch,
    Button,
    Websocket,
    Model,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DashboardRenderPhase {
    Accepted,
    Started,
    Completed,
    Failed,
    Coalesced,
    NoOp,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DashboardServerMessage {
    Hello {
        v: u8,
        seq: u64,
        status: DashboardStatus,
    },
    Ack {
        v: u8,
        request_id: String,
        revision: u64,
    },
    Error {
        v: u8,
        #[serde(default)]
        request_id: Option<String>,
        code: String,
        message: String,
    },
    Touch {
        v: u8,
        seq: u64,
        phase: DashboardTouchPhase,
        #[serde(default)]
        x: Option<u16>,
        #[serde(default)]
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
        #[serde(default)]
        previous_page: Option<DashboardPage>,
        source: DashboardEventSource,
    },
    Modal {
        v: u8,
        seq: u64,
        open: bool,
        source: DashboardEventSource,
        #[serde(default)]
        metric_index: Option<u8>,
        #[serde(default)]
        widget_index: Option<u8>,
    },
    Render {
        v: u8,
        seq: u64,
        phase: DashboardRenderPhase,
        revision: u64,
        #[serde(default)]
        status: Option<DashboardStatus>,
    },
    Status {
        v: u8,
        seq: u64,
        status: DashboardStatus,
    },
}

impl DashboardServerMessage {
    pub const fn version(&self) -> u8 {
        match self {
            Self::Hello { v, .. }
            | Self::Ack { v, .. }
            | Self::Error { v, .. }
            | Self::Touch { v, .. }
            | Self::Button { v, .. }
            | Self::Page { v, .. }
            | Self::Modal { v, .. }
            | Self::Render { v, .. }
            | Self::Status { v, .. } => *v,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum DashboardClientMessage<'a> {
    Subscribe {
        v: u8,
        events: &'a [DashboardEventKind],
        status_interval_ms: u32,
    },
    ReplaceModel {
        v: u8,
        request_id: &'a str,
        model: &'a Value,
    },
    UpdateMetric {
        v: u8,
        request_id: &'a str,
        index: u8,
        patch: &'a DashboardMetricPatch,
    },
}

pub struct DashboardWebSocketClient {
    socket: DashboardSocket,
    operation_timeout: Duration,
}

impl DashboardWebSocketClient {
    /// Connect and validate the server-selected versioned subprotocol.
    pub async fn connect(
        host: &str,
        port: u16,
        operation_timeout: Duration,
    ) -> Result<Self, DashboardWebSocketError> {
        Self::connect_inner(host, port, None, operation_timeout).await
    }

    /// Connect with a setup token on both capability and upgrade requests.
    pub async fn connect_with_token(
        host: &str,
        port: u16,
        token: &str,
        operation_timeout: Duration,
    ) -> Result<Self, DashboardWebSocketError> {
        Self::connect_inner(host, port, Some(token), operation_timeout).await
    }

    async fn connect_inner(
        host: &str,
        port: u16,
        token: Option<&str>,
        operation_timeout: Duration,
    ) -> Result<Self, DashboardWebSocketError> {
        validate_target(host, operation_timeout)?;
        if token.is_some_and(|value| !valid_bearer_token(value)) {
            return Err(DashboardWebSocketError::InvalidToken);
        }
        // Fetch on every connection. The opaque capability changes at boot and
        // is never included in diagnostics or retained in the client object.
        let capability = dashboard_ws_capability(host, port, token, operation_timeout)
            .await
            .map_err(|_| DashboardWebSocketError::TokenFetch)?;
        let uri: Uri = websocket_url(host, port, capability.path())
            .parse()
            .map_err(|_| DashboardWebSocketError::InvalidHost)?;
        let mut request = ClientRequestBuilder::new(uri).with_sub_protocol(capability.protocol());
        if let Some(token) = token {
            request = request.with_header("Authorization", format!("Bearer {token}"));
        }
        let config = WebSocketConfig::default()
            .read_buffer_size(4 * 1024)
            .write_buffer_size(0)
            .max_write_buffer_size(MAX_DASHBOARD_WS_MESSAGE_BYTES * 2)
            .max_message_size(Some(MAX_DASHBOARD_WS_MESSAGE_BYTES))
            .max_frame_size(Some(MAX_DASHBOARD_WS_MESSAGE_BYTES));
        let connected = timeout(
            operation_timeout,
            connect_async_with_config(request, Some(config), true),
        )
        .await
        .map_err(|_| DashboardWebSocketError::Timeout(operation_timeout))??;
        let (socket, response) = connected;
        let selected = response
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|value| value.to_str().ok());
        if selected != Some(capability.protocol()) {
            return Err(DashboardWebSocketError::Protocol(
                "server did not select the fetched dashboard protocol",
            ));
        }
        Ok(Self {
            socket,
            operation_timeout,
        })
    }

    pub async fn subscribe(
        &mut self,
        subscription: &DashboardSubscription,
    ) -> Result<(), DashboardWebSocketError> {
        if !(MIN_STATUS_INTERVAL_MS..=MAX_STATUS_INTERVAL_MS)
            .contains(&subscription.status_interval_ms)
        {
            return Err(DashboardWebSocketError::InvalidStatusInterval {
                minimum: MIN_STATUS_INTERVAL_MS,
                maximum: MAX_STATUS_INTERVAL_MS,
                actual: subscription.status_interval_ms,
            });
        }
        if subscription.events.is_empty() {
            return Err(DashboardWebSocketError::Protocol(
                "subscription has no event kinds",
            ));
        }
        self.send_json(&DashboardClientMessage::Subscribe {
            v: DASHBOARD_WS_VERSION,
            events: &subscription.events,
            status_interval_ms: subscription.status_interval_ms,
        })
        .await
    }

    /// Replace the complete model. `model` is a typed JSON tree so callers do
    /// not accidentally double-encode a model string.
    pub async fn replace_model(
        &mut self,
        request_id: &str,
        model: &Value,
    ) -> Result<(), DashboardWebSocketError> {
        validate_request_id(request_id)?;
        let model_bytes = serde_json::to_vec(model)?;
        if model_bytes.is_empty() || model_bytes.len() > MAX_DASHBOARD_MODEL_BYTES {
            return Err(DashboardWebSocketError::InvalidModelLength {
                maximum: MAX_DASHBOARD_MODEL_BYTES,
                actual: model_bytes.len(),
            });
        }
        self.send_json(&DashboardClientMessage::ReplaceModel {
            v: DASHBOARD_WS_VERSION,
            request_id,
            model,
        })
        .await
    }

    pub async fn update_metric(
        &mut self,
        request_id: &str,
        index: u8,
        patch: &DashboardMetricPatch,
    ) -> Result<(), DashboardWebSocketError> {
        validate_request_id(request_id)?;
        patch.validate(index)?;
        self.send_json(&DashboardClientMessage::UpdateMetric {
            v: DASHBOARD_WS_VERSION,
            request_id,
            index,
            patch,
        })
        .await
    }

    /// Receive the next application event. RFC 6455 Ping/Pong frames are
    /// handled by tungstenite and are not exposed as dashboard events.
    pub async fn next_event(
        &mut self,
    ) -> Result<Option<DashboardServerMessage>, DashboardWebSocketError> {
        loop {
            let next = timeout(self.operation_timeout, self.socket.next())
                .await
                .map_err(|_| DashboardWebSocketError::Timeout(self.operation_timeout))?;
            let Some(message) = next else { return Ok(None) };
            match message? {
                Message::Text(text) => {
                    if text.len() > MAX_DASHBOARD_WS_MESSAGE_BYTES {
                        return Err(DashboardWebSocketError::MessageTooLarge {
                            maximum: MAX_DASHBOARD_WS_MESSAGE_BYTES,
                            actual: text.len(),
                        });
                    }
                    let event: DashboardServerMessage = serde_json::from_str(text.as_str())?;
                    if event.version() != DASHBOARD_WS_VERSION {
                        return Err(DashboardWebSocketError::Protocol(
                            "unsupported message version",
                        ));
                    }
                    return Ok(Some(event));
                }
                Message::Ping(payload) => self.socket.send(Message::Pong(payload)).await?,
                Message::Pong(_) => {}
                Message::Close(_) => return Ok(None),
                Message::Binary(_) => {
                    return Err(DashboardWebSocketError::Protocol(
                        "binary application messages are not supported",
                    ));
                }
                Message::Frame(_) => {
                    return Err(DashboardWebSocketError::Protocol("unexpected raw frame"));
                }
            }
        }
    }

    /// Consume events until the server accepts or rejects `request_id`.
    pub async fn wait_for_ack(
        &mut self,
        request_id: &str,
    ) -> Result<DashboardAccepted, DashboardWebSocketError> {
        validate_request_id(request_id)?;
        let operation_timeout = self.operation_timeout;
        timeout(operation_timeout, async {
            loop {
                match self.next_event().await? {
                    Some(DashboardServerMessage::Ack {
                        request_id: accepted,
                        revision,
                        ..
                    }) if accepted == request_id => return Ok(DashboardAccepted { revision }),
                    Some(DashboardServerMessage::Error {
                        request_id: rejected,
                        code,
                        message,
                        ..
                    }) if rejected.as_deref() == Some(request_id) || rejected.is_none() => {
                        return Err(DashboardWebSocketError::Server { code, message });
                    }
                    Some(_) => {}
                    None => {
                        return Err(DashboardWebSocketError::Protocol(
                            "connection closed before acknowledgement",
                        ));
                    }
                }
            }
        })
        .await
        .map_err(|_| DashboardWebSocketError::Timeout(operation_timeout))?
    }

    pub async fn close(mut self) -> Result<(), DashboardWebSocketError> {
        timeout(self.operation_timeout, self.socket.close(None))
            .await
            .map_err(|_| DashboardWebSocketError::Timeout(self.operation_timeout))??;
        Ok(())
    }

    async fn send_json(&mut self, message: &impl Serialize) -> Result<(), DashboardWebSocketError> {
        let encoded = serde_json::to_string(message)?;
        if encoded.len() > MAX_DASHBOARD_WS_MESSAGE_BYTES {
            return Err(DashboardWebSocketError::MessageTooLarge {
                maximum: MAX_DASHBOARD_WS_MESSAGE_BYTES,
                actual: encoded.len(),
            });
        }
        timeout(
            self.operation_timeout,
            self.socket.send(Message::text(encoded)),
        )
        .await
        .map_err(|_| DashboardWebSocketError::Timeout(self.operation_timeout))??;
        Ok(())
    }
}

fn validate_target(host: &str, operation_timeout: Duration) -> Result<(), DashboardWebSocketError> {
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'/' && byte != b'\\')
    {
        return Err(DashboardWebSocketError::InvalidHost);
    }
    if operation_timeout.is_zero() {
        return Err(DashboardWebSocketError::InvalidTimeout);
    }
    Ok(())
}

fn validate_request_id(request_id: &str) -> Result<(), DashboardWebSocketError> {
    if request_id.is_empty()
        || request_id.len() > 64
        || !request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(DashboardWebSocketError::Protocol(
            "request_id must be 1-64 ASCII letters, digits, '-' or '_'",
        ));
    }
    Ok(())
}

fn validate_patch_string(
    value: Option<&str>,
    maximum: usize,
    field: &'static str,
) -> Result<(), DashboardWebSocketError> {
    if value.is_some_and(|value| value.len() > maximum) {
        return Err(DashboardWebSocketError::InvalidMetricPatch(match field {
            "label" => "label exceeds 48 UTF-8 bytes",
            "value" => "value exceeds 64 UTF-8 bytes",
            _ => "detail exceeds 128 UTF-8 bytes",
        }));
    }
    Ok(())
}

fn websocket_url(host: &str, port: u16, path: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("ws://[{host}]:{port}{path}")
    } else {
        format!("ws://{host}:{port}{path}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_tungstenite::accept_hdr_async;

    fn minimal_status_json() -> &'static str {
        r#"{"accepted_revision":4,"rendered_revision":4,"mode":"model","page":"overview","modal_open":false,"refresh_in_progress":false,"refresh_count":1,"last_refresh_ms":10,"last_error":null,"touch":{"enabled":true,"address":93,"max_x":1872,"max_y":1404,"event_count":2,"last_x":10,"last_y":20,"last_phase":"up","last_error":null,"recovery_count":0}}"#
    }

    #[test]
    fn parses_each_server_event_as_a_typed_message() {
        let examples = [
            format!(r#"{{"v":1,"type":"hello","seq":1,"status":{}}}"#, minimal_status_json()),
            r#"{"v":1,"type":"ack","request_id":"metric-1","revision":5}"#.into(),
            r#"{"v":1,"type":"touch","seq":2,"phase":"down","x":10,"y":20}"#.into(),
            r#"{"v":1,"type":"button","seq":3,"index":1,"pressed":true}"#.into(),
            r#"{"v":1,"type":"page","seq":4,"page":"detail","previous_page":"overview","source":"touch"}"#.into(),
            r#"{"v":1,"type":"modal","seq":5,"open":true,"source":"touch","metric_index":0}"#.into(),
            format!(r#"{{"v":1,"type":"render","seq":6,"phase":"completed","revision":5,"status":{}}}"#, minimal_status_json()),
            format!(r#"{{"v":1,"type":"status","seq":7,"status":{}}}"#, minimal_status_json()),
        ];
        for example in examples {
            let event: DashboardServerMessage = serde_json::from_str(&example).unwrap();
            assert_eq!(event.version(), 1);
        }
    }

    #[test]
    fn outgoing_messages_are_versioned_and_bounded() {
        let patch = DashboardMetricPatch {
            value: Some("42".into()),
            ..Default::default()
        };
        let encoded = serde_json::to_string(&DashboardClientMessage::UpdateMetric {
            v: DASHBOARD_WS_VERSION,
            request_id: "sample_1",
            index: 0,
            patch: &patch,
        })
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&encoded).unwrap(),
            serde_json::json!({
                "type":"update_metric", "v":1, "request_id":"sample_1", "index":0, "patch":{"value":"42"}
            })
        );
        assert!(encoded.len() < MAX_DASHBOARD_WS_MESSAGE_BYTES);
    }

    #[test]
    fn rejects_empty_metric_patches_and_oversize_models_before_io() {
        assert!(DashboardMetricPatch::default().is_empty());
        let huge = Value::String("x".repeat(MAX_DASHBOARD_MODEL_BYTES));
        assert!(serde_json::to_vec(&huge).unwrap().len() > MAX_DASHBOARD_MODEL_BYTES);
        assert!(validate_request_id("bad request").is_err());
        assert!(validate_patch_string(Some(&"é".repeat(33)), 64, "value").is_err());
    }

    #[test]
    fn server_errors_are_terminal_safe() {
        let error = DashboardWebSocketError::Server {
            code: "bad\ncode".into(),
            message: "\x1b[2J\x1b]8;;https://example.invalid\x1b\\link\x1b]52;c;Zm9yZ2Vk\x07"
                .into(),
        }
        .to_string();
        assert!(!error.contains('\n'));
        assert!(!error.contains('\x1b'));
        assert!(!error.contains('\x07'));
        assert!(error.contains(r"bad\ncode"));
        assert!(error.contains(r"\u{1b}[2J"));
    }

    #[test]
    fn formats_ipv4_hostname_and_ipv6_urls() {
        assert_eq!(
            websocket_url("e1003.local", 80, "/api/ws/23456789ABCD"),
            "ws://e1003.local:80/api/ws/23456789ABCD"
        );
        assert_eq!(
            websocket_url("fe80::1", 8080, "/api/ws/23456789ABCD"),
            "ws://[fe80::1]:8080/api/ws/23456789ABCD"
        );
    }

    #[tokio::test]
    #[allow(clippy::result_large_err)]
    async fn fetches_capability_negotiates_protocol_and_round_trips_a_patch() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut token_socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                token_socket.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"GET /api/ws-token HTTP/1.1\r\n"));
            let body = r#"{"v":1,"path":"/api/ws/23456789ABCD","protocol":"e1003-dashboard.v1"}"#;
            token_socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            drop(token_socket);

            let (socket, _) = listener.accept().await.unwrap();
            let mut ws = accept_hdr_async(
                socket,
                |request: &tungstenite::handshake::server::Request,
                 mut response: tungstenite::handshake::server::Response| {
                    assert_eq!(request.uri().path(), "/api/ws/23456789ABCD");
                    assert_eq!(
                        request.headers()["sec-websocket-protocol"],
                        DASHBOARD_WS_PROTOCOL
                    );
                    response.headers_mut().insert(
                        "sec-websocket-protocol",
                        DASHBOARD_WS_PROTOCOL.parse().unwrap(),
                    );
                    Ok(response)
                },
            )
            .await
            .unwrap();
            ws.send(Message::text(format!(
                r#"{{"v":1,"type":"hello","seq":1,"status":{}}}"#,
                minimal_status_json()
            )))
            .await
            .unwrap();

            let subscribe = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let subscribe: Value = serde_json::from_str(subscribe.as_str()).unwrap();
            assert_eq!(subscribe["type"], "subscribe");

            let update = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let update: Value = serde_json::from_str(update.as_str()).unwrap();
            assert_eq!(update["type"], "update_metric");
            assert_eq!(update["index"], 2);
            assert_eq!(update["patch"]["value"], "87%");
            ws.send(Message::text(
                r#"{"v":1,"type":"ack","request_id":"metric_2","revision":9}"#,
            ))
            .await
            .unwrap();
        });

        let mut client =
            DashboardWebSocketClient::connect("127.0.0.1", address.port(), Duration::from_secs(5))
                .await
                .unwrap();
        client
            .subscribe(&DashboardSubscription::default())
            .await
            .unwrap();
        let patch = DashboardMetricPatch {
            value: Some("87%".into()),
            ..Default::default()
        };
        client.update_metric("metric_2", 2, &patch).await.unwrap();
        let accepted = client.wait_for_ack("metric_2").await.unwrap();
        assert_eq!(accepted.revision, 9);
        server.await.unwrap();
    }

    #[tokio::test]
    #[allow(clippy::result_large_err)]
    async fn setup_token_propagates_to_capability_and_websocket_upgrade() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut token_socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                token_socket.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("GET /api/ws-token HTTP/1.1\r\n"));
            assert_eq!(
                request
                    .lines()
                    .filter(|line| line.starts_with("Authorization:"))
                    .collect::<Vec<_>>(),
                ["Authorization: Bearer setup-token_123"]
            );
            let body = r#"{"v":1,"path":"/api/ws/23456789ABCD","protocol":"e1003-dashboard.v1"}"#;
            token_socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            drop(token_socket);

            let (socket, _) = listener.accept().await.unwrap();
            let mut ws = accept_hdr_async(
                socket,
                |request: &tungstenite::handshake::server::Request,
                 mut response: tungstenite::handshake::server::Response| {
                    assert_eq!(request.headers()["authorization"], "Bearer setup-token_123");
                    response.headers_mut().insert(
                        "sec-websocket-protocol",
                        DASHBOARD_WS_PROTOCOL.parse().unwrap(),
                    );
                    Ok(response)
                },
            )
            .await
            .unwrap();
            ws.close(None).await.unwrap();
        });

        let client = DashboardWebSocketClient::connect_with_token(
            "127.0.0.1",
            address.port(),
            "setup-token_123",
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let _ = client.close().await;
        server.await.unwrap();
    }
}

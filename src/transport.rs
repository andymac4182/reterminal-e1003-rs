//! Transport abstractions and the OpenDisplay LAN transport.
//!
//! OpenDisplay protocol 2.2 carries each LAN command or response as a two-byte
//! little-endian payload length followed by that payload. The complete wire
//! frame is capped at 4096 bytes, leaving at most 4094 payload bytes.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Block};
use async_trait::async_trait;
use openssl::error::ErrorStack;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};
use tokio_openssl::SslStream;
use zeroize::Zeroizing;

/// Default plaintext OpenDisplay LAN port.
pub const OD_LAN_TCP_PORT: u16 = 2446;

/// Default TLS-PSK OpenDisplay LAN port.
pub const OD_LAN_TLS_PORT: u16 = 2447;

/// Maximum complete LAN frame size, including the two-byte length prefix.
pub const OD_LAN_MAX_FRAME: usize = 4096;

/// Maximum OpenDisplay command/response payload carried by a LAN frame.
pub const OD_LAN_MAX_PAYLOAD: usize = OD_LAN_MAX_FRAME - 2;

/// PSK identity required by OpenDisplay firmware.
pub const OD_TLS_PSK_IDENTITY: &str = "opendisplay";

/// Label used to derive the TLS PSK from the device's AES-128 master key.
pub const OD_TLS_PSK_LABEL: &[u8] = b"opendisplay-tls-psk";

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const LENGTH_PREFIX_SIZE: usize = 2;

/// Errors produced by an OpenDisplay transport.
#[derive(Debug, Error)]
pub enum TransportError {
    /// An operation requiring a live connection was attempted while disconnected.
    #[error("transport is not connected")]
    NotConnected,

    /// A local or peer-supplied frame length violates the LAN protocol limit.
    #[error("invalid LAN frame payload length {length}; expected 1..={max}")]
    InvalidFrameLength { length: usize, max: usize },

    /// A bounded transport operation exceeded its deadline.
    #[error("{operation} timed out after {duration:?}")]
    Timeout {
        operation: &'static str,
        duration: Duration,
    },

    /// A TCP or stream I/O operation failed.
    #[error("{operation} failed: {source}")]
    Io {
        operation: &'static str,
        #[source]
        source: io::Error,
    },

    /// OpenSSL could not build the TLS client configuration.
    #[error("TLS setup failed: {0}")]
    TlsSetup(#[source] ErrorStack),

    /// The TLS-PSK handshake failed.
    #[error("TLS-PSK handshake failed: {0}")]
    TlsHandshake(#[source] openssl::ssl::Error),
}

/// Common command/response interface implemented by OpenDisplay transports.
#[async_trait]
pub trait Transport: Send {
    /// Establish the underlying connection. Calling this on a connected
    /// transport is a no-op.
    async fn connect(&mut self) -> Result<(), TransportError>;

    /// Close the underlying connection. Calling this while disconnected is a
    /// no-op.
    async fn disconnect(&mut self) -> Result<(), TransportError>;

    /// Whether this transport currently owns an open connection.
    fn is_connected(&self) -> bool;

    /// Maximum application payload accepted by [`Self::write_command`].
    fn max_frame(&self) -> usize;

    /// Whether the transport can deliberately trade reliability for throughput.
    /// TCP and TLS always return `false`.
    fn supports_write_without_response(&self) -> bool {
        false
    }

    /// Send one complete OpenDisplay command payload.
    async fn write_command(&mut self, payload: &[u8]) -> Result<(), TransportError>;

    /// Send a bulk-data command without a link-layer response when supported.
    /// Reliable transports use the normal write path; the OpenDisplay
    /// application-level ACK still provides flow control.
    async fn write_command_without_response(
        &mut self,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        self.write_command(payload).await
    }

    /// Read one complete OpenDisplay response payload.
    async fn read_response(
        &mut self,
        response_timeout: Duration,
    ) -> Result<Vec<u8>, TransportError>;

    /// Send a command and await its response on the same connection.
    async fn request(
        &mut self,
        payload: &[u8],
        response_timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        self.write_command(payload).await?;
        self.read_response(response_timeout).await
    }
}

enum LanSecurity {
    Plaintext,
    TlsPsk(Zeroizing<[u8; 16]>),
}

impl LanSecurity {
    fn uses_tls(&self) -> bool {
        matches!(self, Self::TlsPsk(_))
    }
}

enum LanStream {
    Plain(TcpStream),
    Tls(Pin<Box<SslStream<TcpStream>>>),
}

impl LanStream {
    async fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.write_all(bytes).await,
            Self::Tls(stream) => stream.as_mut().write_all(bytes).await,
        }
    }

    async fn read_exact(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.read_exact(bytes).await.map(|_| ()),
            Self::Tls(stream) => stream.as_mut().read_exact(bytes).await.map(|_| ()),
        }
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.shutdown().await,
            Self::Tls(stream) => stream.as_mut().shutdown().await,
        }
    }
}

/// Length-prefixed OpenDisplay transport over plaintext TCP or TLS 1.2 PSK.
pub struct LanTransport {
    host: String,
    port: u16,
    operation_timeout: Duration,
    security: LanSecurity,
    stream: Option<LanStream>,
}

impl fmt::Debug for LanTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LanTransport")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("operation_timeout", &self.operation_timeout)
            .field("tls", &self.security.uses_tls())
            .field("connected", &self.stream.is_some())
            .finish()
    }
}

impl LanTransport {
    /// Construct a plaintext transport using the default port, 2446.
    pub fn plaintext(host: impl Into<String>) -> Self {
        Self::plaintext_at(host, OD_LAN_TCP_PORT)
    }

    /// Construct a plaintext transport using an explicit port.
    pub fn plaintext_at(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            operation_timeout: DEFAULT_TIMEOUT,
            security: LanSecurity::Plaintext,
            stream: None,
        }
    }

    /// Construct a TLS-PSK transport from an already-derived 16-byte PSK,
    /// using the default port, 2447.
    pub fn tls_psk(host: impl Into<String>, psk: [u8; 16]) -> Self {
        Self::tls_psk_at(host, OD_LAN_TLS_PORT, psk)
    }

    /// Construct a TLS-PSK transport from an already-derived 16-byte PSK and
    /// an explicit port.
    pub fn tls_psk_at(host: impl Into<String>, port: u16, psk: [u8; 16]) -> Self {
        Self {
            host: host.into(),
            port,
            operation_timeout: DEFAULT_TIMEOUT,
            security: LanSecurity::TlsPsk(Zeroizing::new(psk)),
            stream: None,
        }
    }

    /// Construct a TLS-PSK transport from the device's AES-128 master key,
    /// using the default port, 2447.
    pub fn tls_master_key(host: impl Into<String>, master_key: &[u8; 16]) -> Self {
        Self::tls_master_key_at(host, OD_LAN_TLS_PORT, master_key)
    }

    /// Construct a TLS-PSK transport from the device's AES-128 master key and
    /// an explicit port.
    pub fn tls_master_key_at(host: impl Into<String>, port: u16, master_key: &[u8; 16]) -> Self {
        Self::tls_psk_at(host, port, derive_tls_psk(master_key))
    }

    /// Set the connect, handshake, write, and shutdown deadline.
    pub fn with_operation_timeout(mut self, operation_timeout: Duration) -> Self {
        self.operation_timeout = operation_timeout;
        self
    }

    /// Hostname or address configured for this transport.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// TCP port configured for this transport.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether this transport uses TLS-PSK rather than plaintext TCP.
    pub fn uses_tls(&self) -> bool {
        self.security.uses_tls()
    }

    async fn connect_tcp(&self) -> Result<TcpStream, TransportError> {
        let address = (self.host.as_str(), self.port);
        let stream = timeout(self.operation_timeout, TcpStream::connect(address))
            .await
            .map_err(|_| TransportError::Timeout {
                operation: "TCP connect",
                duration: self.operation_timeout,
            })?
            .map_err(|source| TransportError::Io {
                operation: "TCP connect",
                source,
            })?;

        stream
            .set_nodelay(true)
            .map_err(|source| TransportError::Io {
                operation: "configure TCP socket",
                source,
            })?;
        Ok(stream)
    }

    async fn wrap_tls(
        &self,
        tcp_stream: TcpStream,
        psk: &[u8; 16],
    ) -> Result<Pin<Box<SslStream<TcpStream>>>, TransportError> {
        let mut connector =
            SslConnector::builder(SslMethod::tls_client()).map_err(TransportError::TlsSetup)?;
        connector.set_verify(SslVerifyMode::NONE);
        connector
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(TransportError::TlsSetup)?;
        connector
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .map_err(TransportError::TlsSetup)?;
        connector
            .set_cipher_list("PSK")
            .map_err(TransportError::TlsSetup)?;

        // The callback outlives this method as part of the SSL context, so keep
        // a zeroizing copy of the derived key in the closure. OpenSSL requires
        // the identity buffer to contain a NUL-terminated C string.
        let callback_psk = Zeroizing::new(*psk);
        connector.set_psk_client_callback(move |_, _, identity_out, psk_out| {
            let identity = OD_TLS_PSK_IDENTITY.as_bytes();
            if identity_out.len() <= identity.len() || psk_out.len() < callback_psk.len() {
                return Ok(0);
            }
            identity_out[..identity.len()].copy_from_slice(identity);
            identity_out[identity.len()] = 0;
            psk_out[..callback_psk.len()].copy_from_slice(callback_psk.as_ref());
            Ok(callback_psk.len())
        });

        let connector = connector.build();
        let mut configuration = connector.configure().map_err(TransportError::TlsSetup)?;
        configuration.set_verify_hostname(false);
        let configuration = configuration.use_server_name_indication(false);
        let ssl = configuration
            .into_ssl(&self.host)
            .map_err(TransportError::TlsSetup)?;
        let mut stream =
            Box::pin(SslStream::new(ssl, tcp_stream).map_err(TransportError::TlsSetup)?);

        timeout(self.operation_timeout, stream.as_mut().connect())
            .await
            .map_err(|_| TransportError::Timeout {
                operation: "TLS-PSK handshake",
                duration: self.operation_timeout,
            })?
            .map_err(TransportError::TlsHandshake)?;

        Ok(stream)
    }

    fn stream_mut(&mut self) -> Result<&mut LanStream, TransportError> {
        self.stream.as_mut().ok_or(TransportError::NotConnected)
    }
}

#[async_trait]
impl Transport for LanTransport {
    async fn connect(&mut self) -> Result<(), TransportError> {
        if self.stream.is_some() {
            return Ok(());
        }

        let tcp_stream = self.connect_tcp().await?;
        let stream = match &self.security {
            LanSecurity::Plaintext => LanStream::Plain(tcp_stream),
            LanSecurity::TlsPsk(psk) => LanStream::Tls(self.wrap_tls(tcp_stream, psk).await?),
        };
        self.stream = Some(stream);
        Ok(())
    }

    async fn disconnect(&mut self) -> Result<(), TransportError> {
        let Some(mut stream) = self.stream.take() else {
            return Ok(());
        };

        timeout(self.operation_timeout, stream.shutdown())
            .await
            .map_err(|_| TransportError::Timeout {
                operation: "connection shutdown",
                duration: self.operation_timeout,
            })?
            .map_err(|source| TransportError::Io {
                operation: "connection shutdown",
                source,
            })
    }

    fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    fn max_frame(&self) -> usize {
        OD_LAN_MAX_PAYLOAD
    }

    async fn write_command(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        let frame = encode_frame(payload)?;
        let operation_timeout = self.operation_timeout;
        let result = {
            let stream = self.stream_mut()?;
            timeout(operation_timeout, stream.write_all(&frame)).await
        };

        match result {
            Err(_) => {
                // Tokio's write_all future may have written a prefix of the
                // frame before cancellation, so this connection is unusable.
                self.stream = None;
                Err(TransportError::Timeout {
                    operation: "LAN frame write",
                    duration: operation_timeout,
                })
            }
            Ok(Err(source)) => {
                // A failed write may have put only part of a frame on the wire;
                // discard the connection so it cannot be reused out of sync.
                self.stream = None;
                Err(TransportError::Io {
                    operation: "LAN frame write",
                    source,
                })
            }
            Ok(Ok(())) => Ok(()),
        }
    }

    async fn read_response(
        &mut self,
        response_timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        let deadline = Instant::now() + response_timeout;
        let mut prefix = [0_u8; LENGTH_PREFIX_SIZE];
        let header_result = {
            let stream = self.stream_mut()?;
            timeout(response_timeout, stream.read_exact(&mut prefix)).await
        };
        match header_result {
            Err(_) => {
                // read_exact is not cancellation-safe: one prefix byte may
                // already have been consumed when the deadline fires.
                self.stream = None;
                return Err(TransportError::Timeout {
                    operation: "LAN frame header read",
                    duration: response_timeout,
                });
            }
            Ok(Err(source)) => {
                self.stream = None;
                return Err(TransportError::Io {
                    operation: "LAN frame header read",
                    source,
                });
            }
            Ok(Ok(())) => {}
        }

        let length = match decode_frame_length(prefix) {
            Ok(length) => length,
            Err(error) => {
                // Protocol 2.2 requires dropping a client which sends a zero or
                // oversize length. Do not try to parse any subsequent bytes.
                self.stream = None;
                return Err(error);
            }
        };

        let mut payload = vec![0_u8; length];
        let body_timeout = deadline.saturating_duration_since(Instant::now());
        if body_timeout.is_zero() {
            self.stream = None;
            return Err(TransportError::Timeout {
                operation: "LAN frame body read",
                duration: response_timeout,
            });
        }
        let body_result = {
            let stream = self.stream_mut()?;
            // Header and body share one absolute response deadline. A peer
            // cannot double its allowance by delivering the prefix slowly.
            timeout(body_timeout, stream.read_exact(&mut payload)).await
        };
        match body_result {
            Err(_) => {
                // The stream may already contain part of the body and cannot be
                // safely reused after this deadline.
                self.stream = None;
                Err(TransportError::Timeout {
                    operation: "LAN frame body read",
                    duration: response_timeout,
                })
            }
            Ok(Err(source)) => {
                self.stream = None;
                Err(TransportError::Io {
                    operation: "LAN frame body read",
                    source,
                })
            }
            Ok(Ok(())) => Ok(payload),
        }
    }
}

/// Compatibility name matching py-opendisplay's LAN transport.
pub type TcpTransport = LanTransport;

/// Derive the TLS-only 16-byte PSK from an OpenDisplay AES-128 master key.
///
/// Firmware computes `AES-CMAC(master_key, "opendisplay-tls-psk")`. The
/// application-layer master key itself is never presented to the TLS stack.
pub fn derive_tls_psk(master_key: &[u8; 16]) -> [u8; 16] {
    aes_cmac_128(master_key, OD_TLS_PSK_LABEL)
}

// RFC 4493 AES-CMAC. Keeping this small primitive local avoids exposing a
// second key-bearing object and works with the same `aes` version used by the
// application-layer CCM implementation.
fn aes_cmac_128(key: &[u8; 16], message: &[u8]) -> [u8; 16] {
    let cipher = Aes128::new_from_slice(key).expect("AES-128 accepts every 16-byte key");

    let mut l = Block::default();
    cipher.encrypt_block(&mut l);
    let k1 = cmac_double(l.into());
    let k2 = cmac_double(k1);

    let block_count = message.len().div_ceil(16).max(1);
    let last_complete = !message.is_empty() && message.len().is_multiple_of(16);
    let mut last = [0_u8; 16];
    let last_start = (block_count - 1) * 16;
    let remainder = &message[last_start.min(message.len())..];
    last[..remainder.len()].copy_from_slice(remainder);
    if last_complete {
        xor_block(&mut last, &k1);
    } else {
        last[remainder.len()] = 0x80;
        xor_block(&mut last, &k2);
    }

    let mut state = [0_u8; 16];
    for chunk in message[..last_start.min(message.len())].chunks_exact(16) {
        xor_block(
            &mut state,
            chunk.try_into().expect("chunks_exact yields 16 bytes"),
        );
        let mut block = Block::from(state);
        cipher.encrypt_block(&mut block);
        state = block.into();
    }
    xor_block(&mut state, &last);
    let mut tag = Block::from(state);
    cipher.encrypt_block(&mut tag);
    tag.into()
}

fn cmac_double(input: [u8; 16]) -> [u8; 16] {
    let carry = input[0] & 0x80 != 0;
    let mut output = [0_u8; 16];
    for index in 0..16 {
        let next = input.get(index + 1).copied().unwrap_or(0);
        output[index] = (input[index] << 1) | (next >> 7);
    }
    if carry {
        // Rb for the GF(2^128) polynomial x^128 + x^7 + x^2 + x + 1.
        output[15] ^= 0x87;
    }
    output
}

fn xor_block(target: &mut [u8; 16], other: &[u8; 16]) {
    for (target_byte, other_byte) in target.iter_mut().zip(other) {
        *target_byte ^= other_byte;
    }
}

fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, TransportError> {
    validate_frame_length(payload.len())?;
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_SIZE + payload.len());
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

fn decode_frame_length(prefix: [u8; LENGTH_PREFIX_SIZE]) -> Result<usize, TransportError> {
    let length = u16::from_le_bytes(prefix) as usize;
    validate_frame_length(length)?;
    Ok(length)
}

fn validate_frame_length(length: usize) -> Result<(), TransportError> {
    if !(1..=OD_LAN_MAX_PAYLOAD).contains(&length) {
        return Err(TransportError::InvalidFrameLength {
            length,
            max: OD_LAN_MAX_PAYLOAD,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn tls_psk_derivation_matches_known_aes_cmac_vector() {
        let master_key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        assert_eq!(
            derive_tls_psk(&master_key),
            [
                0xf7, 0x2b, 0x0b, 0x50, 0x9e, 0xd9, 0x8c, 0x95, 0xad, 0xae, 0x5a, 0x4e, 0xc9, 0x40,
                0x25, 0x7e,
            ]
        );
    }

    #[test]
    fn aes_cmac_matches_rfc_4493_vectors() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        assert_eq!(
            aes_cmac_128(&key, b""),
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
                0x67, 0x46,
            ]
        );
        assert_eq!(
            aes_cmac_128(
                &key,
                &[
                    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73,
                    0x93, 0x17, 0x2a,
                ],
            ),
            [
                0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
                0x28, 0x7c,
            ]
        );
    }

    #[test]
    fn framing_uses_a_little_endian_length_prefix() {
        let payload = vec![0xa5; 0x0102];
        let frame = encode_frame(&payload).expect("valid frame");
        assert_eq!(&frame[..2], &[0x02, 0x01]);
        assert_eq!(&frame[2..], payload);
    }

    #[test]
    fn framing_accepts_the_exact_protocol_ceiling() {
        let payload = vec![0x5a; OD_LAN_MAX_PAYLOAD];
        let frame = encode_frame(&payload).expect("maximum frame is valid");
        assert_eq!(frame.len(), OD_LAN_MAX_FRAME);
        assert_eq!(decode_frame_length([0xfe, 0x0f]).unwrap(), 4094);
    }

    #[test]
    fn framing_rejects_empty_and_oversize_payloads() {
        for length in [0, OD_LAN_MAX_PAYLOAD + 1] {
            let error = validate_frame_length(length).unwrap_err();
            assert!(matches!(
                error,
                TransportError::InvalidFrameLength {
                    length: actual,
                    max: OD_LAN_MAX_PAYLOAD
                } if actual == length
            ));
        }
        assert!(decode_frame_length([0, 0]).is_err());
        assert!(decode_frame_length([0xff, 0x0f]).is_err());
    }

    #[tokio::test]
    async fn plaintext_transport_round_trips_one_framed_command() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut prefix = [0_u8; 2];
            socket.read_exact(&mut prefix).await.unwrap();
            assert_eq!(prefix, [3, 0]);
            let mut request = [0_u8; 3];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [0x43, 0x00, 0xa5]);

            socket.write_all(&[4, 0]).await.unwrap();
            socket.write_all(&[0x43, 0x80, 0x1a, 0x02]).await.unwrap();
        });

        let mut transport = LanTransport::plaintext_at("127.0.0.1", address.port());
        transport.connect().await.unwrap();
        let response = transport
            .request(&[0x43, 0x00, 0xa5], Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(response, [0x43, 0x80, 0x1a, 0x02]);
        transport.disconnect().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn invalid_peer_length_drops_the_connection() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(&[0xff, 0x0f]).await.unwrap();
        });

        let mut transport = LanTransport::plaintext_at("127.0.0.1", address.port());
        transport.connect().await.unwrap();
        let error = transport
            .read_response(Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            TransportError::InvalidFrameLength { length: 4095, .. }
        ));
        assert!(!transport.is_connected());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn frame_header_and_body_share_one_absolute_read_deadline() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            socket.write_all(&[1, 0]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            let _ = socket.write_all(&[0xa5]).await;
        });

        let mut transport = LanTransport::plaintext_at("127.0.0.1", address.port());
        transport.connect().await.unwrap();
        let error = transport
            .read_response(Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            TransportError::Timeout {
                operation: "LAN frame body read",
                duration
            } if duration == Duration::from_millis(100)
        ));
        assert!(!transport.is_connected());
        server.await.unwrap();
    }

    /// Opt-in smoke test for a real encrypted OpenDisplay device. The key is
    /// deliberately supplied only through the environment and is never stored
    /// in the repository:
    ///
    /// `OD_TEST_MASTER_KEY=<32 hex> OD_TEST_HOST=ODABC123.local cargo test \
    /// transport::tests::live_tls_psk_reads_firmware -- --ignored`
    #[tokio::test]
    #[ignore = "requires a live OpenDisplay device and OD_TEST_MASTER_KEY"]
    async fn live_tls_psk_reads_firmware() {
        let host = std::env::var("OD_TEST_HOST").unwrap_or_else(|_| "ODABC123.local".into());
        let key_hex = std::env::var("OD_TEST_MASTER_KEY")
            .expect("set OD_TEST_MASTER_KEY to the device's 32-hex-character key");
        let mut master_key = Zeroizing::new([0_u8; 16]);
        hex::decode_to_slice(key_hex.trim(), master_key.as_mut())
            .expect("OD_TEST_MASTER_KEY must contain exactly 32 hexadecimal characters");

        let mut transport = LanTransport::tls_master_key(host, &master_key)
            .with_operation_timeout(Duration::from_secs(15));
        transport.connect().await.unwrap();
        // READ_FW_VERSION (0x0043), command header encoded big-endian.
        let response = transport
            .request(&[0x00, 0x43], Duration::from_secs(5))
            .await
            .unwrap();
        assert!(response.starts_with(&[0x00, 0x43]) || response.starts_with(&[0x80, 0x43]));
        let _ = transport.disconnect().await;
    }
}

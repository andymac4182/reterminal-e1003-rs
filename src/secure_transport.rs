//! Authenticated OpenDisplay application-layer transport.
//!
//! [`SecureTransport`] wraps a plaintext transport (normally BLE), performs the
//! two-step OpenDisplay authentication exchange, and then presents ordinary
//! plaintext commands/responses to the rest of the crate while applying the
//! AES-CCM envelope on the wire.
//!
//! Do not wrap an OpenDisplay TLS-PSK LAN transport: firmware deliberately
//! bypasses application-layer CCM for that already-secure channel.

use std::fmt;
use std::io;
use std::time::Duration;

use async_trait::async_trait;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{
    CryptoError, CryptoSession, build_authenticate_step1, build_authenticate_step2,
    compute_challenge_response, generate_client_nonce, parse_authenticate_challenge,
    parse_authenticate_success,
};
use crate::transport::{Transport, TransportError};

const READ_FIRMWARE_COMMAND: u16 = 0x0043;
const DIRECT_WRITE_START_COMMAND: u16 = 0x0070;
const DIRECT_WRITE_DATA_COMMAND: u16 = 0x0071;
const DIRECT_WRITE_END_COMMAND: u16 = 0x0072;
const REFRESH_COMPLETE_COMMAND: u16 = 0x0073;
const REFRESH_TIMEOUT_COMMAND: u16 = 0x0074;

/// OpenDisplay's conservative encrypted BLE data frame is 185 bytes:
/// command(2) + nonce(16) + inner length(1) + data(154) + tag(12).
pub const SECURE_BLE_WIRE_FRAME: usize = 185;
/// Conservative plaintext command frame exposed to bulk upload code: the
/// 2-byte command plus 154 data bytes.
pub const SECURE_BLE_PLAINTEXT_FRAME: usize = 156;
/// Bytes added by the CCM envelope relative to a plaintext command frame.
pub const SECURE_ENVELOPE_OVERHEAD: usize = 16 + 1 + 12;
/// Default deadline for each authentication notification.
pub const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors specific to authentication and secure frame adaptation.
#[derive(Debug, Error)]
pub enum SecureTransportError {
    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error("secure command is {0} bytes; an OpenDisplay command needs a 2-byte opcode")]
    CommandTooShort(usize),

    #[error("secure transport is connected without an authenticated session")]
    NotAuthenticated,

    #[error(
        "encrypted frame is {actual} bytes, exceeding the underlying transport limit of {maximum}"
    )]
    EncryptedFrameTooLarge { actual: usize, maximum: usize },

    #[error("device requires authentication for command 0x{command:04x}")]
    AuthenticationRequired { command: u16 },

    #[error("device rejected command 0x{command:04x}: CCM integrity check failed")]
    DeviceIntegrityFailure { command: u16 },

    #[error(
        "received unauthenticated plaintext while awaiting command {expected}; only documented legacy control responses are permitted"
    )]
    UnexpectedPlaintextResponse { expected: ExpectedCommand },
}

/// A redacted command description used in errors without echoing peer bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedCommand {
    None,
    Command(u16),
}

impl fmt::Display for ExpectedCommand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("none"),
            Self::Command(command) => write!(formatter, "0x{command:04x}"),
        }
    }
}

/// A `Transport` adapter for OpenDisplay's BLE application-security protocol.
pub struct SecureTransport<T> {
    inner: T,
    master_key: Zeroizing<[u8; 16]>,
    session: Option<CryptoSession>,
    auth_timeout: Duration,
    nonce_generator: fn() -> [u8; 16],
    outstanding_command: Option<u16>,
}

impl<T> fmt::Debug for SecureTransport<T>
where
    T: fmt::Debug,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecureTransport")
            .field("inner", &self.inner)
            .field("master_key", &"[REDACTED]")
            .field("authenticated", &self.session.is_some())
            .field("auth_timeout", &self.auth_timeout)
            .field("outstanding_command", &self.outstanding_command)
            .finish()
    }
}

impl<T> SecureTransport<T>
where
    T: Transport,
{
    /// Wrap a plaintext transport with a 16-byte OpenDisplay master key.
    #[must_use]
    pub fn new(inner: T, master_key: [u8; 16]) -> Self {
        Self {
            inner,
            master_key: Zeroizing::new(master_key),
            session: None,
            auth_timeout: DEFAULT_AUTH_TIMEOUT,
            nonce_generator: generate_client_nonce,
            outstanding_command: None,
        }
    }

    /// Override the deadline for each authentication response.
    #[must_use]
    pub fn with_auth_timeout(mut self, auth_timeout: Duration) -> Self {
        self.auth_timeout = auth_timeout;
        self
    }

    /// Read-only access to the underlying transport.
    pub fn inner(&self) -> &T {
        &self.inner
    }

    /// Consume the adapter and recover the underlying transport.
    pub fn into_inner(self) -> T {
        self.inner
    }

    /// Whether a verified application-security session is active.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        self.session.is_some()
    }

    /// Connect the underlying transport and establish a verified session.
    pub async fn connect_secure(&mut self) -> Result<(), SecureTransportError> {
        if self.inner.is_connected() && self.session.is_some() {
            return Ok(());
        }
        if !self.inner.is_connected() {
            self.session = None;
            self.outstanding_command = None;
            self.inner.connect().await?;
        }

        if let Err(error) = self.authenticate().await {
            self.session = None;
            self.outstanding_command = None;
            // A half-completed auth exchange should never be reused. Preserve
            // the auth error even when link teardown also fails.
            let _ = self.inner.disconnect().await;
            return Err(error);
        }
        Ok(())
    }

    /// Discard session material and disconnect the underlying transport.
    pub async fn disconnect_secure(&mut self) -> Result<(), SecureTransportError> {
        self.session = None;
        self.outstanding_command = None;
        self.inner.disconnect().await?;
        Ok(())
    }

    /// Establish a fresh session on an already-connected transport.
    ///
    /// Authentication opcodes are always plaintext. Status 0x02 is retried
    /// once, matching py-opendisplay: firmware tears down the old session and
    /// returns a fresh challenge to the second request.
    pub async fn authenticate(&mut self) -> Result<(), SecureTransportError> {
        if !self.inner.is_connected() {
            return Err(TransportError::NotConnected.into());
        }
        self.session = None;
        self.outstanding_command = None;

        let challenge = {
            let mut challenge = None;
            for attempt in 0..2 {
                self.inner
                    .write_command(&build_authenticate_step1())
                    .await?;
                let response = self.inner.read_response(self.auth_timeout).await?;
                match parse_authenticate_challenge(&response) {
                    Ok(parsed) => {
                        challenge = Some(parsed);
                        break;
                    }
                    Err(CryptoError::SessionAlreadyExists) if attempt == 0 => {}
                    Err(error) => return Err(error.into()),
                }
            }
            challenge.ok_or(CryptoError::SessionAlreadyExists)?
        };

        let client_nonce = (self.nonce_generator)();
        let client_proof = compute_challenge_response(
            &self.master_key,
            &challenge.server_nonce,
            &client_nonce,
            &challenge.device_id,
        );
        let step_two = build_authenticate_step2(&client_nonce, &client_proof);
        self.inner.write_command(&step_two).await?;
        let response = self.inner.read_response(self.auth_timeout).await?;
        let server_proof = parse_authenticate_success(&response)?;
        self.session = Some(CryptoSession::establish(
            &self.master_key,
            &client_nonce,
            &challenge,
            &server_proof,
        )?);
        Ok(())
    }

    /// Encrypt and write a command using the reliable link-layer write mode.
    pub async fn write_secure_command(
        &mut self,
        plaintext: &[u8],
    ) -> Result<(), SecureTransportError> {
        self.write_encrypted(plaintext, false).await
    }

    /// Encrypt and write a command using WNR when the underlying transport
    /// supports it. The OpenDisplay application ACK remains unchanged.
    pub async fn write_secure_command_without_response(
        &mut self,
        plaintext: &[u8],
    ) -> Result<(), SecureTransportError> {
        self.write_encrypted(plaintext, true).await
    }

    async fn write_encrypted(
        &mut self,
        plaintext: &[u8],
        without_response: bool,
    ) -> Result<(), SecureTransportError> {
        if plaintext.len() < 2 {
            return Err(SecureTransportError::CommandTooShort(plaintext.len()));
        }

        let encrypted_len = plaintext.len().saturating_add(SECURE_ENVELOPE_OVERHEAD);
        let underlying_max = self.inner.max_frame();
        if encrypted_len > underlying_max {
            return Err(SecureTransportError::EncryptedFrameTooLarge {
                actual: encrypted_len,
                maximum: underlying_max,
            });
        }

        let command = u16::from_be_bytes([plaintext[0], plaintext[1]]);
        let session = self
            .session
            .as_mut()
            .ok_or(SecureTransportError::NotAuthenticated)?;
        // CryptoSession reserves/increments the counter before returning the
        // frame. If the link write fails, that nonce stays consumed.
        let encrypted = session.encrypt(command, &plaintext[2..])?;
        debug_assert_eq!(encrypted.len(), encrypted_len);

        let result = if without_response {
            self.inner.write_command_without_response(&encrypted).await
        } else {
            self.inner.write_command(&encrypted).await
        };
        if result.is_err() && !self.inner.is_connected() {
            self.session = None;
            self.outstanding_command = None;
        }
        result?;
        self.outstanding_command = Some(command);
        Ok(())
    }

    /// Read one response, authenticating all state-bearing data and preserving
    /// only firmware's command-specific legacy plaintext control frames.
    pub async fn read_secure_response(
        &mut self,
        response_timeout: Duration,
    ) -> Result<Vec<u8>, SecureTransportError> {
        if self.session.is_none() {
            return Err(SecureTransportError::NotAuthenticated);
        }
        let raw = match self.inner.read_response(response_timeout).await {
            Ok(raw) => raw,
            Err(error) => {
                if !self.inner.is_connected() {
                    self.session = None;
                    self.outstanding_command = None;
                }
                return Err(error.into());
            }
        };

        let expected = self.outstanding_command;

        // Authentication itself is intentionally performed directly on the
        // underlying transport above. READ_FIRMWARE is the only post-session
        // data response firmware documents as plaintext, and it is accepted
        // only while that exact command is outstanding.
        if expected == Some(READ_FIRMWARE_COMMAND)
            && response_command(&raw) == Some(READ_FIRMWARE_COMMAND)
        {
            self.outstanding_command = None;
            return Ok(raw);
        }

        if let Some(command) = matching_security_status(expected, &raw) {
            match raw[2] {
                0xfe => {
                    self.session = None;
                    self.outstanding_command = None;
                    return Err(SecureTransportError::AuthenticationRequired { command });
                }
                0xff => {
                    self.outstanding_command = None;
                    return Err(SecureTransportError::DeviceIntegrityFailure { command });
                }
                _ => unreachable!("matching_security_status checked the status byte"),
            }
        }

        // Legacy firmware leaves only direct-write ACK/NACK controls outside
        // CCM. Their byte encodings and command context are deliberately exact;
        // in particular, a short READ_CONFIG response can never enter here.
        if is_allowed_legacy_control(expected, &raw) {
            self.note_response(response_command(&raw));
            return Ok(raw);
        }

        // Do not use frame length as an authentication heuristic. Every other
        // response, including a sub-31-byte configuration chunk, must pass CCM.
        let (wire_command, payload) = match self
            .session
            .as_mut()
            .ok_or(SecureTransportError::NotAuthenticated)?
            .decrypt(&raw)
        {
            Ok(decrypted) => decrypted,
            Err(CryptoError::EncryptedFrameTooShort(_)) => {
                return Err(SecureTransportError::UnexpectedPlaintextResponse {
                    expected: expected.map_or(ExpectedCommand::None, ExpectedCommand::Command),
                });
            }
            Err(error) => return Err(error.into()),
        };
        self.note_response(Some(wire_command & 0x7fff));
        let mut plaintext = Vec::with_capacity(2 + payload.len());
        plaintext.extend_from_slice(&wire_command.to_be_bytes());
        plaintext.extend_from_slice(&payload);
        Ok(plaintext)
    }

    fn note_response(&mut self, response: Option<u16>) {
        self.outstanding_command = match (self.outstanding_command, response) {
            // READ_CONFIG is a multi-response transfer. Device parsing decides
            // when the declared byte count is complete; the adapter retains
            // this command context until the next write replaces it.
            (Some(0x0040), Some(0x0040)) => Some(0x0040),
            // A raw-frame transfer completes either automatically during the
            // data phase or after DIRECT_WRITE_END, then emits one refresh
            // completion/timeout notification.
            (
                Some(DIRECT_WRITE_DATA_COMMAND | DIRECT_WRITE_END_COMMAND),
                Some(DIRECT_WRITE_END_COMMAND),
            ) => Some(REFRESH_COMPLETE_COMMAND),
            (
                Some(REFRESH_COMPLETE_COMMAND),
                Some(REFRESH_COMPLETE_COMMAND | REFRESH_TIMEOUT_COMMAND),
            ) => None,
            _ => None,
        };
    }

    fn advertised_plaintext_frame_limit(&self) -> usize {
        self.inner
            .max_frame()
            .saturating_sub(SECURE_ENVELOPE_OVERHEAD)
            .min(SECURE_BLE_PLAINTEXT_FRAME)
    }
}

fn response_command(raw: &[u8]) -> Option<u16> {
    raw.get(..2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]) & 0x7fff)
}

fn matching_security_status(expected: Option<u16>, raw: &[u8]) -> Option<u16> {
    if raw.len() != 3 || !matches!(raw[2], 0xfe | 0xff) {
        return None;
    }
    let command = response_command(raw)?;
    (Some(command) == expected).then_some(command)
}

fn is_direct_write(command: u16) -> bool {
    matches!(
        command,
        DIRECT_WRITE_START_COMMAND | DIRECT_WRITE_DATA_COMMAND | DIRECT_WRITE_END_COMMAND
    )
}

fn is_allowed_legacy_control(expected: Option<u16>, raw: &[u8]) -> bool {
    let Some(expected) = expected.filter(|command| is_direct_write(*command)) else {
        return false;
    };

    // Exact two-byte positive ACK. DIRECT_WRITE_DATA may auto-complete as END
    // when the configured framebuffer size has arrived.
    if raw.len() == 2 {
        if raw == expected.to_be_bytes() {
            return true;
        }
        if expected == DIRECT_WRITE_DATA_COMMAND && raw == DIRECT_WRITE_END_COMMAND.to_be_bytes() {
            return true;
        }
        // Legacy short NACK: 0xff followed by the low command byte.
        return raw == [0xff, expected as u8];
    }

    // Documented legacy direct-write integrity NACK. This is an exact wire
    // value rather than a general short-frame exemption.
    expected == DIRECT_WRITE_DATA_COMMAND && raw == [0xff, 0x81, 0x06, 0x00]
}

#[async_trait]
impl<T> Transport for SecureTransport<T>
where
    T: Transport,
{
    async fn connect(&mut self) -> Result<(), TransportError> {
        self.connect_secure()
            .await
            .map_err(|error| adapt_error("secure transport connect/authenticate", error))
    }

    async fn disconnect(&mut self) -> Result<(), TransportError> {
        self.disconnect_secure()
            .await
            .map_err(|error| adapt_error("secure transport disconnect", error))
    }

    fn is_connected(&self) -> bool {
        self.inner.is_connected() && self.session.is_some()
    }

    /// Conservative bulk-transfer planning limit.
    ///
    /// This intentionally reports 156 bytes for a 244-byte BLE transport so
    /// generic image upload code chooses py-opendisplay's 154-byte encrypted
    /// data chunks. It is not the hard per-command ceiling: configuration writes
    /// use firmware-mandated 200-byte data chunks (204-byte first command), and
    /// [`Self::write_command`] accepts those while their command length plus the
    /// 29-byte envelope still fits the underlying transport.
    fn max_frame(&self) -> usize {
        self.advertised_plaintext_frame_limit()
    }

    fn supports_write_without_response(&self) -> bool {
        self.inner.supports_write_without_response()
    }

    async fn write_command(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        self.write_secure_command(payload)
            .await
            .map_err(|error| adapt_error("secure command write", error))
    }

    async fn write_command_without_response(
        &mut self,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        self.write_secure_command_without_response(payload)
            .await
            .map_err(|error| adapt_error("secure WNR command write", error))
    }

    async fn read_response(
        &mut self,
        response_timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        self.read_secure_response(response_timeout)
            .await
            .map_err(|error| adapt_error("secure response read", error))
    }
}

fn adapt_error(operation: &'static str, error: SecureTransportError) -> TransportError {
    TransportError::Io {
        operation,
        source: io::Error::new(io::ErrorKind::InvalidData, error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use crate::crypto::{
        AuthChallenge, HOST_TX_COUNTER_BASE, compute_server_proof, derive_session_id,
        derive_session_key, encrypt_command,
    };

    use super::*;

    const MASTER_KEY: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const CLIENT_NONCE: [u8; 16] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f,
    ];
    const SERVER_NONCE: [u8; 16] = [
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
        0x2f,
    ];
    const DEVICE_ID: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

    #[derive(Debug)]
    struct MockTransport {
        connected: bool,
        maximum_frame: usize,
        wnr_supported: bool,
        responses: VecDeque<Vec<u8>>,
        writes: Vec<(Vec<u8>, bool)>,
    }

    impl MockTransport {
        fn new(responses: impl IntoIterator<Item = Vec<u8>>) -> Self {
            Self {
                connected: false,
                maximum_frame: 244,
                wnr_supported: true,
                responses: responses.into_iter().collect(),
                writes: Vec::new(),
            }
        }
    }

    #[async_trait]
    impl Transport for MockTransport {
        async fn connect(&mut self) -> Result<(), TransportError> {
            self.connected = true;
            Ok(())
        }

        async fn disconnect(&mut self) -> Result<(), TransportError> {
            self.connected = false;
            Ok(())
        }

        fn is_connected(&self) -> bool {
            self.connected
        }

        fn max_frame(&self) -> usize {
            self.maximum_frame
        }

        fn supports_write_without_response(&self) -> bool {
            self.wnr_supported
        }

        async fn write_command(&mut self, payload: &[u8]) -> Result<(), TransportError> {
            if !self.connected {
                return Err(TransportError::NotConnected);
            }
            self.writes.push((payload.to_vec(), false));
            Ok(())
        }

        async fn write_command_without_response(
            &mut self,
            payload: &[u8],
        ) -> Result<(), TransportError> {
            if !self.connected {
                return Err(TransportError::NotConnected);
            }
            self.writes.push((payload.to_vec(), true));
            Ok(())
        }

        async fn read_response(
            &mut self,
            _response_timeout: Duration,
        ) -> Result<Vec<u8>, TransportError> {
            self.responses
                .pop_front()
                .ok_or_else(|| TransportError::Io {
                    operation: "mock response",
                    source: io::Error::new(io::ErrorKind::UnexpectedEof, "no queued response"),
                })
        }
    }

    fn fixed_client_nonce() -> [u8; 16] {
        CLIENT_NONCE
    }

    fn auth_challenge() -> AuthChallenge {
        AuthChallenge {
            server_nonce: SERVER_NONCE,
            device_id: DEVICE_ID,
        }
    }

    fn session_material() -> ([u8; 16], [u8; 8], [u8; 16]) {
        let key = derive_session_key(&MASTER_KEY, &CLIENT_NONCE, &SERVER_NONCE, &DEVICE_ID);
        let id = derive_session_id(&key, &CLIENT_NONCE, &SERVER_NONCE);
        let proof = compute_server_proof(&key, &SERVER_NONCE, &CLIENT_NONCE, &DEVICE_ID);
        (key, id, proof)
    }

    fn challenge_frame() -> Vec<u8> {
        let mut response = vec![0x00, 0x50, 0x00];
        response.extend_from_slice(&SERVER_NONCE);
        response.extend_from_slice(&DEVICE_ID);
        response
    }

    fn success_frame(proof: &[u8; 16]) -> Vec<u8> {
        let mut response = vec![0x00, 0x50, 0x00];
        response.extend_from_slice(proof);
        response
    }

    fn secure_mock(
        extra_responses: impl IntoIterator<Item = Vec<u8>>,
    ) -> SecureTransport<MockTransport> {
        let (_, _, proof) = session_material();
        let responses = [challenge_frame(), success_frame(&proof)]
            .into_iter()
            .chain(extra_responses);
        let mut secure = SecureTransport::new(MockTransport::new(responses), MASTER_KEY);
        secure.nonce_generator = fixed_client_nonce;
        secure
    }

    #[tokio::test]
    async fn plaintext_auth_transcript_then_ccm_request_response() {
        let (session_key, session_id, _) = session_material();
        let encrypted_response =
            encrypt_command(&session_key, &session_id, 0, 0x0040, b"config").unwrap();
        let mut secure = secure_mock([encrypted_response]);
        secure.connect_secure().await.unwrap();

        assert!(secure.is_authenticated());
        assert_eq!(secure.inner().writes[0].0, build_authenticate_step1());
        let challenge = auth_challenge();
        let client_proof = compute_challenge_response(
            &MASTER_KEY,
            &challenge.server_nonce,
            &CLIENT_NONCE,
            &challenge.device_id,
        );
        assert_eq!(
            secure.inner().writes[1].0,
            build_authenticate_step2(&CLIENT_NONCE, &client_proof)
        );

        secure.write_secure_command(&[0x00, 0x40]).await.unwrap();
        let expected =
            encrypt_command(&session_key, &session_id, HOST_TX_COUNTER_BASE, 0x0040, &[]).unwrap();
        assert_eq!(secure.inner().writes[2], (expected, false));
        assert_eq!(
            secure
                .read_secure_response(Duration::from_secs(1))
                .await
                .unwrap(),
            b"\x00\x40config"
        );
    }

    #[tokio::test]
    async fn existing_session_status_is_retried_once() {
        let (_, _, proof) = session_material();
        let responses = [
            vec![0x00, 0x50, 0x02],
            challenge_frame(),
            success_frame(&proof),
        ];
        let mut secure = SecureTransport::new(MockTransport::new(responses), MASTER_KEY);
        secure.nonce_generator = fixed_client_nonce;
        secure.connect_secure().await.unwrap();

        let step_one_count = secure
            .inner()
            .writes
            .iter()
            .filter(|(frame, _)| frame.as_slice() == build_authenticate_step1())
            .count();
        assert_eq!(step_one_count, 2);
        assert_eq!(secure.inner().writes.len(), 3);
    }

    #[tokio::test]
    async fn bad_server_proof_disconnects_and_never_activates_session() {
        let responses = [challenge_frame(), success_frame(&[0xff; 16])];
        let mut secure = SecureTransport::new(MockTransport::new(responses), MASTER_KEY);
        secure.nonce_generator = fixed_client_nonce;
        assert!(matches!(
            secure.connect_secure().await,
            Err(SecureTransportError::Crypto(
                CryptoError::ServerProofMismatch
            ))
        ));
        assert!(!secure.is_authenticated());
        assert!(!secure.inner().connected);
    }

    #[tokio::test]
    async fn command_matched_legacy_direct_write_controls_pass_through() {
        let mut secure = secure_mock([
            vec![0x00, 0x71],
            vec![0xff, 0x70],
            vec![0xff, 0x81, 0x06, 0x00],
        ]);
        secure.connect_secure().await.unwrap();

        for (command, expected) in [
            (vec![0x00, 0x71], vec![0x00, 0x71]),
            (vec![0x00, 0x70], vec![0xff, 0x70]),
            (vec![0x00, 0x71], vec![0xff, 0x81, 0x06, 0x00]),
        ] {
            secure.write_secure_command(&command).await.unwrap();
            assert_eq!(
                secure
                    .read_secure_response(Duration::from_secs(1))
                    .await
                    .unwrap(),
                expected
            );
        }
    }

    #[tokio::test]
    async fn command_matched_firmware_response_remains_plaintext() {
        let mut firmware = vec![0x00, 0x43, 0x02, 0x1a, 36];
        firmware.extend_from_slice(b"0123456789abcdef0123456789abcdefabcd");
        assert!(firmware.len() > crate::crypto::ENCRYPTED_FRAME_MIN_LEN);
        let mut secure = secure_mock([firmware.clone()]);
        secure.connect_secure().await.unwrap();
        secure
            .write_secure_command(&READ_FIRMWARE_COMMAND.to_be_bytes())
            .await
            .unwrap();

        assert_eq!(
            secure
                .read_secure_response(Duration::from_secs(1))
                .await
                .unwrap(),
            firmware
        );
    }

    #[tokio::test]
    async fn forged_sub_minimum_read_config_chunk_is_rejected_as_plaintext() {
        let forged = vec![0x00, 0x40, 0x00, 0x00, 0x08, 0x00, 0xde, 0xad];
        assert!(forged.len() < crate::crypto::ENCRYPTED_FRAME_MIN_LEN);
        let mut secure = secure_mock([forged]);
        secure.connect_secure().await.unwrap();
        secure
            .write_secure_command(&0x0040_u16.to_be_bytes())
            .await
            .unwrap();

        assert!(matches!(
            secure.read_secure_response(Duration::from_secs(1)).await,
            Err(SecureTransportError::UnexpectedPlaintextResponse {
                expected: ExpectedCommand::Command(0x0040)
            })
        ));
        assert!(secure.is_authenticated());
    }

    #[tokio::test]
    async fn legacy_plaintext_control_for_wrong_command_is_rejected() {
        let mut secure = secure_mock([vec![0x00, 0x71]]);
        secure.connect_secure().await.unwrap();
        secure
            .write_secure_command(&DIRECT_WRITE_START_COMMAND.to_be_bytes())
            .await
            .unwrap();
        assert!(matches!(
            secure.read_secure_response(Duration::from_secs(1)).await,
            Err(SecureTransportError::UnexpectedPlaintextResponse {
                expected: ExpectedCommand::Command(DIRECT_WRITE_START_COMMAND)
            })
        ));
    }

    #[tokio::test]
    async fn three_byte_security_statuses_are_never_treated_as_acks() {
        let mut required = secure_mock([vec![0x00, 0x41, 0xfe]]);
        required.connect_secure().await.unwrap();
        required.write_secure_command(&[0x00, 0x41]).await.unwrap();
        assert!(matches!(
            required.read_secure_response(Duration::from_secs(1)).await,
            Err(SecureTransportError::AuthenticationRequired { command: 0x0041 })
        ));
        assert!(!required.is_authenticated());

        let mut integrity = secure_mock([vec![0x00, 0x41, 0xff]]);
        integrity.connect_secure().await.unwrap();
        integrity.write_secure_command(&[0x00, 0x41]).await.unwrap();
        assert!(matches!(
            integrity.read_secure_response(Duration::from_secs(1)).await,
            Err(SecureTransportError::DeviceIntegrityFailure { command: 0x0041 })
        ));
        assert!(integrity.is_authenticated());
    }

    #[tokio::test]
    async fn wnr_is_preserved_and_each_retransmission_gets_a_new_nonce() {
        let mut secure = secure_mock([]);
        secure.connect_secure().await.unwrap();
        assert!(secure.supports_write_without_response());

        secure
            .write_secure_command_without_response(b"\x00\x71same")
            .await
            .unwrap();
        secure
            .write_secure_command_without_response(b"\x00\x71same")
            .await
            .unwrap();
        let first = &secure.inner().writes[2];
        let second = &secure.inner().writes[3];
        assert!(first.1 && second.1);
        assert_eq!(&first.0[10..18], &HOST_TX_COUNTER_BASE.to_be_bytes());
        assert_eq!(&second.0[10..18], &(HOST_TX_COUNTER_BASE + 1).to_be_bytes());
        assert_ne!(first.0, second.0);
    }

    #[tokio::test]
    async fn advertised_frame_limit_yields_upstream_154_byte_data_chunks() {
        let mut secure = secure_mock([]);
        secure.connect_secure().await.unwrap();
        assert_eq!(secure.max_frame(), SECURE_BLE_PLAINTEXT_FRAME);
        assert_eq!(secure.max_frame() - 2, 154);

        // Config writes are reliable and may be larger than the conservative
        // bulk-data recommendation while still fitting the real GATT ceiling.
        let config_command = vec![0x41; 202];
        secure.write_secure_command(&config_command).await.unwrap();
        assert_eq!(secure.inner().writes.last().unwrap().0.len(), 231);

        let oversized = vec![0x71; 216]; // encrypted length 245 > 244
        assert!(matches!(
            secure.write_secure_command(&oversized).await,
            Err(SecureTransportError::EncryptedFrameTooLarge {
                actual: 245,
                maximum: 244,
            })
        ));
    }

    #[test]
    fn debug_output_redacts_master_key() {
        let secure = SecureTransport::new(MockTransport::new([]), [0xa5; 16]);
        let debug = format!("{secure:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("165"));
    }
}

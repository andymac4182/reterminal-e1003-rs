//! OpenDisplay application-layer authentication and AES-CCM framing.
//!
//! This is the security envelope used on encrypted BLE sessions (and on a
//! plaintext LAN connection when firmware is configured to require it). It must
//! not be layered on top of OpenDisplay's TLS-PSK LAN transport.

use std::fmt;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Block};
use ccm::aead::AeadInPlace;
use ccm::consts::{U12, U13};
use ccm::{Ccm, Nonce, Tag};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Two-byte big-endian opcode used by both authentication steps.
pub const AUTHENTICATE_COMMAND: u16 = 0x0050;
/// Device ID used by firmware that predates the extended challenge response.
pub const DEFAULT_DEVICE_ID: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
/// Full nonce carried in an encrypted OpenDisplay envelope.
pub const FULL_NONCE_LEN: usize = 16;
/// CCM nonce length. The protocol takes bytes 3..16 from the full nonce.
pub const CCM_NONCE_LEN: usize = 13;
/// Authentication-tag length selected by OpenDisplay firmware.
pub const CCM_TAG_LEN: usize = 12;
/// Smallest encrypted envelope: command + nonce + inner length byte + tag.
pub const ENCRYPTED_FRAME_MIN_LEN: usize = 2 + FULL_NONCE_LEN + 1 + CCM_TAG_LEN;
/// Inner payload length is encoded in one byte.
pub const MAX_ENCRYPTED_PAYLOAD_LEN: usize = u8::MAX as usize;
/// Host commands occupy the upper half of the 64-bit nonce-counter space.
///
/// OpenDisplay firmware starts its independent response counter at zero under
/// the same session key and ID. Starting host traffic here prevents practical
/// cross-direction AES-CCM nonce reuse while remaining a strictly increasing
/// counter accepted by protocol 2.2 firmware's unbounded forward window.
pub const HOST_TX_COUNTER_BASE: u64 = 1_u64 << 63;

const SESSION_KDF_LABEL: &[u8] = b"OpenDisplay session";
const RX_WINDOW_BITS: u64 = 256;
const RX_WINDOW_WORDS: usize = (RX_WINDOW_BITS / 64) as usize;

type Aes128Ccm = Ccm<Aes128, U12, U13>;

/// Parsed step-one authentication challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthChallenge {
    pub server_nonce: [u8; 16],
    pub device_id: [u8; 4],
}

/// Errors from authentication, key derivation, and encrypted framing.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("{context} response is too short: {actual} bytes (need at least {minimum})")]
    ResponseTooShort {
        context: &'static str,
        actual: usize,
        minimum: usize,
    },

    #[error("authentication response echoed unexpected command 0x{0:04x}")]
    UnexpectedAuthEcho(u16),

    #[error("device already has an active authentication session")]
    SessionAlreadyExists,

    #[error("device does not have encryption configured")]
    EncryptionNotConfigured,

    #[error("authentication failed: wrong encryption key")]
    WrongKey,

    #[error("authentication rate limit exceeded; wait before retrying")]
    RateLimited,

    #[error("authentication failed with status 0x{0:02x}")]
    AuthenticationFailed(u8),

    #[error("device failed mutual authentication (server proof mismatch)")]
    ServerProofMismatch,

    #[error("encrypted payload is {0} bytes; maximum is 255")]
    PayloadTooLong(usize),

    #[error("encrypted response is too short: {0} bytes")]
    EncryptedFrameTooShort(usize),

    #[error("AES-CCM authentication tag verification failed")]
    IntegrityCheckFailed,

    #[error("decrypted payload declares {declared} bytes but only {available} are present")]
    InvalidPayloadLength { declared: usize, available: usize },

    #[error("the session transmit nonce counter is exhausted")]
    CounterExhausted,

    #[error("encrypted response used a different session identifier")]
    ResponseSessionMismatch,

    #[error("encrypted response replayed counter {counter}")]
    ResponseReplay { counter: u64 },

    #[error("encrypted response counter {counter} is older than replay window at {highest}")]
    ResponseCounterTooOld { counter: u64, highest: u64 },
}

/// Compute AES-128-CMAC according to RFC 4493.
///
/// Implemented locally over `aes` so the application and TLS KDF can share the
/// same AES 0.8/cipher 0.4 stack without pulling in an incompatible CMAC major
/// version.
#[must_use]
pub fn aes_cmac(key: &[u8; 16], message: &[u8]) -> [u8; 16] {
    let cipher = Aes128::new_from_slice(key).expect("AES-128 keys are always 16 bytes");

    let mut zero = [0u8; 16];
    encrypt_block(&cipher, &mut zero);
    let mut k1 = cmac_double(zero);
    let mut k2 = cmac_double(k1);

    let complete_last_block = !message.is_empty() && message.len().is_multiple_of(16);
    let block_count = if message.is_empty() {
        1
    } else {
        message.len().div_ceil(16)
    };

    let mut state = [0u8; 16];
    for block in message.chunks_exact(16).take(block_count.saturating_sub(1)) {
        xor_block(&mut state, block);
        encrypt_block(&cipher, &mut state);
    }

    let mut last = [0u8; 16];
    if complete_last_block {
        let start = (block_count - 1) * 16;
        last.copy_from_slice(&message[start..start + 16]);
        xor_block(&mut last, &k1);
    } else {
        let start = (block_count - 1) * 16;
        let remainder = &message[start.min(message.len())..];
        last[..remainder.len()].copy_from_slice(remainder);
        last[remainder.len()] = 0x80;
        xor_block(&mut last, &k2);
    }

    xor_block(&mut state, &last);
    encrypt_block(&cipher, &mut state);
    let tag = state;

    zero.zeroize();
    k1.zeroize();
    k2.zeroize();
    last.zeroize();
    state.zeroize();
    tag
}

/// Encrypt one 16-byte block with AES-128-ECB for the final KDF step.
#[must_use]
pub fn aes_ecb_encrypt(key: &[u8; 16], plaintext: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new_from_slice(key).expect("AES-128 keys are always 16 bytes");
    let mut output = *plaintext;
    encrypt_block(&cipher, &mut output);
    output
}

fn encrypt_block(cipher: &Aes128, bytes: &mut [u8; 16]) {
    let mut block = Block::clone_from_slice(bytes);
    cipher.encrypt_block(&mut block);
    bytes.copy_from_slice(&block);
    block.as_mut_slice().zeroize();
}

fn xor_block(destination: &mut [u8; 16], source: &[u8]) {
    debug_assert_eq!(source.len(), 16);
    for (left, &right) in destination.iter_mut().zip(source) {
        *left ^= right;
    }
}

fn cmac_double(input: [u8; 16]) -> [u8; 16] {
    let carry = input[0] >> 7;
    let mut output = [0u8; 16];
    for index in 0..15 {
        output[index] = (input[index] << 1) | (input[index + 1] >> 7);
    }
    output[15] = input[15] << 1;
    if carry != 0 {
        output[15] ^= 0x87;
    }
    output
}

/// Derive the per-session AES-128 key exactly as OpenDisplay firmware does.
#[must_use]
pub fn derive_session_key(
    master_key: &[u8; 16],
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 16],
    device_id: &[u8; 4],
) -> [u8; 16] {
    let mut input = Vec::with_capacity(
        SESSION_KDF_LABEL.len() + 1 + device_id.len() + client_nonce.len() + server_nonce.len() + 2,
    );
    input.extend_from_slice(SESSION_KDF_LABEL);
    input.push(0);
    input.extend_from_slice(device_id);
    input.extend_from_slice(client_nonce);
    input.extend_from_slice(server_nonce);
    input.extend_from_slice(&[0x00, 0x80]);

    let mut intermediate = aes_cmac(master_key, &input);
    let mut final_input = [0u8; 16];
    final_input[..8].copy_from_slice(&1u64.to_be_bytes());
    final_input[8..].copy_from_slice(&intermediate[..8]);
    let result = aes_ecb_encrypt(master_key, &final_input);

    intermediate.zeroize();
    final_input.zeroize();
    input.zeroize();
    result
}

/// Derive the 8-byte session identifier placed at the start of every nonce.
#[must_use]
pub fn derive_session_id(
    session_key: &[u8; 16],
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 16],
) -> [u8; 8] {
    let mut input = [0u8; 32];
    input[..16].copy_from_slice(client_nonce);
    input[16..].copy_from_slice(server_nonce);
    let mut mac = aes_cmac(session_key, &input);
    let mut session_id = [0u8; 8];
    session_id.copy_from_slice(&mac[..8]);
    input.zeroize();
    mac.zeroize();
    session_id
}

/// Compute the client proof sent in authentication step two.
#[must_use]
pub fn compute_challenge_response(
    master_key: &[u8; 16],
    server_nonce: &[u8; 16],
    client_nonce: &[u8; 16],
    device_id: &[u8; 4],
) -> [u8; 16] {
    let mut input = [0u8; 36];
    input[..16].copy_from_slice(server_nonce);
    input[16..32].copy_from_slice(client_nonce);
    input[32..].copy_from_slice(device_id);
    let result = aes_cmac(master_key, &input);
    input.zeroize();
    result
}

/// Compute the device proof returned after successful authentication.
#[must_use]
pub fn compute_server_proof(
    session_key: &[u8; 16],
    server_nonce: &[u8; 16],
    client_nonce: &[u8; 16],
    device_id: &[u8; 4],
) -> [u8; 16] {
    let mut input = [0u8; 36];
    input[..16].copy_from_slice(server_nonce);
    input[16..32].copy_from_slice(client_nonce);
    input[32..].copy_from_slice(device_id);
    let result = aes_cmac(session_key, &input);
    input.zeroize();
    result
}

/// Verify the mutual-authentication proof in constant time.
#[must_use]
pub fn verify_server_proof(
    session_key: &[u8; 16],
    server_nonce: &[u8; 16],
    client_nonce: &[u8; 16],
    device_id: &[u8; 4],
    provided_proof: &[u8; 16],
) -> bool {
    let mut expected = compute_server_proof(session_key, server_nonce, client_nonce, device_id);
    let verified = openssl::memcmp::eq(&expected, provided_proof);
    expected.zeroize();
    verified
}

/// Generate a cryptographically secure 16-byte client nonce.
#[must_use]
pub fn generate_client_nonce() -> [u8; 16] {
    rand::random()
}

/// Step one: request a fresh server nonce.
#[must_use]
pub const fn build_authenticate_step1() -> [u8; 3] {
    [0x00, 0x50, 0x00]
}

/// Step two: send the client nonce and CMAC proof.
#[must_use]
pub fn build_authenticate_step2(
    client_nonce: &[u8; 16],
    challenge_response: &[u8; 16],
) -> [u8; 34] {
    let mut command = [0u8; 34];
    command[..2].copy_from_slice(&AUTHENTICATE_COMMAND.to_be_bytes());
    command[2..18].copy_from_slice(client_nonce);
    command[18..].copy_from_slice(challenge_response);
    command
}

/// Parse old (19-byte) and new (23-byte) authentication challenges.
pub fn parse_authenticate_challenge(data: &[u8]) -> Result<AuthChallenge, CryptoError> {
    let status = parse_auth_header(data, "authentication challenge")?;
    match status {
        0x00 => {}
        0x02 => return Err(CryptoError::SessionAlreadyExists),
        0x03 => return Err(CryptoError::EncryptionNotConfigured),
        0x04 => return Err(CryptoError::RateLimited),
        other => return Err(CryptoError::AuthenticationFailed(other)),
    }

    if data.len() < 19 {
        return Err(CryptoError::ResponseTooShort {
            context: "authentication challenge",
            actual: data.len(),
            minimum: 19,
        });
    }
    let server_nonce = data[3..19]
        .try_into()
        .expect("challenge nonce length was checked");
    let device_id = data
        .get(19..23)
        .map(|bytes| {
            bytes
                .try_into()
                .expect("device ID slice is exactly four bytes")
        })
        .unwrap_or(DEFAULT_DEVICE_ID);
    Ok(AuthChallenge {
        server_nonce,
        device_id,
    })
}

/// Parse authentication step two and return the device's 16-byte proof.
pub fn parse_authenticate_success(data: &[u8]) -> Result<[u8; 16], CryptoError> {
    let status = parse_auth_header(data, "authentication success")?;
    match status {
        0x00 => {}
        0x01 => return Err(CryptoError::WrongKey),
        0x04 => return Err(CryptoError::RateLimited),
        other => return Err(CryptoError::AuthenticationFailed(other)),
    }

    if data.len() < 19 {
        return Err(CryptoError::ResponseTooShort {
            context: "authentication success",
            actual: data.len(),
            minimum: 19,
        });
    }
    Ok(data[3..19]
        .try_into()
        .expect("server proof length was checked"))
}

fn parse_auth_header(data: &[u8], context: &'static str) -> Result<u8, CryptoError> {
    if data.len() < 2 {
        return Err(CryptoError::ResponseTooShort {
            context,
            actual: data.len(),
            minimum: 2,
        });
    }
    let echo = u16::from_be_bytes([data[0], data[1]]);
    if echo != AUTHENTICATE_COMMAND && echo != (AUTHENTICATE_COMMAND | 0x8000) {
        return Err(CryptoError::UnexpectedAuthEcho(echo));
    }
    data.get(2).copied().ok_or(CryptoError::ResponseTooShort {
        context,
        actual: data.len(),
        minimum: 3,
    })
}

/// Build the 16-byte envelope nonce: session ID followed by a big-endian counter.
#[must_use]
pub fn get_nonce(session_id: &[u8; 8], counter: u64) -> [u8; 16] {
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(session_id);
    nonce[8..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// Encrypt one command with an explicit counter.
///
/// The caller must never reuse `(session_key, session_id, counter)`, including
/// for retransmissions. Prefer [`CryptoSession::encrypt`] for stateful use.
pub fn encrypt_command(
    session_key: &[u8; 16],
    session_id: &[u8; 8],
    counter: u64,
    command: u16,
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if payload.len() > MAX_ENCRYPTED_PAYLOAD_LEN {
        return Err(CryptoError::PayloadTooLong(payload.len()));
    }

    let command_bytes = command.to_be_bytes();
    let nonce_full = get_nonce(session_id, counter);
    let nonce = Nonce::<U13>::from_slice(&nonce_full[3..]);
    let cipher =
        Aes128Ccm::new_from_slice(session_key).expect("AES-128-CCM keys are always 16 bytes");

    let mut ciphertext = Vec::with_capacity(payload.len() + 1);
    ciphertext.push(payload.len() as u8);
    ciphertext.extend_from_slice(payload);
    let tag = match cipher.encrypt_in_place_detached(nonce, &command_bytes, &mut ciphertext) {
        Ok(tag) => tag,
        Err(_) => {
            ciphertext.zeroize();
            return Err(CryptoError::IntegrityCheckFailed);
        }
    };

    let mut frame = Vec::with_capacity(2 + FULL_NONCE_LEN + ciphertext.len() + CCM_TAG_LEN);
    frame.extend_from_slice(&command_bytes);
    frame.extend_from_slice(&nonce_full);
    frame.extend_from_slice(&ciphertext);
    frame.extend_from_slice(&tag);
    ciphertext.zeroize();
    Ok(frame)
}

/// Decrypt and authenticate an encrypted device response.
///
/// Returns `(command_code, payload)`. As in the Python client and firmware, an
/// authenticated plaintext may contain bytes after the declared payload; they
/// are ignored. A declared length larger than the authenticated plaintext is
/// rejected.
pub fn decrypt_response(session_key: &[u8; 16], raw: &[u8]) -> Result<(u16, Vec<u8>), CryptoError> {
    if raw.len() < ENCRYPTED_FRAME_MIN_LEN {
        return Err(CryptoError::EncryptedFrameTooShort(raw.len()));
    }

    let command_bytes = [raw[0], raw[1]];
    let command = u16::from_be_bytes(command_bytes);
    let nonce_full: &[u8; FULL_NONCE_LEN] = raw[2..18]
        .try_into()
        .expect("encrypted frame nonce length was checked");
    let tag_start = raw.len() - CCM_TAG_LEN;
    let mut plaintext = raw[18..tag_start].to_vec();
    let tag = Tag::<U12>::from_slice(&raw[tag_start..]);
    let nonce = Nonce::<U13>::from_slice(&nonce_full[3..]);
    let cipher =
        Aes128Ccm::new_from_slice(session_key).expect("AES-128-CCM keys are always 16 bytes");
    if cipher
        .decrypt_in_place_detached(nonce, &command_bytes, &mut plaintext, tag)
        .is_err()
    {
        // Some AEAD implementations decrypt before comparing the tag, so this
        // buffer must be treated as potentially containing unauthenticated
        // plaintext on failure.
        plaintext.zeroize();
        return Err(CryptoError::IntegrityCheckFailed);
    }

    let declared = plaintext[0] as usize;
    let available = plaintext.len() - 1;
    if declared > available {
        plaintext.zeroize();
        return Err(CryptoError::InvalidPayloadLength {
            declared,
            available,
        });
    }
    let payload = plaintext[1..1 + declared].to_vec();
    plaintext.zeroize();
    Ok((command, payload))
}

/// A live application-encryption session with a nonce-safe transmit counter.
pub struct CryptoSession {
    session_key: Zeroizing<[u8; 16]>,
    session_id: [u8; 8],
    next_tx_counter: u64,
    counter_exhausted: bool,
    highest_rx_counter: Option<u64>,
    rx_seen: [u64; RX_WINDOW_WORDS],
}

impl fmt::Debug for CryptoSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CryptoSession")
            .field("session_key", &"[REDACTED]")
            .field("session_id", &self.session_id)
            .field("next_tx_counter", &self.next_tx_counter())
            .field("highest_rx_counter", &self.highest_rx_counter)
            .finish()
    }
}

impl CryptoSession {
    /// Create a session from already-derived material.
    ///
    /// Host counters start at [`HOST_TX_COUNTER_BASE`] so they cannot collide in
    /// practice with the device's low, independently incremented response
    /// counters under the same AES-CCM key and session ID.
    #[must_use]
    pub fn new(session_key: [u8; 16], session_id: [u8; 8]) -> Self {
        Self {
            session_key: Zeroizing::new(session_key),
            session_id,
            next_tx_counter: HOST_TX_COUNTER_BASE,
            counter_exhausted: false,
            highest_rx_counter: None,
            rx_seen: [0; RX_WINDOW_WORDS],
        }
    }

    /// Verify the server proof and establish a session from an auth transcript.
    pub fn establish(
        master_key: &[u8; 16],
        client_nonce: &[u8; 16],
        challenge: &AuthChallenge,
        server_proof: &[u8; 16],
    ) -> Result<Self, CryptoError> {
        let mut session_key = derive_session_key(
            master_key,
            client_nonce,
            &challenge.server_nonce,
            &challenge.device_id,
        );
        if !verify_server_proof(
            &session_key,
            &challenge.server_nonce,
            client_nonce,
            &challenge.device_id,
            server_proof,
        ) {
            session_key.zeroize();
            return Err(CryptoError::ServerProofMismatch);
        }
        let session_id = derive_session_id(&session_key, client_nonce, &challenge.server_nonce);
        Ok(Self::new(session_key, session_id))
    }

    /// Session identifier included in the first eight bytes of every nonce.
    #[must_use]
    pub fn session_id(&self) -> [u8; 8] {
        self.session_id
    }

    /// Counter that the next successful call to [`Self::encrypt`] will reserve.
    #[must_use]
    pub fn next_tx_counter(&self) -> Option<u64> {
        (!self.counter_exhausted).then_some(self.next_tx_counter)
    }

    /// Encrypt a command and permanently consume a fresh transmit counter.
    ///
    /// Calling this again for a retransmission intentionally creates a new
    /// envelope with a new nonce.
    pub fn encrypt(&mut self, command: u16, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if payload.len() > MAX_ENCRYPTED_PAYLOAD_LEN {
            return Err(CryptoError::PayloadTooLong(payload.len()));
        }
        if self.counter_exhausted {
            return Err(CryptoError::CounterExhausted);
        }

        let counter = self.next_tx_counter;
        if counter == u64::MAX {
            self.counter_exhausted = true;
        } else {
            self.next_tx_counter += 1;
        }
        // All fallible input validation happened before reserving the counter;
        // fixed-size AES-CCM construction cannot fail for this <=256-byte body.
        encrypt_command(
            &self.session_key,
            &self.session_id,
            counter,
            command,
            payload,
        )
    }

    /// Decrypt a device response and enforce its session ID and replay window.
    pub fn decrypt(&mut self, raw: &[u8]) -> Result<(u16, Vec<u8>), CryptoError> {
        let plaintext = decrypt_response(&self.session_key, raw)?;
        let response_session_id: [u8; 8] = raw[2..10]
            .try_into()
            .expect("decrypt_response checked the encrypted frame length");
        if !openssl::memcmp::eq(&response_session_id, &self.session_id) {
            return Err(CryptoError::ResponseSessionMismatch);
        }
        let counter = u64::from_be_bytes(
            raw[10..18]
                .try_into()
                .expect("decrypt_response checked the encrypted frame length"),
        );
        self.accept_response_counter(counter)?;
        Ok(plaintext)
    }

    fn accept_response_counter(&mut self, counter: u64) -> Result<(), CryptoError> {
        let Some(highest) = self.highest_rx_counter else {
            self.highest_rx_counter = Some(counter);
            self.rx_seen[0] = 1;
            return Ok(());
        };

        if counter > highest {
            shift_replay_window(&mut self.rx_seen, counter - highest);
            self.highest_rx_counter = Some(counter);
            self.rx_seen[0] |= 1;
            return Ok(());
        }

        let behind = highest - counter;
        if behind >= RX_WINDOW_BITS {
            return Err(CryptoError::ResponseCounterTooOld { counter, highest });
        }
        let word = (behind / 64) as usize;
        let bit = 1_u64 << (behind % 64);
        if self.rx_seen[word] & bit != 0 {
            return Err(CryptoError::ResponseReplay { counter });
        }
        self.rx_seen[word] |= bit;
        Ok(())
    }
}

fn shift_replay_window(window: &mut [u64; RX_WINDOW_WORDS], shift: u64) {
    if shift >= RX_WINDOW_BITS {
        window.fill(0);
        return;
    }
    if shift == 0 {
        return;
    }

    let word_shift = (shift / 64) as usize;
    let bit_shift = (shift % 64) as u32;
    let old = *window;
    window.fill(0);
    for (source, value) in old.into_iter().enumerate() {
        let destination = source + word_shift;
        if destination < RX_WINDOW_WORDS {
            window[destination] |= value << bit_shift;
        }
        if bit_shift != 0 && destination + 1 < RX_WINDOW_WORDS {
            window[destination + 1] |= value >> (64 - bit_shift);
        }
    }
}

impl Drop for CryptoSession {
    fn drop(&mut self) {
        self.session_id.zeroize();
        self.next_tx_counter.zeroize();
        self.highest_rx_counter.zeroize();
        self.rx_seen.zeroize();
        self.counter_exhausted = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes<const N: usize>(hex_value: &str) -> [u8; N] {
        let decoded = hex::decode(hex_value).unwrap();
        decoded
            .try_into()
            .unwrap_or_else(|value: Vec<u8>| panic!("expected {N} bytes, got {}", value.len()))
    }

    fn encrypt_inner(
        session_key: &[u8; 16],
        session_id: &[u8; 8],
        counter: u64,
        command: u16,
        inner_plaintext: &[u8],
    ) -> Vec<u8> {
        let command_bytes = command.to_be_bytes();
        let nonce_full = get_nonce(session_id, counter);
        let cipher = Aes128Ccm::new_from_slice(session_key).unwrap();
        let mut ciphertext = inner_plaintext.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::<U13>::from_slice(&nonce_full[3..]),
                &command_bytes,
                &mut ciphertext,
            )
            .unwrap();
        let mut frame = command_bytes.to_vec();
        frame.extend_from_slice(&nonce_full);
        frame.extend_from_slice(&ciphertext);
        frame.extend_from_slice(&tag);
        frame
    }

    #[test]
    fn rfc4493_cmac_reference_vectors() {
        let key = bytes("2b7e151628aed2a6abf7158809cf4f3c");
        let vectors = [
            ("", "bb1d6929e95937287fa37d129b756746"),
            (
                "6bc1bee22e409f96e93d7e117393172a",
                "070a16b46b4d4144f79bdd9dd04a287c",
            ),
            (
                concat!(
                    "6bc1bee22e409f96e93d7e117393172a",
                    "ae2d8a571e03ac9c9eb76fac45af8e51",
                    "30c81c46a35ce411"
                ),
                "dfa66747de9ae63030ca32611497c827",
            ),
            (
                concat!(
                    "6bc1bee22e409f96e93d7e117393172a",
                    "ae2d8a571e03ac9c9eb76fac45af8e51",
                    "30c81c46a35ce411e5fbc1191a0a52ef",
                    "f69f2445df4f9b17ad2b417be66c3710"
                ),
                "51f0bebf7e3b9d92fc49741779363cfe",
            ),
        ];

        for (message, expected) in vectors {
            assert_eq!(
                aes_cmac(&key, &hex::decode(message).unwrap()),
                bytes(expected)
            );
        }
    }

    #[test]
    fn nist_aes_ecb_reference_vector() {
        let key = bytes("2b7e151628aed2a6abf7158809cf4f3c");
        let plaintext = bytes("6bc1bee22e409f96e93d7e117393172a");
        assert_eq!(
            aes_ecb_encrypt(&key, &plaintext),
            bytes("3ad77bb40d7a3660a89ecaf32466ef97")
        );
    }

    #[test]
    fn python_default_device_id_transcript_vector() {
        let master_key = std::array::from_fn(|index| index as u8);
        let client_nonce = std::array::from_fn(|index| (index + 16) as u8);
        let server_nonce = std::array::from_fn(|index| (index + 32) as u8);

        let challenge = compute_challenge_response(
            &master_key,
            &server_nonce,
            &client_nonce,
            &DEFAULT_DEVICE_ID,
        );
        assert_eq!(challenge, bytes("5f173f2c210c0212e2c411b44591bc83"));

        let session_key = derive_session_key(
            &master_key,
            &client_nonce,
            &server_nonce,
            &DEFAULT_DEVICE_ID,
        );
        assert_eq!(session_key, bytes("3d779ea6d697ad5d0cf982354dec3272"));
        assert_eq!(
            derive_session_id(&session_key, &client_nonce, &server_nonce),
            bytes("54a523b2c8d4433c")
        );
        assert_eq!(
            compute_server_proof(
                &session_key,
                &server_nonce,
                &client_nonce,
                &DEFAULT_DEVICE_ID,
            ),
            bytes("88857bffc0aa2d59bcdfd8c92861fb29")
        );
    }

    #[test]
    fn python_custom_device_id_transcript_vector() {
        let master_key = bytes("00112233445566778899aabbccddeeff");
        let client_nonce = bytes("ffeeddccbbaa99887766554433221100");
        let server_nonce = bytes("0123456789abcdeffedcba9876543210");
        let device_id = bytes("deadbeef");
        let session_key = derive_session_key(&master_key, &client_nonce, &server_nonce, &device_id);

        assert_eq!(
            compute_challenge_response(&master_key, &server_nonce, &client_nonce, &device_id,),
            bytes("1323ce434e96ef75d784e04cc0e37cf1")
        );
        assert_eq!(session_key, bytes("68d03f6fe7c986c4aa41d51a9afce4d8"));
        assert_eq!(
            derive_session_id(&session_key, &client_nonce, &server_nonce),
            bytes("d3d219a92ebd2718")
        );
        assert_eq!(
            compute_server_proof(&session_key, &server_nonce, &client_nonce, &device_id),
            bytes("a8d7fdb9c613efd6a45affb00f52a60b")
        );
    }

    #[test]
    fn auth_command_builders_match_python() {
        let client_nonce = std::array::from_fn(|index| (index + 16) as u8);
        let proof = std::array::from_fn(|index| (index + 32) as u8);
        assert_eq!(build_authenticate_step1(), [0x00, 0x50, 0x00]);

        let command = build_authenticate_step2(&client_nonce, &proof);
        assert_eq!(command.len(), 34);
        assert_eq!(&command[..2], &[0x00, 0x50]);
        assert_eq!(&command[2..18], &client_nonce);
        assert_eq!(&command[18..], &proof);
    }

    #[test]
    fn challenge_parser_supports_old_new_and_ack_echo_formats() {
        let nonce = std::array::from_fn(|index| index as u8);
        let mut old = vec![0x00, 0x50, 0x00];
        old.extend_from_slice(&nonce);
        assert_eq!(
            parse_authenticate_challenge(&old).unwrap(),
            AuthChallenge {
                server_nonce: nonce,
                device_id: DEFAULT_DEVICE_ID,
            }
        );

        let mut new = vec![0x80, 0x50, 0x00];
        new.extend_from_slice(&nonce);
        new.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            parse_authenticate_challenge(&new).unwrap().device_id,
            [0xde, 0xad, 0xbe, 0xef]
        );
    }

    #[test]
    fn auth_parser_maps_every_firmware_status() {
        let nonce = [0u8; 16];
        for (status, expected) in [
            (0x01, CryptoError::AuthenticationFailed(0x01)),
            (0x02, CryptoError::SessionAlreadyExists),
            (0x03, CryptoError::EncryptionNotConfigured),
            (0x04, CryptoError::RateLimited),
            (0x7f, CryptoError::AuthenticationFailed(0x7f)),
        ] {
            let mut response = vec![0x00, 0x50, status];
            response.extend_from_slice(&nonce);
            assert_eq!(parse_authenticate_challenge(&response), Err(expected));
        }

        let proof = [0u8; 16];
        for (status, expected) in [
            (0x01, CryptoError::WrongKey),
            (0x02, CryptoError::AuthenticationFailed(0x02)),
            (0x03, CryptoError::AuthenticationFailed(0x03)),
            (0x04, CryptoError::RateLimited),
            (0x7f, CryptoError::AuthenticationFailed(0x7f)),
        ] {
            let mut response = vec![0x00, 0x50, status];
            response.extend_from_slice(&proof);
            assert_eq!(parse_authenticate_success(&response), Err(expected));
        }
    }

    #[test]
    fn auth_parser_rejects_bad_echo_and_truncation() {
        assert_eq!(
            parse_authenticate_challenge(&[0x00, 0x40, 0x00]),
            Err(CryptoError::UnexpectedAuthEcho(0x0040))
        );
        assert!(matches!(
            parse_authenticate_challenge(&[0x00, 0x50, 0x00]),
            Err(CryptoError::ResponseTooShort { minimum: 19, .. })
        ));
        assert!(matches!(
            parse_authenticate_success(&[]),
            Err(CryptoError::ResponseTooShort { minimum: 2, .. })
        ));
    }

    #[test]
    fn success_parser_returns_exact_server_proof() {
        let proof = std::array::from_fn(|index| (index + 48) as u8);
        let mut response = vec![0x80, 0x50, 0x00];
        response.extend_from_slice(&proof);
        assert_eq!(parse_authenticate_success(&response).unwrap(), proof);
    }

    #[test]
    fn python_aes_ccm_reference_vectors() {
        let session_key = std::array::from_fn(|index| index as u8);
        let session_id = std::array::from_fn(|index| index as u8);
        let vectors = [
            (
                42,
                0x0070,
                hex::decode("abcd").unwrap(),
                "00700001020304050607000000000000002a1affefa89987a663139a3935084315",
            ),
            (
                0,
                0x0050,
                Vec::new(),
                "005000010203040506070000000000000000dbc4c7579b24b995c7b35b001d",
            ),
            (
                1,
                0x0050,
                b"hello world".to_vec(),
                "005000010203040506070000000000000001ed5517d5762ce67831cc055f13440e970f35af3da11836b2",
            ),
        ];

        for (counter, command, payload, expected) in vectors {
            let encrypted =
                encrypt_command(&session_key, &session_id, counter, command, &payload).unwrap();
            assert_eq!(hex::encode(&encrypted), expected);
            assert_eq!(
                decrypt_response(&session_key, &encrypted).unwrap(),
                (command, payload)
            );
        }
    }

    #[test]
    fn encrypted_frame_layout_and_nonce_are_exact() {
        let key = [0u8; 16];
        let session_id = bytes("0011223344556677");
        let frame =
            encrypt_command(&key, &session_id, 0x0102_0304_0506_0708, 0x0081, &[0xaa]).unwrap();
        assert_eq!(&frame[..2], &[0x00, 0x81]);
        assert_eq!(
            &frame[2..18],
            &bytes::<16>("00112233445566770102030405060708")
        );
        assert_eq!(frame.len(), 2 + 16 + 2 + 12);
    }

    #[test]
    fn decrypt_rejects_short_tampered_and_wrong_key_frames() {
        let key = [0x11; 16];
        let frame = encrypt_command(&key, &[0x22; 8], 7, 0x0071, b"payload").unwrap();
        assert_eq!(
            decrypt_response(&key, &frame[..30]),
            Err(CryptoError::EncryptedFrameTooShort(30))
        );

        let mut tampered = frame.clone();
        tampered[18] ^= 1;
        assert_eq!(
            decrypt_response(&key, &tampered),
            Err(CryptoError::IntegrityCheckFailed)
        );
        assert_eq!(
            decrypt_response(&[0x12; 16], &frame),
            Err(CryptoError::IntegrityCheckFailed)
        );
    }

    #[test]
    fn authenticated_inner_length_matches_python_and_firmware_rules() {
        let key = [0x33; 16];
        let session_id = [0x55; 8];

        let truncated = encrypt_inner(&key, &session_id, 0, 0x0040, &[3, 0xaa]);
        assert_eq!(
            decrypt_response(&key, &truncated),
            Err(CryptoError::InvalidPayloadLength {
                declared: 3,
                available: 1,
            })
        );

        // Both py-opendisplay and firmware accept authenticated padding after
        // the declared payload and return only the declared bytes.
        let padded = encrypt_inner(&key, &session_id, 1, 0x0040, &[1, 0xaa, 0xbb]);
        assert_eq!(
            decrypt_response(&key, &padded).unwrap(),
            (0x0040, vec![0xaa])
        );
    }

    #[test]
    fn exact_maximum_inner_payload_is_supported() {
        let payload = [0xa5; MAX_ENCRYPTED_PAYLOAD_LEN];
        let frame = encrypt_command(&[0u8; 16], &[0u8; 8], 0, 0x0071, &payload).unwrap();
        assert_eq!(frame.len(), 2 + 16 + 1 + 255 + 12);
        assert_eq!(
            decrypt_response(&[0u8; 16], &frame).unwrap(),
            (0x0071, payload.to_vec())
        );
    }

    #[test]
    fn payload_length_limit_is_enforced_without_consuming_counter() {
        let mut session = CryptoSession::new([0u8; 16], [0u8; 8]);
        assert_eq!(
            session.encrypt(0x0071, &[0u8; 256]),
            Err(CryptoError::PayloadTooLong(256))
        );
        assert_eq!(session.next_tx_counter(), Some(HOST_TX_COUNTER_BASE));
    }

    #[test]
    fn session_assigns_a_new_nonce_to_every_transmission() {
        let mut session = CryptoSession::new([0u8; 16], [0x44; 8]);
        let first = session.encrypt(0x0081, b"same").unwrap();
        let retransmit = session.encrypt(0x0081, b"same").unwrap();
        assert_eq!(&first[2..10], &[0x44; 8]);
        assert_eq!(&first[10..18], &HOST_TX_COUNTER_BASE.to_be_bytes());
        assert_eq!(
            &retransmit[10..18],
            &(HOST_TX_COUNTER_BASE + 1).to_be_bytes()
        );
        assert_ne!(first, retransmit);
        assert_eq!(session.next_tx_counter(), Some(HOST_TX_COUNTER_BASE + 2));
    }

    #[test]
    fn session_rejects_replayed_stale_and_wrong_session_responses() {
        let key = [0x31; 16];
        let session_id = [0x42; 8];
        let mut session = CryptoSession::new(key, session_id);

        let response_10 = encrypt_command(&key, &session_id, 10, 0x0040, b"ten").unwrap();
        assert_eq!(
            session.decrypt(&response_10).unwrap(),
            (0x0040, b"ten".to_vec())
        );
        assert_eq!(
            session.decrypt(&response_10),
            Err(CryptoError::ResponseReplay { counter: 10 })
        );

        let response_12 = encrypt_command(&key, &session_id, 12, 0x0040, b"twelve").unwrap();
        let response_11 = encrypt_command(&key, &session_id, 11, 0x0040, b"eleven").unwrap();
        session.decrypt(&response_12).unwrap();
        session.decrypt(&response_11).unwrap();
        assert_eq!(
            session.decrypt(&response_11),
            Err(CryptoError::ResponseReplay { counter: 11 })
        );

        let response_300 = encrypt_command(&key, &session_id, 300, 0x0040, b"new").unwrap();
        session.decrypt(&response_300).unwrap();
        let response_40 = encrypt_command(&key, &session_id, 40, 0x0040, b"old").unwrap();
        assert_eq!(
            session.decrypt(&response_40),
            Err(CryptoError::ResponseCounterTooOld {
                counter: 40,
                highest: 300,
            })
        );

        let wrong_session = encrypt_command(&key, &[0x43; 8], 301, 0x0040, b"wrong").unwrap();
        assert_eq!(
            session.decrypt(&wrong_session),
            Err(CryptoError::ResponseSessionMismatch)
        );
    }

    #[test]
    fn session_debug_never_prints_the_key() {
        let key = [0xa5; 16];
        let debug = format!("{:?}", CryptoSession::new(key, [0u8; 8]));
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("165"));
    }

    #[test]
    fn session_allows_last_counter_once_then_exhausts() {
        let mut session = CryptoSession::new([0u8; 16], [0u8; 8]);
        session.next_tx_counter = u64::MAX;
        let last = session.encrypt(0x0071, &[]).unwrap();
        assert_eq!(&last[10..18], &u64::MAX.to_be_bytes());
        assert_eq!(session.next_tx_counter(), None);
        assert_eq!(
            session.encrypt(0x0071, &[]),
            Err(CryptoError::CounterExhausted)
        );
    }

    #[test]
    fn mutual_authentication_accepts_only_the_reference_proof() {
        let master_key = std::array::from_fn(|index| index as u8);
        let client_nonce = std::array::from_fn(|index| (index + 16) as u8);
        let challenge = AuthChallenge {
            server_nonce: std::array::from_fn(|index| (index + 32) as u8),
            device_id: DEFAULT_DEVICE_ID,
        };
        let proof = bytes("88857bffc0aa2d59bcdfd8c92861fb29");
        let session =
            CryptoSession::establish(&master_key, &client_nonce, &challenge, &proof).unwrap();
        assert_eq!(session.session_id(), bytes("54a523b2c8d4433c"));

        let mut wrong = proof;
        wrong[15] ^= 1;
        assert!(matches!(
            CryptoSession::establish(&master_key, &client_nonce, &challenge, &wrong),
            Err(CryptoError::ServerProofMismatch)
        ));
    }

    #[test]
    fn client_nonce_generation_is_not_deterministic() {
        assert_ne!(generate_client_nonce(), generate_client_nonce());
    }
}

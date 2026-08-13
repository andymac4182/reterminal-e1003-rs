//! Offline verification for the exact E1003 config captured from the local device.
//!
//! The live-fixture test is ignored by default because the fixture deliberately
//! lives outside the repository. It performs no I/O other than reading that
//! local file and never prints or snapshots its credential-bearing contents.

use std::fs;

use opendisplay::ble::OD_BLE_MAX_FRAME;
use opendisplay::config::{
    COLOR_SCHEME_GRAYSCALE16, COLOR_SCHEME_MONO, ConfigContainer, E1003_GRAYSCALE16_PANEL_IC,
    E1003_MONO_PANEL_IC, E1003_PIXEL_HEIGHT, E1003_PIXEL_WIDTH, calculate_config_crc,
};
use opendisplay::crypto::encrypt_command;
use opendisplay::protocol::{
    CONFIG_CHUNK_SIZE, WRITE_CONFIG, WRITE_CONFIG_CHUNK, config_write_chunks,
};

const LIVE_CONFIG_PATH: &str = "/tmp/e1003-live-config.bin";
const LIVE_CONFIG_LEN: usize = 839;

// Absolute byte offsets in the 839-byte outer config container. These are
// intentionally fixed rather than rediscovered from the parser: the test is a
// regression guard for this exact live layout as well as its semantic parsing.
const MANUFACTURER_DISPLAY_INDEX_OFFSET: usize = 35;
const DISPLAY_PANEL_IC_OFFSET: usize = 87;
const DISPLAY_PARTIAL_UPDATE_OFFSET: usize = 105;
const DISPLAY_COLOR_SCHEME_OFFSET: usize = 106;
const CRC_OFFSET: usize = 837;

const EXPECTED_CHANGED_BYTE_OFFSETS: &[usize] = &[
    MANUFACTURER_DISPLAY_INDEX_OFFSET,
    DISPLAY_PANEL_IC_OFFSET,
    DISPLAY_PARTIAL_UPDATE_OFFSET,
    DISPLAY_COLOR_SCHEME_OFFSET,
    CRC_OFFSET,
    CRC_OFFSET + 1,
];

#[test]
#[ignore = "requires the read-only local fixture /tmp/e1003-live-config.bin"]
fn exact_live_e1003_patch_changes_only_four_fields_and_crc() {
    let raw = fs::read(LIVE_CONFIG_PATH).expect("read the local config fixture");
    assert_eq!(raw.len(), LIVE_CONFIG_LEN);
    assert_eq!(
        u16::from_le_bytes([raw[0], raw[1]]) as usize,
        LIVE_CONFIG_LEN
    );
    assert_eq!(raw[2], 1, "expected config container version 1");

    let original = ConfigContainer::parse(&raw).expect("parse exact live config");
    assert_eq!(original.as_bytes(), raw);

    let manufacturer_before = original
        .manufacturer_summary()
        .expect("live config must have a manufacturer packet");
    assert_eq!(manufacturer_before.packet_number, 1);
    assert_eq!(manufacturer_before.manufacturer_id, 1);
    assert_eq!(manufacturer_before.board_type, 8);
    assert_eq!(manufacturer_before.simple_config_display_index, 17);

    let displays_before = original.display_summaries();
    assert_eq!(displays_before.len(), 1);
    let display_before = &displays_before[0];
    assert_eq!(display_before.packet_number, 3);
    assert_eq!(display_before.panel_ic_type, E1003_MONO_PANEL_IC);
    assert_eq!(display_before.pixel_width, E1003_PIXEL_WIDTH);
    assert_eq!(display_before.pixel_height, E1003_PIXEL_HEIGHT);
    assert_eq!(display_before.partial_update_support, 1);
    assert_eq!(display_before.color_scheme, COLOR_SCHEME_MONO);

    // Tie the semantic fields above to their absolute positions in this exact
    // live container before exercising the patcher.
    assert_eq!(
        &raw[MANUFACTURER_DISPLAY_INDEX_OFFSET..MANUFACTURER_DISPLAY_INDEX_OFFSET + 2],
        &17_u16.to_le_bytes()
    );
    assert_eq!(
        &raw[DISPLAY_PANEL_IC_OFFSET..DISPLAY_PANEL_IC_OFFSET + 2],
        &E1003_MONO_PANEL_IC.to_le_bytes()
    );
    assert_eq!(raw[DISPLAY_PARTIAL_UPDATE_OFFSET], 1);
    assert_eq!(raw[DISPLAY_COLOR_SCHEME_OFFSET], COLOR_SCHEME_MONO);

    let original_snapshot = original.to_bytes();
    let mut patched = original.clone();
    let report = patched
        .patch_e1003_grayscale16()
        .expect("patch the recognized live E1003 config");
    assert!(report.display_changed);
    assert!(report.manufacturer_index_changed);

    // Cloning plus a mutating patch must leave the parsed source and read buffer
    // unchanged. This makes the test safe to use as an inspection command.
    assert_eq!(original.as_bytes(), original_snapshot);
    assert_eq!(raw, original_snapshot);

    let manufacturer_after = patched
        .manufacturer_summary()
        .expect("patched config must retain its manufacturer packet");
    let mut expected_manufacturer = manufacturer_before.clone();
    expected_manufacturer.simple_config_display_index = 18;
    assert_eq!(manufacturer_after, expected_manufacturer);

    let displays_after = patched.display_summaries();
    assert_eq!(displays_after.len(), 1);
    let mut expected_display = display_before.clone();
    expected_display.panel_ic_type = E1003_GRAYSCALE16_PANEL_IC;
    expected_display.partial_update_support = 0;
    expected_display.color_scheme = COLOR_SCHEME_GRAYSCALE16;
    assert_eq!(displays_after[0], expected_display);

    let patched_bytes = patched.as_bytes();
    let changed_offsets: Vec<usize> = original_snapshot
        .iter()
        .zip(patched_bytes)
        .enumerate()
        .filter_map(|(offset, (before, after))| (before != after).then_some(offset))
        .collect();
    assert_eq!(changed_offsets, EXPECTED_CHANGED_BYTE_OFFSETS);

    // The only changed bytes are the low bytes of the two u16 fields, the two
    // u8 display fields, and both little-endian CRC bytes.
    assert_eq!(
        &patched_bytes[MANUFACTURER_DISPLAY_INDEX_OFFSET..MANUFACTURER_DISPLAY_INDEX_OFFSET + 2],
        &18_u16.to_le_bytes()
    );
    assert_eq!(
        &patched_bytes[DISPLAY_PANEL_IC_OFFSET..DISPLAY_PANEL_IC_OFFSET + 2],
        &E1003_GRAYSCALE16_PANEL_IC.to_le_bytes()
    );
    assert_eq!(patched_bytes[DISPLAY_PARTIAL_UPDATE_OFFSET], 0);
    assert_eq!(
        patched_bytes[DISPLAY_COLOR_SCHEME_OFFSET],
        COLOR_SCHEME_GRAYSCALE16
    );
    let calculated_crc = calculate_config_crc(&patched_bytes[..CRC_OFFSET]);
    assert_eq!(&patched_bytes[CRC_OFFSET..], &calculated_crc.to_le_bytes());

    // A fresh parse proves the patched bytes are a complete, valid container;
    // it also catches accidental changes to packet layout or encoded length.
    let reparsed = ConfigContainer::parse(patched_bytes).expect("reparse patched live config");
    assert_eq!(reparsed, patched);

    assert_config_write_framing(patched_bytes);
}

#[test]
fn config_of_839_bytes_fits_the_encrypted_ble_envelope() {
    // The fixture contents are irrelevant to framing, so this always-running
    // test uses synthetic bytes and exercises the same live config length.
    let synthetic_config = vec![0xa5; LIVE_CONFIG_LEN];
    assert_config_write_framing(&synthetic_config);
}

fn assert_config_write_framing(config: &[u8]) {
    assert_eq!(config.len(), LIVE_CONFIG_LEN);
    let commands = config_write_chunks(config);
    let command_lengths: Vec<usize> = commands.iter().map(Vec::len).collect();
    assert_eq!(command_lengths, [204, 202, 202, 202, 41]);

    assert_eq!(
        u16::from_be_bytes([commands[0][0], commands[0][1]]),
        WRITE_CONFIG
    );
    assert_eq!(
        u16::from_le_bytes([commands[0][2], commands[0][3]]) as usize,
        config.len()
    );
    assert_eq!(commands[0][4..].len(), CONFIG_CHUNK_SIZE);
    assert_eq!(&commands[0][4..], &config[..CONFIG_CHUNK_SIZE]);
    for command in &commands[1..] {
        assert_eq!(
            u16::from_be_bytes([command[0], command[1]]),
            WRITE_CONFIG_CHUNK
        );
        assert!(command[2..].len() <= CONFIG_CHUNK_SIZE);
    }

    let mut reconstructed = commands[0][4..].to_vec();
    for command in &commands[1..] {
        reconstructed.extend_from_slice(&command[2..]);
    }
    assert_eq!(reconstructed, config);

    // Encrypt only the bytes after each two-byte opcode, as firmware expects.
    // Synthetic session material avoids using or exposing the live device key.
    let session_key = [0_u8; 16];
    let session_id = [0_u8; 8];
    let encrypted_lengths: Vec<usize> = commands
        .iter()
        .enumerate()
        .map(|(counter, command)| {
            let opcode = u16::from_be_bytes([command[0], command[1]]);
            encrypt_command(
                &session_key,
                &session_id,
                counter as u64,
                opcode,
                &command[2..],
            )
            .expect("config command payload must fit the one-byte encrypted length")
            .len()
        })
        .collect();
    assert_eq!(encrypted_lengths, [233, 231, 231, 231, 70]);
    assert!(
        encrypted_lengths
            .iter()
            .all(|&length| length <= OD_BLE_MAX_FRAME)
    );
}

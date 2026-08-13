#!/usr/bin/python3
"""Fail-closed OTA installer/upgrader for the reTerminal E1003.

The default mode is a completely offline plan.  Hardware writes require the
explicit ``--mutate`` flag.  This tool intentionally supports only the exact
32 MiB ESP32-S3/OpenDisplay layout and Espressif tool versions audited by this
repository; ambiguity is an error, not a prompt.
"""

from __future__ import annotations

import argparse
import binascii
import functools
import grp
import hashlib
import inspect
import json
import os
import re
import stat
import struct
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, NoReturn, Optional, Sequence


FLASH_BYTES = 32 * 1024 * 1024
PARTITION_TABLE_OFFSET = 0x8000
PARTITION_TABLE_BYTES = 0x1000
PARTITION_ENTRY_BYTES = 32
PARTITION_MAGIC = b"\xaa\x50"
PARTITION_MD5_MARKER = b"\xeb\xeb" + (b"\xff" * 14)
PARTITION_END = b"\xff" * PARTITION_ENTRY_BYTES
PARTITION_FLAG_ENCRYPTED = 1 << 0
PARTITION_FLAG_READONLY = 1 << 1
PARTITION_KNOWN_FLAGS = PARTITION_FLAG_ENCRYPTED | PARTITION_FLAG_READONLY
TYPE_APP = 0x00
TYPE_DATA = 0x01
SUBTYPE_DATA_OTADATA = 0x00
SUBTYPE_APP_OTA_MIN = 0x10
SUBTYPE_APP_OTA_MAX = 0x1F
OTADATA_BYTES = 0x2000
FLASH_SECTOR_BYTES = 0x1000
OTA_ENTRY_BYTES = 32
UNUSED_ZERO_SELECTOR = (b"\0" * 4) + (b"\xff" * (OTA_ENTRY_BYTES - 4))
OTA_STATE_NEW = 0
OTA_STATE_PENDING_VERIFY = 1
OTA_STATE_VALID = 2
OTA_STATE_INVALID = 3
OTA_STATE_ABORTED = 4
OTA_STATE_UNDEFINED = 0xFFFFFFFF
STABLE_OTA_STATES = {OTA_STATE_VALID, OTA_STATE_UNDEFINED}
ESP_IMAGE_MAGIC = 0xE9
ESP_IMAGE_CHECKSUM_MAGIC = 0xEF
ESP32S3_IMAGE_CHIP_ID = 9
ESP_IMAGE_SPI_MODE_DIO = 2
ESP_IMAGE_32MB_SIZE_NIBBLE = 5
ESP_APP_DESC_MAGIC = 0xABCD5432
MAX_IMAGE_SEGMENTS = 16
MAX_SEGMENT_BYTES = 16 * 1024 * 1024
READ_CHUNK_BYTES = 0x10000
READ_BLOCK_BYTES = 0x100
READ_ATTEMPTS = 16
WRITE_ATTEMPTS = 3
MD5_ATTEMPTS = 8
RESET_ATTEMPTS = 3
SERIAL_BAUD = 460_800
MD5_FALLBACK_BAUD = 115_200
AUDITED_ESPFLASH_VERSION = "4.5.0"
AUDITED_ESPTOOL_VERSION = "4.12.0"
AUDITED_IDF_VERSION = "5.5.3"
MAX_APP_IMAGE_BYTES = FLASH_BYTES
MAX_AUDIT_JSON_BYTES = 4096
MAX_IDF_VERSION_METADATA_BYTES = 64 * 1024
MAX_SECURITY_REPORT_BYTES = 64 * 1024
MAX_PYTHON_RUNTIME_ENTRIES = 20_000
MAX_PYTHON_RUNTIME_BYTES = 512 * 1024 * 1024
AUDITED_IDF_FILES = {
    "components/app_update/otatool.py":
        "1c9cb1fae78cbe0e02e13bbc70fa4c63feb3a587531cc33030632bb30e0fc975",
    "components/partition_table/parttool.py":
        "d499dc4fff931559c2a034b6690c00d77c586d2854915ffdfda9120f447d8534",
    "components/partition_table/gen_esp32part.py":
        "02f6c1c5f012393d47987ee64bc50ba319a2eda48cbcec754d8cfaf780cce529",
    "components/bootloader_support/src/bootloader_common_loader.c":
        "de0e6cbe7e1eea76af374fe867c11fcbf7e8cd17ab4fa2e123b10f7ce277ade5",
    "components/bootloader_support/include/esp_flash_partitions.h":
        "fb6c020402ae7793f1c3aeb14997ffed92bc5841a2fc930630008e6f83783a63",
}
LSOF_PATH = Path("/usr/sbin/lsof")
MACOS_LS_PATH = Path("/bin/ls")
SAFE_TOOL_ENV = {
    "HOME": "/var/empty",
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": "/usr/bin:/bin",
}
WRITE_ACL_RIGHTS = {
    "add_file",
    "add_subdirectory",
    "append",
    "delete",
    "delete_child",
    "directory_inherit",
    "file_inherit",
    "write",
    "writeattr",
    "writeextattr",
    "writeowner",
}

TERMINAL_FORMAT_RANGES = (
    (0x00AD, 0x00AD),
    (0x061C, 0x061C),
    (0x070F, 0x070F),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
)


class SafetyError(RuntimeError):
    """A fail-closed validation or execution failure."""


def terminal_safe_text(value: object) -> str:
    """Render untrusted human-facing text without terminal control effects."""
    output: list[str] = []
    for character in str(value):
        codepoint = ord(character)
        if (
            character == "\n"
            or character == "\r"
            or character == "\t"
            or character == "\b"
            or character == "\f"
        ):
            output.append({
                "\n": r"\n",
                "\r": r"\r",
                "\t": r"\t",
                "\b": r"\b",
                "\f": r"\f",
            }[character])
        elif (
            codepoint <= 0x1F
            or 0x7F <= codepoint <= 0x9F
            or any(start <= codepoint <= end for start, end in TERMINAL_FORMAT_RANGES)
        ):
            output.append(f"\\u{{{codepoint:x}}}")
        else:
            output.append(character)
    return "".join(output)


class TerminalSafeArgumentParser(argparse.ArgumentParser):
    """Argparse front end that never writes caller-controlled controls."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {terminal_safe_text(message)}\n")


@dataclass(frozen=True)
class Partition:
    label: str
    type: int
    subtype: int
    offset: int
    size: int
    flags: int

    @property
    def end(self) -> int:
        return self.offset + self.size

    @property
    def ota_slot(self) -> int | None:
        if self.type == TYPE_APP and SUBTYPE_APP_OTA_MIN <= self.subtype <= SUBTYPE_APP_OTA_MAX:
            return self.subtype - SUBTYPE_APP_OTA_MIN
        return None


@dataclass(frozen=True)
class PartitionTable:
    entries: tuple[Partition, ...]
    raw_sector: bytes

    @property
    def otadata(self) -> Partition:
        matches = [
            part
            for part in self.entries
            if part.type == TYPE_DATA and part.subtype == SUBTYPE_DATA_OTADATA
        ]
        if len(matches) != 1:
            raise SafetyError("partition table must contain exactly one otadata partition")
        return matches[0]

    @property
    def ota_apps(self) -> tuple[Partition, ...]:
        return tuple(
            sorted(
                (part for part in self.entries if part.ota_slot is not None),
                key=lambda part: part.subtype,
            )
        )


@dataclass(frozen=True)
class OtaEntry:
    sector: int
    sequence: int
    state: int
    crc: int
    raw: bytes

    @property
    def crc_valid(self) -> bool:
        return self.sequence != 0xFFFFFFFF and self.crc == ota_crc(self.sequence)

    @property
    def boot_valid(self) -> bool:
        return self.crc_valid and self.state not in {OTA_STATE_INVALID, OTA_STATE_ABORTED}


@dataclass(frozen=True)
class OtaSelection:
    entries: tuple[OtaEntry, OtaEntry]
    active_sector: int
    active_slot: int
    active_sequence: int


@dataclass(frozen=True)
class EspImageInfo:
    size: int
    sha256: str
    segments: int
    entry_point: int
    flash_mode: int
    flash_size_nibble: int
    chip_id: int
    secure_version: int
    checksum: int
    validation_digest: str


@dataclass(frozen=True)
class InstallPlan:
    backup_sha256: str
    partition_table_offset: int
    otadata_offset: int
    original_slot: int
    original_label: str
    target_slot: int
    target_label: str
    target_offset: int
    target_capacity: int
    selector_sector_to_preserve: int
    selector_sector_to_update: int
    expected_target_sequence: int
    image_size: int
    image_sha256: str
    image_validation_digest: str


@dataclass(frozen=True)
class UpgradePlan:
    """Two-selector upgrade plan that keeps the stock slot bootable."""

    backup_sha256: str
    install_audit_sha256: str
    partition_table_offset: int
    otadata_offset: int
    original_slot: int
    original_label: str
    target_slot: int
    target_label: str
    target_offset: int
    target_capacity: int
    current_selector_sector: int
    current_sequence: int
    stock_selector_sector_to_update: int
    expected_stock_sequence: int
    custom_selector_sector_to_update: int
    expected_custom_sequence: int
    current_image_size: int
    current_image_sha256: str
    image_size: int
    image_sha256: str
    image_validation_digest: str


@dataclass(frozen=True)
class _FileIdentity:
    device: int
    inode: int
    mode: int
    uid: int
    gid: int
    size: int
    mtime_ns: int
    ctime_ns: int

    @classmethod
    def from_stat(cls, metadata: os.stat_result) -> _FileIdentity:
        return cls(
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_uid,
            metadata.st_gid,
            metadata.st_size,
            metadata.st_mtime_ns,
            metadata.st_ctime_ns,
        )


@dataclass(frozen=True)
class PinnedBackup:
    """An exact full-flash artifact pinned to one authenticated inode."""

    path: Path
    identity: _FileIdentity
    sha256: str
    description: str

    def _open(self) -> int:
        descriptor, canonical, metadata = _open_backup_candidate(
            self.path, self.description
        )
        if canonical != self.path or _FileIdentity.from_stat(metadata) != self.identity:
            os.close(descriptor)
            raise SafetyError(f"{self.description} was replaced after validation")
        return descriptor

    def read_region(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset > FLASH_BYTES - size:
            raise SafetyError("backup region is outside the exact 32 MiB flash image")
        descriptor = self._open()
        try:
            before = os.fstat(descriptor)
            data = _pread_exact(descriptor, offset, size, self.description)
            _finish_backup_read(descriptor, before, self.description)
            return data
        finally:
            os.close(descriptor)

    def md5_region(self, offset: int, size: int) -> str:
        if offset < 0 or size < 0 or offset > FLASH_BYTES - size:
            raise SafetyError("backup region is outside the exact 32 MiB flash image")
        descriptor = self._open()
        try:
            before = os.fstat(descriptor)
            digest = hashlib.md5(usedforsecurity=False)
            remaining = size
            position = offset
            while remaining:
                chunk = os.pread(descriptor, min(1024 * 1024, remaining), position)
                if not chunk:
                    raise SafetyError("backup ended while hashing a partition")
                digest.update(chunk)
                position += len(chunk)
                remaining -= len(chunk)
            _finish_backup_read(descriptor, before, self.description)
            return digest.hexdigest()
        finally:
            os.close(descriptor)

    def revalidate_digest(self) -> str:
        descriptor = self._open()
        try:
            before = os.fstat(descriptor)
            digest = _sha256_exact_backup_descriptor(
                descriptor, before, self.description
            )
            if digest != self.sha256:
                raise SafetyError(f"{self.description} content changed after validation")
            return digest
        finally:
            os.close(descriptor)


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _md5_region(path: PinnedBackup, offset: int, size: int) -> str:
    if not isinstance(path, PinnedBackup):
        raise SafetyError("full-flash backup must be descriptor-pinned before use")
    return path.md5_region(offset, size)


def _read_region(path: PinnedBackup, offset: int, size: int) -> bytes:
    if not isinstance(path, PinnedBackup):
        raise SafetyError("full-flash backup must be descriptor-pinned before use")
    return path.read_region(offset, size)


def _require_private_regular_file(path: Path, description: str) -> Path:
    if path.is_symlink():
        raise SafetyError(f"{description} must not be a symbolic link")
    try:
        metadata = path.stat()
    except OSError as error:
        raise SafetyError(f"cannot inspect {description}: {error}") from error
    if not stat.S_ISREG(metadata.st_mode):
        raise SafetyError(f"{description} must be a regular file")
    if os.name == "posix" and metadata.st_mode & 0o077:
        raise SafetyError(f"{description} must not be readable or writable by group/other")
    return path.resolve(strict=True)


def compare_backups(
    first: Path, second: Path
) -> tuple[PinnedBackup, PinnedBackup, str]:
    left_fd, first_path, first_stat = _open_backup_candidate(
        first, "first full-flash backup"
    )
    try:
        right_fd, second_path, second_stat = _open_backup_candidate(
            second, "second full-flash backup"
        )
        try:
            if first_path == second_path:
                raise SafetyError("two independent backup paths are required")
            if _inode_identity(first_stat) == _inode_identity(second_stat):
                raise SafetyError("backup paths resolve to the same underlying file")
            first_hash = hashlib.sha256()
            second_hash = hashlib.sha256()
            for offset in range(0, FLASH_BYTES, 1024 * 1024):
                size = min(1024 * 1024, FLASH_BYTES - offset)
                left_chunk = _pread_exact(
                    left_fd, offset, size, "first full-flash backup"
                )
                right_chunk = _pread_exact(
                    right_fd, offset, size, "second full-flash backup"
                )
                if left_chunk != right_chunk:
                    raise SafetyError(
                        "the two full-flash backups are not byte-for-byte identical"
                    )
                first_hash.update(left_chunk)
                second_hash.update(right_chunk)
            _finish_backup_read(left_fd, first_stat, "first full-flash backup")
            _finish_backup_read(right_fd, second_stat, "second full-flash backup")
            left_digest = first_hash.hexdigest()
            if left_digest != second_hash.hexdigest():
                raise SafetyError("matching backup bytes produced different SHA-256 values")
            first_pin = PinnedBackup(
                first_path,
                _FileIdentity.from_stat(first_stat),
                left_digest,
                "first full-flash backup",
            )
            second_pin = PinnedBackup(
                second_path,
                _FileIdentity.from_stat(second_stat),
                left_digest,
                "second full-flash backup",
            )
            return first_pin, second_pin, left_digest
        finally:
            os.close(right_fd)
    finally:
        os.close(left_fd)


def validate_single_backup(first: Path) -> tuple[PinnedBackup, str]:
    """Validate the one-backup emergency evidence without weakening its shape."""
    descriptor, canonical, metadata = _open_backup_candidate(
        first, "single full-flash backup"
    )
    try:
        digest = _sha256_exact_backup_descriptor(
            descriptor, metadata, "single full-flash backup"
        )
    finally:
        os.close(descriptor)
    return (
        PinnedBackup(
            canonical,
            _FileIdentity.from_stat(metadata),
            digest,
            "single full-flash backup",
        ),
        digest,
    )


def _decode_partition_label(raw: bytes) -> str:
    label_raw = raw.split(b"\0", 1)[0]
    if not label_raw:
        raise SafetyError("partition label is empty")
    try:
        label = label_raw.decode("ascii")
    except UnicodeDecodeError as error:
        raise SafetyError("partition label is not ASCII") from error
    if any(ord(character) < 0x20 or ord(character) > 0x7E for character in label):
        raise SafetyError("partition label contains control characters")
    return label


def parse_partition_table(sector: bytes, flash_size: int = FLASH_BYTES) -> PartitionTable:
    if len(sector) != PARTITION_TABLE_BYTES:
        raise SafetyError("partition-table sector must be exactly 4096 bytes")

    entries: list[Partition] = []
    hashed = bytearray()
    md5_seen = False
    end_seen = False
    for index in range(0, len(sector), PARTITION_ENTRY_BYTES):
        record = sector[index:index + PARTITION_ENTRY_BYTES]
        if record == PARTITION_END:
            end_seen = True
            if any(byte != 0xFF for byte in sector[index:]):
                raise SafetyError("partition table contains data after its end marker")
            break
        if record.startswith(PARTITION_MD5_MARKER):
            if md5_seen:
                raise SafetyError("partition table contains more than one MD5 record")
            expected = record[16:32]
            actual = hashlib.md5(hashed, usedforsecurity=False).digest()
            if expected != actual:
                raise SafetyError("partition-table MD5 does not match its entries")
            md5_seen = True
            continue
        if md5_seen:
            raise SafetyError("partition entry appears after the MD5 record")
        if not record.startswith(PARTITION_MAGIC):
            raise SafetyError(f"invalid partition entry magic at table byte 0x{index:x}")

        part_type = record[2]
        subtype = record[3]
        offset, size = struct.unpack_from("<II", record, 4)
        label = _decode_partition_label(record[12:28])
        flags = struct.unpack_from("<I", record, 28)[0]
        entries.append(Partition(label, part_type, subtype, offset, size, flags))
        hashed.extend(record)

    if not md5_seen or not end_seen:
        raise SafetyError("partition table requires a valid MD5 record and end marker")
    if not entries:
        raise SafetyError("partition table has no entries")

    labels: set[str] = set()
    for part in entries:
        if part.label in labels:
            raise SafetyError(f"duplicate partition label {part.label!r}")
        labels.add(part.label)
        if part.size == 0 or part.end > flash_size or part.end < part.offset:
            raise SafetyError(f"partition {part.label!r} is outside the 32 MiB flash")
        if part.offset < PARTITION_TABLE_OFFSET + PARTITION_TABLE_BYTES:
            raise SafetyError(f"partition {part.label!r} overlaps the boot/table region")
        if part.type == TYPE_APP and part.offset % 0x10000:
            raise SafetyError(f"application partition {part.label!r} is not 64 KiB aligned")
        if part.type == TYPE_DATA and part.offset % FLASH_SECTOR_BYTES:
            raise SafetyError(f"data partition {part.label!r} is not 4 KiB aligned")
        if part.flags & ~PARTITION_KNOWN_FLAGS:
            raise SafetyError(f"partition {part.label!r} has unknown flags 0x{part.flags:x}")
        if part.flags & PARTITION_FLAG_ENCRYPTED:
            raise SafetyError(f"partition {part.label!r} is marked encrypted")

    ordered = sorted(entries, key=lambda part: part.offset)
    for previous, current in zip(ordered, ordered[1:]):
        if previous.end > current.offset:
            raise SafetyError(
                f"partitions {previous.label!r} and {current.label!r} overlap"
            )

    table = PartitionTable(tuple(entries), bytes(sector))
    if table.otadata.size != OTADATA_BYTES:
        raise SafetyError("otadata partition must be exactly 8192 bytes")
    if table.otadata.flags & PARTITION_FLAG_READONLY:
        raise SafetyError("otadata partition is marked read-only")
    ota_apps = table.ota_apps
    if len(ota_apps) != 2 or [part.ota_slot for part in ota_apps] != [0, 1]:
        raise SafetyError("audited installer requires exactly contiguous OTA_0 and OTA_1 slots")
    if any(part.flags & PARTITION_FLAG_READONLY for part in ota_apps):
        raise SafetyError("an OTA application partition is marked read-only")
    return table


def ota_crc(sequence: int) -> int:
    """ESP ROM little-endian CRC32 seeded with UINT32_MAX."""
    return binascii.crc32(struct.pack("<I", sequence & 0xFFFFFFFF), 0xFFFFFFFF) & 0xFFFFFFFF


def parse_otadata(data: bytes, ota_slot_count: int) -> OtaSelection:
    if len(data) != OTADATA_BYTES:
        raise SafetyError("otadata image must be exactly 8192 bytes")
    if ota_slot_count != 2:
        raise SafetyError("audited selector parser requires exactly two OTA slots")

    parsed: list[OtaEntry] = []
    for sector in range(2):
        start = sector * FLASH_SECTOR_BYTES
        raw = data[start:start + OTA_ENTRY_BYTES]
        sequence = struct.unpack_from("<I", raw, 0)[0]
        state = struct.unpack_from("<I", raw, 24)[0]
        crc = struct.unpack_from("<I", raw, 28)[0]
        parsed.append(OtaEntry(sector, sequence, state, crc, raw))

    boot_valid = [entry for entry in parsed if entry.boot_valid]
    if not boot_valid:
        raise SafetyError("no valid active OTA selector exists; factory fallback is ambiguous")
    active = max(boot_valid, key=lambda entry: (entry.sequence, -entry.sector))

    # ESP-IDF 5.5.3 otatool.py checks only sequence+CRC, while the bootloader
    # also rejects INVALID/ABORTED states. Refuse any transcript on which those
    # two authorities would choose different records.
    tool_valid = [entry for entry in parsed if entry.crc_valid]
    tool_active = max(tool_valid, key=lambda entry: (entry.sequence, -entry.sector))
    if tool_active.sector != active.sector:
        raise SafetyError("otatool and bootloader disagree on the active selector")
    for entry in tool_valid:
        if entry.sequence == 0 and (
            entry.sector == active.sector or entry.raw != UNUSED_ZERO_SELECTOR
        ):
            raise SafetyError(
                "OTA sequence zero is permitted only as the exact unused "
                "all-ones selector paired with a newer active sequence"
            )
    if active.state not in STABLE_OTA_STATES:
        raise SafetyError("active OTA selector is NEW/PENDING rather than stable")
    for entry in tool_valid:
        if entry.state not in STABLE_OTA_STATES:
            raise SafetyError("valid OTA selector has a non-stable state")

    active_slot = ((active.sequence - 1) & 0xFFFFFFFF) % ota_slot_count
    return OtaSelection(tuple(parsed), active.sector, active_slot, active.sequence)


def plan_selector_switch(selection: OtaSelection, target_slot: int, slot_count: int) -> tuple[int, int]:
    if slot_count != 2 or target_slot not in (0, 1):
        raise SafetyError("audited selector switch supports exactly OTA slot 0 or 1")
    if target_slot == selection.active_slot:
        raise SafetyError("target OTA slot is already active")

    target_sequence = target_slot + 1
    candidate = target_sequence % slot_count
    delta = selection.active_sequence - candidate
    multiplier = 0 if delta <= 0 else (delta + slot_count - 1) // slot_count
    next_sequence = candidate + multiplier * slot_count
    if next_sequence <= selection.active_sequence or next_sequence >= 0xFFFFFFFF:
        raise SafetyError("cannot generate a strictly newer OTA selector sequence")
    update_sector = 1 - selection.active_sector
    if selection.entries[update_sector].state not in STABLE_OTA_STATES:
        raise SafetyError("selector sector to update does not have a stable state")
    return update_sector, next_sequence


def parse_esp32s3_app_image(
    path: Path,
    *,
    maximum_size: int = MAX_APP_IMAGE_BYTES,
) -> EspImageInfo:
    image = _read_bounded_file(
        path,
        "application image",
        maximum_size=maximum_size,
    )
    if len(image) < 24 + 8 + 4 + 1 + 32:
        raise SafetyError("application image is too small")

    magic, segment_count, flash_mode, flash_size_freq, entry_point = struct.unpack_from(
        "<BBBBI", image, 0
    )
    chip_id = struct.unpack_from("<H", image, 12)[0]
    append_digest = image[23]
    if magic != ESP_IMAGE_MAGIC:
        raise SafetyError("application image has invalid ESP magic")
    if not 1 <= segment_count <= MAX_IMAGE_SEGMENTS:
        raise SafetyError("application image has an invalid segment count")
    if flash_mode != ESP_IMAGE_SPI_MODE_DIO:
        raise SafetyError("application image must use DIO flash mode")
    if flash_size_freq >> 4 != ESP_IMAGE_32MB_SIZE_NIBBLE:
        raise SafetyError("application image header must declare 32 MiB flash")
    if entry_point == 0:
        raise SafetyError("application image entry point is zero")
    if image[8] != 0xEE:
        raise SafetyError("application image remaps the SPI WP pin")
    if chip_id != ESP32S3_IMAGE_CHIP_ID:
        raise SafetyError("application image is not for ESP32-S3")
    if any(image[19:23]):
        raise SafetyError("application image uses unknown reserved header fields")
    if append_digest != 1:
        raise SafetyError("application image must append a SHA-256 validation digest")

    checksum = ESP_IMAGE_CHECKSUM_MAGIC
    position = 24
    secure_version = None
    for segment_index in range(segment_count):
        if position + 8 > len(image):
            raise SafetyError("application image ends in a segment header")
        _address, length = struct.unpack_from("<II", image, position)
        position += 8
        if length == 0 or length % 4 or length >= MAX_SEGMENT_BYTES:
            raise SafetyError("application image has an invalid segment length")
        end = position + length
        if end > len(image):
            raise SafetyError("application image ends inside a segment")
        segment = image[position:end]
        if (
            segment_index == 0
            and len(segment) >= 8
            and struct.unpack_from("<I", segment, 0)[0] == ESP_APP_DESC_MAGIC
        ):
            secure_version = struct.unpack_from("<I", segment, 4)[0]
        for byte in segment:
            checksum ^= byte
        position = end

    if secure_version is None:
        raise SafetyError("first image segment lacks an ESP-IDF application descriptor")
    if secure_version != 0:
        raise SafetyError("application image uses a nonzero anti-rollback secure version")
    checksum_offset = position + (15 - (position % 16))
    if checksum_offset >= len(image):
        raise SafetyError("application image lacks its checksum")
    if any(image[position:checksum_offset]):
        raise SafetyError("application image checksum padding is not zero-filled")
    stored_checksum = image[checksum_offset]
    if stored_checksum != checksum:
        raise SafetyError("application image checksum is invalid")
    digest_offset = checksum_offset + 1
    if len(image) != digest_offset + 32:
        raise SafetyError("application image has trailing data or a secure-boot signature")
    calculated_digest = hashlib.sha256(image[:digest_offset]).digest()
    stored_digest = image[digest_offset:]
    if stored_digest != calculated_digest:
        raise SafetyError("application image validation digest is invalid")

    return EspImageInfo(
        size=len(image),
        sha256=hashlib.sha256(image).hexdigest(),
        segments=segment_count,
        entry_point=entry_point,
        flash_mode=flash_mode,
        flash_size_nibble=flash_size_freq >> 4,
        chip_id=chip_id,
        secure_version=secure_version,
        checksum=stored_checksum,
        validation_digest=stored_digest.hex(),
    )


def prepare_install_plan(
    backup_a: Path,
    backup_b: Path | None,
    app: Path,
    *,
    accept_single_backup: bool = False,
) -> tuple[InstallPlan, PartitionTable, OtaSelection, PinnedBackup, EspImageInfo]:
    if accept_single_backup:
        if backup_b is not None:
            raise SafetyError(
                "single-backup override does not accept a second backup path"
            )
        backup_a, backup_hash = validate_single_backup(backup_a)
    else:
        if backup_b is None:
            raise SafetyError(
                "second full-flash backup is required without --accept-single-backup"
            )
        backup_a, _backup_b, backup_hash = compare_backups(backup_a, backup_b)
    table = parse_partition_table(
        _read_region(backup_a, PARTITION_TABLE_OFFSET, PARTITION_TABLE_BYTES)
    )
    selection = parse_otadata(
        _read_region(backup_a, table.otadata.offset, table.otadata.size),
        len(table.ota_apps),
    )
    original = table.ota_apps[selection.active_slot]
    target = table.ota_apps[1 - selection.active_slot]
    image = parse_esp32s3_app_image(app, maximum_size=target.size)
    rounded_image_size = (image.size + FLASH_SECTOR_BYTES - 1) & ~(FLASH_SECTOR_BYTES - 1)
    if rounded_image_size > target.size:
        raise SafetyError("application image (including erase-sector rounding) does not fit inactive slot")
    target_slot = target.ota_slot
    if target_slot is None:
        raise SafetyError("inactive application does not have an OTA slot subtype")
    update_sector, next_sequence = plan_selector_switch(
        selection, target_slot, len(table.ota_apps)
    )
    plan = InstallPlan(
        backup_sha256=backup_hash,
        partition_table_offset=PARTITION_TABLE_OFFSET,
        otadata_offset=table.otadata.offset,
        original_slot=selection.active_slot,
        original_label=original.label,
        target_slot=target_slot,
        target_label=target.label,
        target_offset=target.offset,
        target_capacity=target.size,
        selector_sector_to_preserve=selection.active_sector,
        selector_sector_to_update=update_sector,
        expected_target_sequence=next_sequence,
        image_size=image.size,
        image_sha256=image.sha256,
        image_validation_digest=image.validation_digest,
    )
    return plan, table, selection, backup_a, image


def _require_private_directory(path: Path, description: str) -> Path:
    if path.is_symlink():
        raise SafetyError(f"{description} must not be a symbolic link")
    try:
        metadata = path.stat()
    except OSError as error:
        raise SafetyError(f"cannot inspect {description}: {error}") from error
    if not stat.S_ISDIR(metadata.st_mode):
        raise SafetyError(f"{description} must be a directory")
    if os.name == "posix" and metadata.st_mode & 0o077:
        raise SafetyError(
            f"{description} must not be accessible by group/other"
        )
    return path.resolve(strict=True)


def _selector_slot(entry: OtaEntry, slot_count: int) -> int:
    if not entry.crc_valid or entry.sequence == 0:
        raise SafetyError("selector is not a normal boot-valid OTA record")
    return ((entry.sequence - 1) & 0xFFFFFFFF) % slot_count


def _validate_selector_transition(
    before: bytes,
    after: bytes,
    update_sector: int,
) -> None:
    if update_sector not in (0, 1):
        raise SafetyError("selector transition has an invalid sector")
    allowed = set(
        range(update_sector * FLASH_SECTOR_BYTES,
              update_sector * FLASH_SECTOR_BYTES + 4)
    )
    allowed.update(
        range(update_sector * FLASH_SECTOR_BYTES + 28,
              update_sector * FLASH_SECTOR_BYTES + 32)
    )
    if any(
        old != new and index not in allowed
        for index, (old, new) in enumerate(zip(before, after))
    ):
        raise SafetyError(
            "selector transition changed bytes outside sequence/CRC fields"
        )
    if before == after:
        raise SafetyError("selector transition did not change the selector")


def _audit_bundle_sha256(
    files: Sequence[Path],
    application_size: int,
) -> str:
    digest = hashlib.sha256()
    exact_sizes = {
        "application.bin": application_size,
        "otadata-before.bin": OTADATA_BYTES,
        "otadata-after.bin": OTADATA_BYTES,
        "otadata-after-stock.bin": OTADATA_BYTES,
        "partition-table.bin": PARTITION_TABLE_BYTES,
    }
    for path in sorted(files, key=lambda candidate: candidate.name):
        digest.update(path.name.encode("utf-8"))
        digest.update(b"\0")
        exact_size = exact_sizes.get(path.name)
        maximum_size = (
            MAX_AUDIT_JSON_BYTES if path.name == "audit.json" else exact_size
        )
        if maximum_size is None:
            raise SafetyError(f"cannot hash unexpected audit file {path.name}")
        digest.update(
            _read_bounded_file(
                path,
                f"authenticated audit {path.name}",
                maximum_size=maximum_size,
                exact_size=exact_size,
            )
        )
    return digest.hexdigest()


def _load_current_custom_audit(
    audit_dir: Path,
    backup: PinnedBackup,
    backup_sha256: str,
    table: PartitionTable,
    original_selection: OtaSelection,
) -> tuple[Path, EspImageInfo, bytes, OtaSelection, str]:
    """Authenticate the exact installed custom image and selector transcript."""
    audit_dir = _require_private_directory(audit_dir, "current install audit")
    required_names = (
        "application.bin",
        "audit.json",
        "otadata-before.bin",
        "otadata-after.bin",
        "partition-table.bin",
    )
    files = {
        name: _require_private_regular_file(
            audit_dir / name, f"current install audit {name}"
        )
        for name in required_names
    }
    if _read_bounded_file(
        files["partition-table.bin"],
        "current install audit partition-table.bin",
        maximum_size=PARTITION_TABLE_BYTES,
        exact_size=PARTITION_TABLE_BYTES,
    ) != table.raw_sector:
        raise SafetyError("current install audit partition table differs from backup")
    try:
        document = json.loads(
            _read_bounded_file(
                files["audit.json"],
                "current install audit audit.json",
                maximum_size=MAX_AUDIT_JSON_BYTES,
            ).decode("utf-8")
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SafetyError("current install audit JSON is invalid") from error
    if not isinstance(document, dict):
        raise SafetyError("current install audit JSON is not an object")

    original = table.ota_apps[original_selection.active_slot]
    target = table.ota_apps[1 - original_selection.active_slot]
    current_app = files["application.bin"]
    current_image = parse_esp32s3_app_image(
        current_app, maximum_size=target.size
    )
    expected_fields = {
        "backup_sha256": backup_sha256,
        "image_sha256": current_image.sha256,
        "original_slot": original_selection.active_slot,
        "target_slot": target.ota_slot,
        "target_offset": target.offset,
    }
    for field, expected in expected_fields.items():
        if document.get(field) != expected:
            raise SafetyError(
                f"current install audit has mismatched {field}"
            )
    if document.get("operation") not in {"install", "upgrade-custom"}:
        raise SafetyError("current install audit operation is not trusted")

    before = _read_bounded_file(
        files["otadata-before.bin"],
        "current install audit otadata-before.bin",
        maximum_size=OTADATA_BYTES,
        exact_size=OTADATA_BYTES,
    )
    after = _read_bounded_file(
        files["otadata-after.bin"],
        "current install audit otadata-after.bin",
        maximum_size=OTADATA_BYTES,
        exact_size=OTADATA_BYTES,
    )
    before_selection = parse_otadata(before, len(table.ota_apps))
    after_selection = parse_otadata(after, len(table.ota_apps))
    target_slot = target.ota_slot
    if target_slot is None or after_selection.active_slot != target_slot:
        raise SafetyError("current install audit does not finish on the custom slot")
    fallback_sector = 1 - after_selection.active_sector
    fallback = after_selection.entries[fallback_sector]
    if (
        fallback.state not in STABLE_OTA_STATES
        or _selector_slot(fallback, len(table.ota_apps))
        != original_selection.active_slot
    ):
        raise SafetyError("current install audit lacks a stable stock fallback selector")

    operation = document.get("operation")
    if operation == "install":
        if document.get("phase") != "selector-switched-and-verified":
            raise SafetyError("current install audit is not a completed installation")
        original_otadata = _read_region(
            backup, table.otadata.offset, table.otadata.size
        )
        if before != original_otadata or before_selection != original_selection:
            raise SafetyError("initial install audit does not begin at backup selectors")
        _validate_selector_transition(before, after, after_selection.active_sector)
    else:
        if document.get("phase") != "custom-selector-restored-and-verified":
            raise SafetyError("current upgrade audit is not complete")
        after_stock_path = _require_private_regular_file(
            audit_dir / "otadata-after-stock.bin",
            "current upgrade audit otadata-after-stock.bin",
        )
        files["otadata-after-stock.bin"] = after_stock_path
        after_stock = _read_bounded_file(
            after_stock_path,
            "current upgrade audit otadata-after-stock.bin",
            maximum_size=OTADATA_BYTES,
            exact_size=OTADATA_BYTES,
        )
        stock_selection = parse_otadata(after_stock, len(table.ota_apps))
        if (
            before_selection.active_slot != target_slot
            or stock_selection.active_slot != original_selection.active_slot
        ):
            raise SafetyError("current upgrade audit has an invalid selector sequence")
        _validate_selector_transition(
            before, after_stock, stock_selection.active_sector
        )
        _validate_selector_transition(
            after_stock, after, after_selection.active_sector
        )

    return (
        current_app,
        current_image,
        after,
        after_selection,
        _audit_bundle_sha256(tuple(files.values()), current_image.size),
    )


def prepare_upgrade_plan(
    backup_a: Path,
    backup_b: Path | None,
    current_audit: Path,
    app: Path,
    *,
    accept_single_backup: bool = False,
) -> tuple[
    UpgradePlan,
    PartitionTable,
    OtaSelection,
    Path,
    Path,
    bytes,
]:
    if accept_single_backup:
        if backup_b is not None:
            raise SafetyError(
                "single-backup override does not accept a second backup path"
            )
        backup, backup_hash = validate_single_backup(backup_a)
    else:
        if backup_b is None:
            raise SafetyError(
                "second full-flash backup is required without --accept-single-backup"
            )
        backup, _backup_b, backup_hash = compare_backups(backup_a, backup_b)
    table = parse_partition_table(
        _read_region(backup, PARTITION_TABLE_OFFSET, PARTITION_TABLE_BYTES)
    )
    original_selection = parse_otadata(
        _read_region(backup, table.otadata.offset, table.otadata.size), 2
    )
    (
        current_app,
        current_image,
        current_otadata,
        current_selection,
        audit_hash,
    ) = _load_current_custom_audit(
        current_audit, backup, backup_hash, table, original_selection
    )
    target_slot = 1 - original_selection.active_slot
    target = table.ota_apps[target_slot]
    image = parse_esp32s3_app_image(app, maximum_size=target.size)
    if image.sha256 == current_image.sha256:
        raise SafetyError("new application image is byte-identical to current firmware")
    rounded_size = (
        image.size + FLASH_SECTOR_BYTES - 1
    ) & ~(FLASH_SECTOR_BYTES - 1)
    if rounded_size > target.size:
        raise SafetyError("new application does not fit the custom OTA slot")

    stock_sector, stock_sequence = plan_selector_switch(
        current_selection, original_selection.active_slot, 2
    )
    stock_sector_bytes = build_selector_sector(
        current_otadata, stock_sector, stock_sequence
    )
    after_stock = bytearray(current_otadata)
    start = stock_sector * FLASH_SECTOR_BYTES
    after_stock[start:start + FLASH_SECTOR_BYTES] = stock_sector_bytes
    stock_selection = parse_otadata(bytes(after_stock), 2)
    custom_sector, custom_sequence = plan_selector_switch(
        stock_selection, target_slot, 2
    )
    plan = UpgradePlan(
        backup_hash,
        audit_hash,
        PARTITION_TABLE_OFFSET,
        table.otadata.offset,
        original_selection.active_slot,
        table.ota_apps[original_selection.active_slot].label,
        target_slot,
        target.label,
        target.offset,
        target.size,
        current_selection.active_sector,
        current_selection.active_sequence,
        stock_sector,
        stock_sequence,
        custom_sector,
        custom_sequence,
        current_image.size,
        current_image.sha256,
        image.size,
        image.sha256,
        image.validation_digest,
    )
    return plan, table, original_selection, backup, current_app, current_otadata


def authenticate_partial_upgrade_audit(
    audit_dir: Path,
    plan: UpgradePlan,
    table: PartitionTable,
    current_app: Path,
    current_otadata: bytes,
    app: Path,
) -> bytes:
    """Authenticate a stopped upgrade at its stock-selector checkpoint."""
    audit_dir = _require_private_directory(audit_dir, "partial upgrade audit")
    required_names = (
        "application.bin",
        "application-previous.bin",
        "audit.json",
        "otadata-before.bin",
        "otadata-after-stock.bin",
        "partition-table.bin",
        "selector-stock-fallback.bin",
    )
    files = {
        name: _require_private_regular_file(
            audit_dir / name, f"partial upgrade audit {name}"
        )
        for name in required_names
    }
    try:
        document = json.loads(
            _read_bounded_file(
                files["audit.json"],
                "partial upgrade audit audit.json",
                maximum_size=MAX_AUDIT_JSON_BYTES,
            ).decode("utf-8")
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SafetyError("partial upgrade audit JSON is invalid") from error
    if not isinstance(document, dict):
        raise SafetyError("partial upgrade audit JSON is not an object")
    expected_fields = {
        "operation": "upgrade-custom",
        "phase": "stock-selector-verified",
        "backup_sha256": plan.backup_sha256,
        "current_image_sha256": plan.current_image_sha256,
        "image_sha256": plan.image_sha256,
        "install_audit_sha256": plan.install_audit_sha256,
        "original_slot": plan.original_slot,
        "target_slot": plan.target_slot,
        "target_offset": plan.target_offset,
    }
    for field, expected in expected_fields.items():
        if document.get(field) != expected:
            raise SafetyError(f"partial upgrade audit has mismatched {field}")
    if _read_bounded_file(
        files["partition-table.bin"],
        "partial upgrade audit partition-table.bin",
        maximum_size=PARTITION_TABLE_BYTES,
        exact_size=PARTITION_TABLE_BYTES,
    ) != table.raw_sector:
        raise SafetyError("partial upgrade audit partition table differs")
    audit_application = _read_bounded_file(
        files["application.bin"],
        "partial upgrade audit application.bin",
        maximum_size=plan.target_capacity,
        exact_size=plan.image_size,
    )
    source_application = _read_bounded_file(
        app,
        "source application image",
        maximum_size=plan.target_capacity,
        exact_size=plan.image_size,
    )
    if audit_application != source_application:
        raise SafetyError("partial upgrade audit application differs from source image")
    audit_previous_application = _read_bounded_file(
        files["application-previous.bin"],
        "partial upgrade audit application-previous.bin",
        maximum_size=plan.target_capacity,
        exact_size=plan.current_image_size,
    )
    source_previous_application = _read_bounded_file(
        current_app,
        "current audited application image",
        maximum_size=plan.target_capacity,
        exact_size=plan.current_image_size,
    )
    if audit_previous_application != source_previous_application:
        raise SafetyError("partial upgrade audit previous application differs")
    if _read_bounded_file(
        files["otadata-before.bin"],
        "partial upgrade audit otadata-before.bin",
        maximum_size=OTADATA_BYTES,
        exact_size=OTADATA_BYTES,
    ) != current_otadata:
        raise SafetyError("partial upgrade audit starting selector differs")

    before_selection = parse_otadata(current_otadata, len(table.ota_apps))
    stock_sector, stock_sequence = plan_selector_switch(
        before_selection, plan.original_slot, len(table.ota_apps)
    )
    if (
        stock_sector != plan.stock_selector_sector_to_update
        or stock_sequence != plan.expected_stock_sequence
    ):
        raise SafetyError("partial upgrade audit stock selector plan differs")
    expected_sector = build_selector_sector(
        current_otadata, stock_sector, stock_sequence
    )
    if _read_bounded_file(
        files["selector-stock-fallback.bin"],
        "partial upgrade audit selector-stock-fallback.bin",
        maximum_size=FLASH_SECTOR_BYTES,
        exact_size=FLASH_SECTOR_BYTES,
    ) != expected_sector:
        raise SafetyError("partial upgrade audit stock selector sector differs")
    expected_after = bytearray(current_otadata)
    start = stock_sector * FLASH_SECTOR_BYTES
    expected_after[start:start + FLASH_SECTOR_BYTES] = expected_sector
    after_stock = _read_bounded_file(
        files["otadata-after-stock.bin"],
        "partial upgrade audit otadata-after-stock.bin",
        maximum_size=OTADATA_BYTES,
        exact_size=OTADATA_BYTES,
    )
    if after_stock != bytes(expected_after):
        raise SafetyError("partial upgrade audit stock selector transcript differs")
    _validate_selector_transition(current_otadata, after_stock, stock_sector)
    selection = parse_otadata(after_stock, len(table.ota_apps))
    if (
        selection.active_slot != plan.original_slot
        or selection.active_sector != stock_sector
        or selection.active_sequence != stock_sequence
    ):
        raise SafetyError("partial upgrade audit does not finish on expected stock selector")
    return after_stock


def parse_security_summary(document: object) -> None:
    if not isinstance(document, dict):
        raise SafetyError("espefuse security report is not a JSON object")
    try:
        secure_boot = document["SECURE_BOOT_EN"]
        flash_crypt = document["SPI_BOOT_CRYPT_CNT"]
        secure_version = document["SECURE_VERSION"]
    except KeyError as error:
        raise SafetyError("espefuse report is missing a required security eFuse") from error
    for name, record in (
        ("SECURE_BOOT_EN", secure_boot),
        ("SPI_BOOT_CRYPT_CNT", flash_crypt),
        ("SECURE_VERSION", secure_version),
    ):
        if not isinstance(record, dict) or record.get("readable") is not True:
            raise SafetyError(f"{name} is not unambiguously readable")
        if record.get("name") != name:
            raise SafetyError(f"espefuse returned a mismatched {name} record")
    try:
        secure_boot_raw = int(str(secure_boot["raw_value"]), 0)
        flash_crypt_raw = int(str(flash_crypt["raw_value"]), 0)
        secure_version_raw = int(str(secure_version["raw_value"]), 0)
    except (KeyError, TypeError, ValueError) as error:
        raise SafetyError("espefuse security values are not parseable") from error
    if secure_boot_raw != 0 or secure_boot.get("value") is not False:
        raise SafetyError("secure boot is enabled or ambiguous; refusing mutation")
    if flash_crypt_raw != 0 or flash_crypt.get("value") != "Disable":
        raise SafetyError("flash encryption is enabled or ambiguous; refusing mutation")
    if secure_version_raw != 0:
        raise SafetyError("anti-rollback secure version is nonzero; refusing mutation")


Runner = Callable[
    [Sequence[str], str, Optional[dict[str, str]]],
    subprocess.CompletedProcess,
]


def _read_bounded_file(
    path: Path,
    description: str,
    *,
    maximum_size: int,
    exact_size: int | None = None,
    require_owner: bool = True,
    require_private: bool = True,
) -> bytes:
    """Read one stable regular file without following its final path component."""
    if maximum_size < 0 or exact_size is not None and (
        exact_size < 0 or exact_size > maximum_size
    ):
        raise ValueError("invalid bounded-file size contract")
    no_follow = getattr(os, "O_NOFOLLOW", None)
    if no_follow is None:
        raise SafetyError("this platform cannot safely open recovery artifacts")
    flags = os.O_RDONLY | no_follow | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SafetyError(f"cannot safely open {description}") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise SafetyError(f"{description} must be a regular file")
        if require_owner and before.st_uid not in {0, os.geteuid()}:
            raise SafetyError(f"{description} must be owned by root or the operator")
        if require_private and before.st_mode & 0o077:
            raise SafetyError(
                f"{description} must not be readable or writable by group/other"
            )
        if exact_size is not None and before.st_size != exact_size:
            raise SafetyError(f"{description} must be exactly {exact_size} bytes")
        if before.st_size > maximum_size:
            raise SafetyError(f"{description} must be at most {maximum_size} bytes")

        data = bytearray()
        read_limit = maximum_size + 1
        while len(data) < read_limit:
            chunk = os.read(descriptor, min(1024 * 1024, read_limit - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(descriptor)
        if _FileIdentity.from_stat(before) != _FileIdentity.from_stat(after):
            raise SafetyError(f"{description} changed while it was being read")
        if len(data) > maximum_size:
            raise SafetyError(f"{description} must be at most {maximum_size} bytes")
        if exact_size is not None and len(data) != exact_size:
            raise SafetyError(f"{description} must be exactly {exact_size} bytes")
        if len(data) != before.st_size:
            raise SafetyError(f"{description} changed while it was being read")
        return bytes(data)
    finally:
        os.close(descriptor)


def _inode_identity(metadata: os.stat_result) -> tuple[int, int]:
    return metadata.st_dev, metadata.st_ino


def _open_backup_candidate(
    path: Path,
    description: str,
) -> tuple[int, Path, os.stat_result]:
    no_follow = getattr(os, "O_NOFOLLOW", None)
    if no_follow is None or not hasattr(os, "pread"):
        raise SafetyError("this platform cannot safely pin full-flash backups")
    flags = os.O_RDONLY | no_follow | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SafetyError(f"cannot safely open {description}") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise SafetyError(f"{description} must be a regular non-symlink file")
        if metadata.st_uid not in {0, os.geteuid()}:
            raise SafetyError(f"{description} must be owned by root or the operator")
        if metadata.st_mode & 0o077:
            raise SafetyError(
                f"{description} must not be readable or writable by group/other"
            )
        if metadata.st_size != FLASH_BYTES:
            raise SafetyError(f"{description} must be exactly {FLASH_BYTES} bytes")
        try:
            canonical = path.resolve(strict=True)
            _validate_no_symlink_ancestry(canonical, description)
            if _path_has_allow_acl(canonical, description):
                raise SafetyError(f"{description} has an extended ALLOW ACL")
            path_metadata = os.stat(canonical, follow_symlinks=False)
        except OSError as error:
            raise SafetyError(f"cannot resolve {description}") from error
        if (
            not stat.S_ISREG(path_metadata.st_mode)
            or _inode_identity(path_metadata) != _inode_identity(metadata)
        ):
            raise SafetyError(f"{description} changed while it was being pinned")
        return descriptor, canonical, metadata
    except BaseException:
        os.close(descriptor)
        raise


def _pread_exact(
    descriptor: int,
    offset: int,
    size: int,
    description: str,
) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = os.pread(
            descriptor,
            min(1024 * 1024, size - len(data)),
            offset + len(data),
        )
        if not chunk:
            raise SafetyError(f"{description} ended during an exact descriptor read")
        data.extend(chunk)
    return bytes(data)


def _finish_backup_read(
    descriptor: int,
    before: os.stat_result,
    description: str,
) -> None:
    if os.pread(descriptor, 1, FLASH_BYTES):
        raise SafetyError(f"{description} exceeds the exact 32 MiB size")
    after = os.fstat(descriptor)
    if _FileIdentity.from_stat(before) != _FileIdentity.from_stat(after):
        raise SafetyError(f"{description} changed while it was being read")
    if after.st_size != FLASH_BYTES:
        raise SafetyError(f"{description} must remain exactly {FLASH_BYTES} bytes")


def _sha256_exact_backup_descriptor(
    descriptor: int,
    before: os.stat_result,
    description: str,
) -> str:
    digest = hashlib.sha256()
    for offset in range(0, FLASH_BYTES, 1024 * 1024):
        size = min(1024 * 1024, FLASH_BYTES - offset)
        digest.update(_pread_exact(descriptor, offset, size, description))
    _finish_backup_read(descriptor, before, description)
    return digest.hexdigest()


def _path_has_write_acl(path: Path, description: str) -> bool:
    if sys.platform != "darwin":
        return False
    try:
        completed = subprocess.run(
            [str(MACOS_LS_PATH), "-lde", str(path)],
            check=False,
            capture_output=True,
            text=True,
            env=SAFE_TOOL_ENV,
        )
    except OSError as error:
        raise SafetyError(f"could not inspect {description} ACL") from error
    if completed.returncode != 0:
        raise SafetyError(f"could not inspect {description} ACL")
    for line in completed.stdout.splitlines()[1:]:
        if " allow " not in line:
            continue
        rights = line.split(" allow ", 1)[1].strip().split(",")
        if WRITE_ACL_RIGHTS.intersection(right.strip() for right in rights):
            return True
    return False


def _path_has_allow_acl(path: Path, description: str) -> bool:
    if sys.platform != "darwin":
        return False
    try:
        completed = subprocess.run(
            [str(MACOS_LS_PATH), "-lde", str(path)],
            check=False,
            capture_output=True,
            text=True,
            env=SAFE_TOOL_ENV,
        )
    except OSError as error:
        raise SafetyError(f"could not inspect {description} ACL") from error
    if completed.returncode != 0:
        raise SafetyError(f"could not inspect {description} ACL")
    return any(" allow " in line for line in completed.stdout.splitlines()[1:])


def _validate_secure_component(
    path: Path,
    description: str,
    *,
    require_directory: bool,
) -> os.stat_result:
    try:
        metadata = os.lstat(path)
    except OSError as error:
        raise SafetyError(f"cannot inspect {description}: {path}") from error
    if stat.S_ISLNK(metadata.st_mode):
        raise SafetyError(f"{description} must not contain symlink components: {path}")
    if require_directory and not stat.S_ISDIR(metadata.st_mode):
        raise SafetyError(f"{description} ancestor is not a directory: {path}")
    if metadata.st_uid not in {0, os.geteuid()}:
        raise SafetyError(f"{description} is not owned by root or the operator: {path}")
    trusted_applications_container = False
    if (
        sys.platform == "darwin"
        and description == "ESP-IDF Python"
        and path == Path("/Applications")
    ):
        try:
            admin_gid = grp.getgrnam("admin").gr_gid
        except KeyError:
            admin_gid = -1
        trusted_applications_container = (
            metadata.st_uid == 0
            and metadata.st_gid == admin_gid
            and metadata.st_mode & 0o002 == 0
        )
    if metadata.st_mode & 0o002 or (
        metadata.st_mode & 0o020 and not trusted_applications_container
    ):
        raise SafetyError(f"{description} is group/world writable: {path}")
    if _path_has_write_acl(path, description):
        raise SafetyError(f"{description} grants write access by ACL: {path}")
    return metadata


def _validate_no_symlink_ancestry(path: Path, description: str) -> None:
    if not path.is_absolute():
        raise SafetyError(f"{description} must be an absolute path")
    current = Path(path.anchor)
    _validate_secure_component(current, description, require_directory=True)
    for component in path.parts[1:-1]:
        current /= component
        _validate_secure_component(current, description, require_directory=True)


def _stable_executable_digest(
    path: Path,
    description: str,
) -> tuple[_FileIdentity, str]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SafetyError(f"cannot open {description} without following links") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_mode & 0o111 == 0:
            raise SafetyError(f"{description} is not a regular executable file")
        if before.st_uid not in {0, os.geteuid()}:
            raise SafetyError(f"{description} is not owned by root or the operator")
        if before.st_mode & 0o022:
            raise SafetyError(f"{description} is group/world writable")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(descriptor)
        if _FileIdentity.from_stat(before) != _FileIdentity.from_stat(after):
            raise SafetyError(f"{description} changed while it was being authenticated")
        return _FileIdentity.from_stat(after), digest.hexdigest()
    finally:
        os.close(descriptor)


@dataclass(frozen=True)
class PinnedExecutable:
    invocation_path: Path
    canonical_path: Path
    identity: _FileIdentity
    sha256: str
    description: str
    invocation_link_identity: _FileIdentity | None = None

    def revalidate(self) -> None:
        _validate_no_symlink_ancestry(self.canonical_path, self.description)
        _validate_secure_component(
            self.canonical_path, self.description, require_directory=False
        )
        if self.invocation_link_identity is None:
            if self.invocation_path != self.canonical_path:
                raise SafetyError(f"{self.description} canonical path changed")
        else:
            _validate_no_symlink_ancestry(self.invocation_path, self.description)
            try:
                link_metadata = os.lstat(self.invocation_path)
            except OSError as error:
                raise SafetyError(f"{self.description} virtualenv link disappeared") from error
            if not stat.S_ISLNK(link_metadata.st_mode):
                raise SafetyError(f"{self.description} virtualenv link was replaced")
            if _FileIdentity.from_stat(link_metadata) != self.invocation_link_identity:
                raise SafetyError(f"{self.description} virtualenv link changed")
            try:
                current_target = self.invocation_path.resolve(strict=True)
            except OSError as error:
                raise SafetyError(f"{self.description} virtualenv target is unavailable") from error
            if current_target != self.canonical_path:
                raise SafetyError(f"{self.description} virtualenv target changed")
        identity, digest = _stable_executable_digest(
            self.canonical_path, self.description
        )
        if identity != self.identity or digest != self.sha256:
            raise SafetyError(f"{self.description} identity or SHA-256 changed")


@dataclass(frozen=True)
class _PythonRuntimeEntry:
    relative_path: str
    kind: str
    identity: _FileIdentity
    content_identity: str


@dataclass(frozen=True)
class PinnedPythonEnvironment:
    """Local-integrity snapshot of the virtualenv used for recovery modules."""

    root: Path
    runtime_root: Path
    interpreter: PinnedExecutable
    manifest: tuple[_PythonRuntimeEntry, ...]
    runtime_manifest: tuple[_PythonRuntimeEntry, ...]

    def revalidate(self) -> None:
        self.interpreter.revalidate()
        current = _build_python_environment_manifest(
            self.root,
            self.interpreter,
            validate_security=False,
            allow_interpreter_aliases=True,
        )
        current_runtime = _build_python_environment_manifest(
            self.runtime_root,
            self.interpreter,
            validate_security=False,
            allow_interpreter_aliases=False,
        )
        if current != self.manifest or current_runtime != self.runtime_manifest:
            raise SafetyError(
                "ESP-IDF Python environment or base runtime identity or content changed"
            )


@dataclass(frozen=True)
class ValidatedToolchain:
    espflash: PinnedExecutable
    idf_python: PinnedExecutable
    python_environment: PinnedPythonEnvironment
    idf_path: Path

    def __iter__(self):
        # Preserve the established three-value unpacking API while retaining
        # the authenticated identities for the mutating runner.
        yield str(self.espflash.invocation_path)
        yield str(self.idf_python.invocation_path)
        yield self.idf_path

    def secure_runner(self, runner: Runner = None) -> Runner:
        base_runner = _default_runner if runner is None else runner
        pins = {
            str(self.espflash.invocation_path): self.espflash,
            str(self.idf_python.invocation_path): self.idf_python,
        }

        def run(
            command: Sequence[str],
            description: str,
            environment: dict[str, str] | None = None,
        ) -> subprocess.CompletedProcess:
            if not command or command[0] not in pins:
                raise SafetyError("refusing to invoke an unpinned recovery executable")
            if environment is not None:
                raise SafetyError("pinned recovery tools do not accept caller environment")
            pin = pins[command[0]]
            is_python = command[0] == str(self.idf_python.invocation_path)
            execution_environment = dict(SAFE_TOOL_ENV)
            if is_python:
                if (
                    len(command) < 5
                    or list(command[:4])
                    != [command[0], "-I", "-B", "-m"]
                    or command[4] not in {"esptool", "espefuse"}
                ):
                    raise SafetyError(
                        "ESP-IDF Python invocation must use the exact isolated "
                        "-I -B -m esptool/espefuse prefix"
                    )
                execution_environment["PYTHONDONTWRITEBYTECODE"] = "1"
                execution_environment["PYTHONNOUSERSITE"] = "1"
                self.python_environment.revalidate()
            else:
                pin.revalidate()
            try:
                return base_runner(command, description, execution_environment)
            finally:
                if is_python:
                    self.python_environment.revalidate()
                else:
                    pin.revalidate()

        return run


def _default_runner(command: Sequence[str], description: str, environment: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    try:
        completed = subprocess.run(
            list(command),
            check=False,
            capture_output=True,
            text=True,
            env=environment,
        )
    except OSError as error:
        raise SafetyError(f"could not run {description}: {error}") from error
    if completed.returncode != 0:
        # Tool output may contain MAC addresses, paths, or other recovery data.
        raise SafetyError(f"{description} failed with exit status {completed.returncode}; output suppressed")
    return completed


def _run_idempotent_serial_command(
    command: Sequence[str],
    description: str,
    runner: Runner,
    attempts: int,
    before_attempt: Callable[[], None] | None = None,
) -> subprocess.CompletedProcess:
    """Retry one byte-identical serial operation a bounded number of times."""
    if attempts < 1:
        raise SafetyError("serial retry count must be positive")
    fixed_command = tuple(command)
    last_error: SafetyError | None = None
    for _attempt in range(attempts):
        if before_attempt is not None:
            # Local identity failures are deterministic trust violations, not
            # transient serial errors, so never hide or retry them.
            before_attempt()
        try:
            return runner(fixed_command, description, None)
        except SafetyError as error:
            last_error = error
    raise SafetyError(
        f"{description} failed after {attempts} byte-identical attempts"
    ) from last_error


def _resolve_executable(
    value: str,
    description: str,
    *,
    allow_virtualenv_link: bool = False,
) -> PinnedExecutable:
    if not value or not os.path.isabs(value):
        raise SafetyError(f"{description} must be an explicit absolute path")
    if value != os.path.normpath(value) or any(character in value for character in "\r\n\0"):
        raise SafetyError(f"{description} path must use an unambiguous canonical spelling")
    invocation = Path(value)
    _validate_no_symlink_ancestry(invocation, description)
    try:
        invocation_metadata = os.lstat(invocation)
    except OSError as error:
        raise SafetyError(f"{description} does not exist") from error

    link_identity: _FileIdentity | None = None
    if stat.S_ISLNK(invocation_metadata.st_mode):
        if not allow_virtualenv_link:
            raise SafetyError(f"{description} must not be a symlink")
        virtualenv_root = invocation.parent.parent
        marker = virtualenv_root / "pyvenv.cfg"
        if invocation.parent.name != "bin" or not marker.is_file():
            raise SafetyError(
                f"{description} final symlink is allowed only for a Python virtualenv"
            )
        _validate_secure_component(marker, description, require_directory=False)
        if invocation_metadata.st_uid not in {0, os.geteuid()}:
            raise SafetyError(f"{description} virtualenv link has an untrusted owner")
        link_identity = _FileIdentity.from_stat(invocation_metadata)
        try:
            canonical = invocation.resolve(strict=True)
        except OSError as error:
            raise SafetyError(f"{description} virtualenv target is unavailable") from error
    else:
        canonical = invocation.resolve(strict=True)
        if canonical != invocation:
            raise SafetyError(f"{description} path must not contain symlinks")

    _validate_no_symlink_ancestry(canonical, description)
    _validate_secure_component(canonical, description, require_directory=False)
    identity, digest = _stable_executable_digest(canonical, description)
    pin = PinnedExecutable(
        invocation,
        canonical,
        identity,
        digest,
        description,
        link_identity,
    )
    pin.revalidate()
    return pin


def _path_is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _validate_python_environment_metadata(
    metadata: os.stat_result,
    path: Path,
    *,
    kind: str,
    validate_acl: bool,
) -> None:
    description = "ESP-IDF Python environment"
    if metadata.st_uid not in {0, os.geteuid()}:
        raise SafetyError(f"{description} has an untrusted owner: {path}")
    if kind != "symlink" and metadata.st_mode & 0o022:
        raise SafetyError(f"{description} is group/world writable: {path}")
    if validate_acl and _path_has_write_acl(path, description):
        raise SafetyError(f"{description} grants write access by ACL: {path}")


def _hash_python_environment_file(
    parent_descriptor: int,
    name: str,
    path: Path,
    root: Path,
    expected: os.stat_result,
    *,
    validate_security: bool,
) -> tuple[_FileIdentity, str]:
    no_follow = getattr(os, "O_NOFOLLOW", None)
    if no_follow is None or os.open not in os.supports_dir_fd:
        raise SafetyError(
            "this platform cannot safely authenticate the ESP-IDF Python environment"
        )
    flags = os.O_RDONLY | no_follow | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
    except OSError as error:
        raise SafetyError(
            f"cannot safely open ESP-IDF Python environment file: {path}"
        ) from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise SafetyError(
                f"ESP-IDF Python environment entry is not a regular file: {path}"
            )
        if _FileIdentity.from_stat(before) != _FileIdentity.from_stat(expected):
            raise SafetyError(
                f"ESP-IDF Python environment entry changed while opening: {path}"
            )
        _validate_python_environment_metadata(
            before,
            path,
            kind="file",
            validate_acl=validate_security,
        )
        digest = hashlib.sha256()
        pth_content = bytearray()
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            if path.suffix == ".pth":
                pth_content.extend(chunk)
        after = os.fstat(descriptor)
        if _FileIdentity.from_stat(before) != _FileIdentity.from_stat(after):
            raise SafetyError(
                f"ESP-IDF Python environment file changed while hashing: {path}"
            )
        if path.suffix == ".pth":
            try:
                lines = pth_content.decode("utf-8").splitlines()
            except UnicodeDecodeError as error:
                raise SafetyError(
                    f"ESP-IDF Python environment .pth file is not UTF-8: {path}"
                ) from error
            for line in lines:
                candidate = line.strip()
                if not candidate or candidate.startswith("#") or candidate.startswith("import "):
                    continue
                resolved_entry = (path.parent / candidate).resolve(strict=False)
                if not _path_is_within(resolved_entry, root):
                    raise SafetyError(
                        f"ESP-IDF Python environment .pth entry escapes its root: {path}"
                    )
        return _FileIdentity.from_stat(after), digest.hexdigest()
    finally:
        os.close(descriptor)


def _build_python_environment_manifest(
    root: Path,
    interpreter: PinnedExecutable,
    *,
    validate_security: bool,
    allow_interpreter_aliases: bool,
) -> tuple[_PythonRuntimeEntry, ...]:
    """Snapshot a virtualenv without following names during traversal."""
    no_follow = getattr(os, "O_NOFOLLOW", None)
    directory_flag = getattr(os, "O_DIRECTORY", None)
    required_dir_fd_calls = (os.open, os.stat, os.readlink)
    if (
        no_follow is None
        or directory_flag is None
        or os.listdir not in os.supports_fd
        or any(call not in os.supports_dir_fd for call in required_dir_fd_calls)
    ):
        raise SafetyError(
            "this platform cannot safely authenticate the ESP-IDF Python environment"
        )
    try:
        if root.resolve(strict=True) != root:
            raise SafetyError(
                "ESP-IDF Python environment root must be canonical without symlinks"
            )
    except OSError as error:
        raise SafetyError("ESP-IDF Python environment root is unavailable") from error

    directory_flags = (
        os.O_RDONLY | directory_flag | no_follow | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        root_descriptor = os.open(root, directory_flags)
    except OSError as error:
        raise SafetyError("cannot safely open the ESP-IDF Python environment") from error

    entries: list[_PythonRuntimeEntry] = []
    total_regular_bytes = 0

    def record(entry: _PythonRuntimeEntry) -> None:
        nonlocal total_regular_bytes
        if len(entries) >= MAX_PYTHON_RUNTIME_ENTRIES:
            raise SafetyError("ESP-IDF Python runtime manifest has too many entries")
        if entry.kind == "file":
            if entry.identity.size > MAX_PYTHON_RUNTIME_BYTES - total_regular_bytes:
                raise SafetyError("ESP-IDF Python runtime manifest is too large")
            total_regular_bytes += entry.identity.size
        entries.append(entry)

    def visit(
        directory_descriptor: int,
        relative: Path,
        physical: Path,
        expected: os.stat_result | None,
    ) -> None:
        before = os.fstat(directory_descriptor)
        if not stat.S_ISDIR(before.st_mode):
            raise SafetyError(
                f"ESP-IDF Python environment entry is not a directory: {physical}"
            )
        if expected is not None and (
            _FileIdentity.from_stat(before) != _FileIdentity.from_stat(expected)
        ):
            raise SafetyError(
                f"ESP-IDF Python environment directory changed while opening: {physical}"
            )
        _validate_python_environment_metadata(
            before,
            physical,
            kind="directory",
            validate_acl=validate_security,
        )
        record(
            _PythonRuntimeEntry(
                "." if relative == Path(".") else relative.as_posix(),
                "directory",
                _FileIdentity.from_stat(before),
                "",
            )
        )
        try:
            names = sorted(os.listdir(directory_descriptor))
        except OSError as error:
            raise SafetyError(
                f"cannot enumerate ESP-IDF Python environment directory: {physical}"
            ) from error
        for name in names:
            if name in {".", ".."} or "/" in name or "\0" in name:
                raise SafetyError("ESP-IDF Python environment has an ambiguous entry")
            child_relative = Path(name) if relative == Path(".") else relative / name
            child_path = root / child_relative
            try:
                child_metadata = os.stat(
                    name,
                    dir_fd=directory_descriptor,
                    follow_symlinks=False,
                )
            except OSError as error:
                raise SafetyError(
                    f"cannot inspect ESP-IDF Python environment entry: {child_path}"
                ) from error

            if stat.S_ISDIR(child_metadata.st_mode):
                try:
                    child_descriptor = os.open(
                        name, directory_flags, dir_fd=directory_descriptor
                    )
                except OSError as error:
                    raise SafetyError(
                        f"cannot safely open ESP-IDF Python environment directory: {child_path}"
                    ) from error
                try:
                    visit(
                        child_descriptor,
                        child_relative,
                        child_path,
                        child_metadata,
                    )
                finally:
                    os.close(child_descriptor)
                continue

            if stat.S_ISREG(child_metadata.st_mode):
                if (
                    child_metadata.st_size < 0
                    or child_metadata.st_size
                    > MAX_PYTHON_RUNTIME_BYTES - total_regular_bytes
                ):
                    raise SafetyError("ESP-IDF Python runtime manifest is too large")
                identity, digest = _hash_python_environment_file(
                    directory_descriptor,
                    name,
                    child_path,
                    root,
                    child_metadata,
                    validate_security=validate_security,
                )
                record(
                    _PythonRuntimeEntry(
                        child_relative.as_posix(), "file", identity, digest
                    )
                )
                continue

            if stat.S_ISLNK(child_metadata.st_mode):
                _validate_python_environment_metadata(
                    child_metadata,
                    child_path,
                    kind="symlink",
                    validate_acl=validate_security,
                )
                try:
                    target = os.readlink(name, dir_fd=directory_descriptor)
                    after_link = os.stat(
                        name,
                        dir_fd=directory_descriptor,
                        follow_symlinks=False,
                    )
                    resolved = child_path.resolve(strict=True)
                except OSError as error:
                    raise SafetyError(
                        f"ESP-IDF Python environment has an unsafe symlink: {child_path}"
                    ) from error
                if (
                    _FileIdentity.from_stat(child_metadata)
                    != _FileIdentity.from_stat(after_link)
                ):
                    raise SafetyError(
                        f"ESP-IDF Python environment symlink changed: {child_path}"
                    )
                internal_target = _path_is_within(resolved, root)
                interpreter_alias = (
                    allow_interpreter_aliases
                    and child_path.parent == root / "bin"
                    and re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", name) is not None
                    and resolved == interpreter.canonical_path
                )
                if not internal_target and not interpreter_alias:
                    raise SafetyError(
                        "ESP-IDF Python environment symlink escapes its trusted root: "
                        f"{child_path}"
                    )
                record(
                    _PythonRuntimeEntry(
                        child_relative.as_posix(),
                        "symlink",
                        _FileIdentity.from_stat(after_link),
                        target,
                    )
                )
                continue

            raise SafetyError(
                f"ESP-IDF Python environment has a special file: {child_path}"
            )

        after = os.fstat(directory_descriptor)
        if _FileIdentity.from_stat(before) != _FileIdentity.from_stat(after):
            raise SafetyError(
                f"ESP-IDF Python environment directory changed while hashing: {physical}"
            )

    try:
        visit(root_descriptor, Path("."), root, None)
    finally:
        os.close(root_descriptor)
    return tuple(entries)


def _pin_python_environment(
    interpreter: PinnedExecutable,
) -> PinnedPythonEnvironment:
    invocation = interpreter.invocation_path
    root = invocation.parent.parent
    if invocation.parent.name != "bin":
        raise SafetyError(
            "ESP-IDF Python must be the bin/python executable from a virtualenv"
        )
    _validate_no_symlink_ancestry(root, "ESP-IDF Python environment")
    _validate_secure_component(
        root,
        "ESP-IDF Python environment",
        require_directory=True,
    )
    marker = root / "pyvenv.cfg"
    try:
        marker_text = _read_bounded_file(
            marker,
            "ESP-IDF Python virtualenv marker",
            maximum_size=64 * 1024,
            require_private=False,
        ).decode("utf-8")
    except (SafetyError, UnicodeDecodeError) as error:
        raise SafetyError("ESP-IDF Python virtualenv marker is invalid") from error
    settings = {}
    for line in marker_text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            settings[key.strip().lower()] = value.strip().lower()
    if settings.get("include-system-site-packages") != "false":
        raise SafetyError(
            "ESP-IDF Python virtualenv must disable system site packages"
        )
    canonical = interpreter.canonical_path
    runtime_root = canonical.parent.parent
    if (
        canonical.parent.name != "bin"
        or re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", canonical.name) is None
        or runtime_root == Path(runtime_root.anchor)
        or len(runtime_root.parts) < 4
    ):
        raise SafetyError(
            "ESP-IDF Python canonical interpreter has an unsafe runtime layout"
        )
    try:
        if runtime_root.resolve(strict=True) != runtime_root:
            raise SafetyError("ESP-IDF Python base runtime root must be canonical")
    except OSError as error:
        raise SafetyError("ESP-IDF Python base runtime root is unavailable") from error
    _validate_no_symlink_ancestry(runtime_root, "ESP-IDF Python")
    _validate_secure_component(
        runtime_root,
        "ESP-IDF Python",
        require_directory=True,
    )
    manifest = _build_python_environment_manifest(
        root,
        interpreter,
        validate_security=True,
        allow_interpreter_aliases=True,
    )
    stable_manifest = _build_python_environment_manifest(
        root,
        interpreter,
        validate_security=False,
        allow_interpreter_aliases=True,
    )
    if stable_manifest != manifest:
        raise SafetyError("ESP-IDF Python environment changed while being pinned")
    runtime_manifest = _build_python_environment_manifest(
        runtime_root,
        interpreter,
        validate_security=True,
        allow_interpreter_aliases=False,
    )
    stable_runtime_manifest = _build_python_environment_manifest(
        runtime_root,
        interpreter,
        validate_security=False,
        allow_interpreter_aliases=False,
    )
    if stable_runtime_manifest != runtime_manifest:
        raise SafetyError("ESP-IDF Python base runtime changed while being pinned")
    return PinnedPythonEnvironment(
        root,
        runtime_root,
        interpreter,
        manifest,
        runtime_manifest,
    )


def validate_idf_tree(idf_path: Path) -> Path:
    root = idf_path.expanduser().resolve(strict=True)
    version_file = root / "tools/cmake/version.cmake"
    try:
        version_text = _read_bounded_file(
            version_file,
            "ESP-IDF version metadata",
            maximum_size=MAX_IDF_VERSION_METADATA_BYTES,
            require_owner=False,
            require_private=False,
        ).decode("utf-8")
    except (SafetyError, UnicodeDecodeError) as error:
        raise SafetyError("cannot read ESP-IDF version metadata") from error
    version_parts = []
    for key in ("MAJOR", "MINOR", "PATCH"):
        match = re.search(rf"set\(IDF_VERSION_{key} (\d+)\)", version_text)
        if not match:
            raise SafetyError("ESP-IDF version metadata is incomplete")
        version_parts.append(match.group(1))
    if ".".join(version_parts) != AUDITED_IDF_VERSION:
        raise SafetyError(f"installer requires exact ESP-IDF {AUDITED_IDF_VERSION}")
    for relative, expected_hash in AUDITED_IDF_FILES.items():
        candidate = root / relative
        if not candidate.is_file() or _sha256_path(candidate) != expected_hash:
            raise SafetyError(f"audited ESP-IDF helper differs: {relative}")
    return root


def validate_toolchain(
    espflash: str,
    idf_python: str,
    idf_path: Path,
    app: Path | None,
    runner: Runner = _default_runner,
) -> ValidatedToolchain:
    espflash_pin = _resolve_executable(espflash, "espflash")
    idf_python_pin = _resolve_executable(
        idf_python, "ESP-IDF Python", allow_virtualenv_link=True
    )
    python_environment = _pin_python_environment(idf_python_pin)
    idf_path = validate_idf_tree(idf_path)
    toolchain = ValidatedToolchain(
        espflash_pin,
        idf_python_pin,
        python_environment,
        idf_path,
    )
    checked_runner = toolchain.secure_runner(runner)
    espflash = str(espflash_pin.invocation_path)
    idf_python = str(idf_python_pin.invocation_path)
    espflash_version = checked_runner(
        [espflash, "--version"], "espflash version probe", None
    ).stdout.strip()
    if espflash_version != f"espflash {AUDITED_ESPFLASH_VERSION}":
        raise SafetyError(f"installer requires exact espflash {AUDITED_ESPFLASH_VERSION}")
    esptool_version = checked_runner(
        [idf_python, "-I", "-B", "-m", "esptool", "version"],
        "esptool version probe",
        None,
    ).stdout
    if f"esptool.py v{AUDITED_ESPTOOL_VERSION}" not in {
        line.strip() for line in esptool_version.splitlines()
    }:
        raise SafetyError(f"installer requires exact esptool {AUDITED_ESPTOOL_VERSION}")
    if app is not None:
        info = checked_runner(
            [
                idf_python,
                "-I",
                "-B",
                "-m",
                "esptool",
                "--chip",
                "esp32s3",
                "image_info",
                str(app),
            ],
            "esptool image_info",
            None,
        ).stdout
        lowered = info.lower()
        if "checksum:" not in lowered or "validation hash:" not in lowered or "invalid" in lowered:
            raise SafetyError("esptool did not independently validate the application image")
    return toolchain


def _espflash_base(espflash: str) -> list[str]:
    return [espflash, "--skip-update-check"]


def espflash_read_command(espflash: str, port: str, offset: int, size: int, output: Path) -> list[str]:
    return _espflash_base(espflash) + [
        "read-flash",
        "--chip", "esp32s3",
        "--port", port,
        "--baud", str(SERIAL_BAUD),
        "--max-in-flight", "1",
        "--block-size", hex(READ_BLOCK_BYTES),
        "--after", "no-reset-no-stub",
        hex(offset), str(size), str(output),
    ]


def espflash_write_command(espflash: str, port: str, offset: int, app: Path) -> list[str]:
    return _espflash_base(espflash) + [
        "write-bin",
        "--chip", "esp32s3",
        "--port", port,
        "--baud", str(SERIAL_BAUD),
        "--non-interactive",
        "--after", "no-reset-no-stub",
        hex(offset), str(app),
    ]


def espflash_md5_command(
    espflash: str,
    port: str,
    offset: int,
    size: int,
    baud: int = SERIAL_BAUD,
) -> list[str]:
    return _espflash_base(espflash) + [
        "checksum-md5",
        "--chip", "esp32s3",
        "--port", port,
        "--baud", str(baud),
        "--after", "no-reset-no-stub",
        hex(offset), str(size),
    ]


def espflash_reset_command(espflash: str, port: str) -> list[str]:
    return _espflash_base(espflash) + [
        "reset", "--chip", "esp32s3", "--port", port,
    ]


def build_selector_sector(
    otadata_image: bytes,
    update_sector: int,
    next_sequence: int,
) -> bytes:
    """Generate one ESP-IDF selector sector while preserving all other bytes."""
    if len(otadata_image) != OTADATA_BYTES or update_sector not in (0, 1):
        raise SafetyError("cannot generate selector from an invalid otadata image")
    if not 0 < next_sequence < 0xFFFFFFFF:
        raise SafetyError("new OTA sequence is outside the bootloader-supported range")
    start = update_sector * FLASH_SECTOR_BYTES
    sector = bytearray(otadata_image[start:start + FLASH_SECTOR_BYTES])
    struct.pack_into("<I", sector, 0, next_sequence)
    struct.pack_into("<I", sector, 28, ota_crc(next_sequence))
    return bytes(sector)


def _read_live_region(
    espflash: str,
    port: str,
    offset: int,
    size: int,
    work_dir: PinnedWorkDirectory,
    stem: str,
    runner: Runner,
) -> bytes:
    chunks: list[bytes] = []
    for index, chunk_offset in enumerate(range(0, size, READ_CHUNK_BYTES)):
        chunk_size = min(READ_CHUNK_BYTES, size - chunk_offset)
        output_name = f".{stem}-{index:03d}.bin"
        output = work_dir / output_name
        success = False
        for _attempt in range(READ_ATTEMPTS):
            work_dir.unlink_if_present(output_name)
            try:
                work_dir.revalidate()
                runner(
                    espflash_read_command(
                        espflash, port, offset + chunk_offset, chunk_size, output
                    ),
                    f"readback of {stem} chunk",
                    None,
                )
                work_dir.revalidate()
                chunk = work_dir.read_generated(
                    output_name,
                    chunk_size,
                    expected_size=chunk_size,
                )
                success = True
                break
            except SafetyError:
                continue
        if not success:
            raise SafetyError(f"could not obtain an exact {stem} readback")
        chunks.append(chunk)
        work_dir.unlink_if_present(output_name)
    return b"".join(chunks)


def _live_md5(
    espflash: str,
    port: str,
    offset: int,
    size: int,
    runner: Runner,
) -> str:
    last_error: SafetyError | None = None
    for baud in (SERIAL_BAUD, MD5_FALLBACK_BAUD):
        command = tuple(espflash_md5_command(espflash, port, offset, size, baud))
        for _attempt in range(MD5_ATTEMPTS):
            try:
                stdout = runner(command, "live partition MD5", None).stdout
                matches = re.findall(r"0x([0-9a-fA-F]{1,32})\b", stdout)
                if matches:
                    return f"{int(matches[-1], 16):032x}"
                last_error = SafetyError(
                    "espflash did not return a parseable partition MD5"
                )
            except SafetyError as error:
                last_error = error
    raise SafetyError(
        "live partition MD5 failed at both 460800 and 115200 baud after "
        f"{MD5_ATTEMPTS} attempts each"
    ) from last_error


def _validate_serial_port(port: str) -> str:
    if not (
        port.startswith("/dev/cu.wchusbserial")
        or port.startswith("/dev/tty.wchusbserial")
    ):
        raise SafetyError("mutation requires an explicit WCH/CH340 E1003 serial path")
    metadata = os.stat(port, follow_symlinks=False)
    if not stat.S_ISCHR(metadata.st_mode):
        raise SafetyError("serial port is not a character device")
    if not LSOF_PATH.is_file() or not os.access(LSOF_PATH, os.X_OK):
        raise SafetyError("/usr/sbin/lsof is required to prove the serial port is unused")
    result = subprocess.run(
        [str(LSOF_PATH), port],
        check=False,
        capture_output=True,
        text=True,
        env=SAFE_TOOL_ENV,
    )
    if result.returncode == 0:
        raise SafetyError("serial port is already owned by another process")
    if result.returncode != 1:
        raise SafetyError("could not determine whether the serial port is in use")
    return port


class PinnedWorkDirectory:
    def __init__(
        self,
        path: Path,
        parent: Path,
        leaf: str,
        parent_descriptor: int,
        work_descriptor: int,
        parent_identity: tuple[int, int],
        work_identity: tuple[int, int],
    ) -> None:
        self.path = path
        self.parent = parent
        self.leaf = leaf
        self.parent_descriptor = parent_descriptor
        self.work_descriptor = work_descriptor
        self.parent_identity = parent_identity
        self.work_identity = work_identity
        self.previous_directory_descriptor: int | None = None

    def __enter__(self) -> PinnedWorkDirectory:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        self.previous_directory_descriptor = os.open(".", flags)
        try:
            os.fchdir(self.work_descriptor)
            self.revalidate()
            return self
        except BaseException:
            os.fchdir(self.previous_directory_descriptor)
            os.close(self.previous_directory_descriptor)
            self.previous_directory_descriptor = None
            os.close(self.work_descriptor)
            os.close(self.parent_descriptor)
            raise

    def __exit__(self, _type, _value, _traceback) -> None:
        try:
            if self.previous_directory_descriptor is not None:
                os.fchdir(self.previous_directory_descriptor)
        finally:
            if self.previous_directory_descriptor is not None:
                os.close(self.previous_directory_descriptor)
                self.previous_directory_descriptor = None
            os.close(self.work_descriptor)
            os.close(self.parent_descriptor)

    def __truediv__(self, name: str) -> Path:
        if not name or name in {".", ".."} or os.sep in name:
            raise SafetyError("work-directory child name is not a single component")
        return Path(name)

    def revalidate(self) -> None:
        try:
            parent_fd_metadata = os.fstat(self.parent_descriptor)
            work_fd_metadata = os.fstat(self.work_descriptor)
            parent_path_metadata = os.stat(self.parent, follow_symlinks=False)
            work_path_metadata = os.stat(
                self.leaf,
                dir_fd=self.parent_descriptor,
                follow_symlinks=False,
            )
            current_metadata = os.stat(".", follow_symlinks=False)
        except OSError as error:
            raise SafetyError("mutation work directory or its parent was replaced") from error
        if (
            _inode_identity(parent_fd_metadata) != self.parent_identity
            or _inode_identity(parent_path_metadata) != self.parent_identity
            or _inode_identity(work_fd_metadata) != self.work_identity
            or _inode_identity(work_path_metadata) != self.work_identity
            or _inode_identity(current_metadata) != self.work_identity
        ):
            raise SafetyError("mutation work directory or its parent was replaced")
        if parent_fd_metadata.st_uid != os.geteuid() or parent_fd_metadata.st_mode & 0o022:
            raise SafetyError("mutation work-directory parent is no longer private")
        if work_fd_metadata.st_uid != os.geteuid() or work_fd_metadata.st_mode & 0o077:
            raise SafetyError("mutation work directory is no longer private")
        if _path_has_write_acl(self.parent, "mutation work-directory parent"):
            raise SafetyError("mutation work-directory parent grants write access by ACL")

    def unlink_if_present(self, name: str) -> None:
        self.revalidate()
        try:
            os.unlink(name, dir_fd=self.work_descriptor)
        except FileNotFoundError:
            pass

    def read_generated(
        self,
        name: str,
        maximum_size: int,
        expected_size: int | None = None,
    ) -> bytes:
        self.revalidate()
        if maximum_size < 0 or expected_size is not None and (
            expected_size < 0 or expected_size > maximum_size
        ):
            raise ValueError("invalid generated-file size contract")
        no_follow = getattr(os, "O_NOFOLLOW", None)
        if no_follow is None:
            raise SafetyError(
                "this platform cannot safely open generated recovery files"
            )
        flags = os.O_RDONLY | no_follow | getattr(os, "O_CLOEXEC", 0)
        try:
            descriptor = os.open(name, flags, dir_fd=self.work_descriptor)
        except OSError as error:
            raise SafetyError("generated recovery file is missing or symlinked") from error
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.geteuid():
                raise SafetyError("generated recovery output is not an operator-owned regular file")
            if expected_size is not None and opened.st_size != expected_size:
                raise SafetyError("generated recovery output has an unexpected size")
            if opened.st_size > maximum_size:
                raise SafetyError("generated recovery output exceeds its size limit")
            os.fchmod(descriptor, 0o600)
            before = os.fstat(descriptor)
            if (
                before.st_dev != opened.st_dev
                or before.st_ino != opened.st_ino
                or before.st_uid != opened.st_uid
                or before.st_gid != opened.st_gid
                or before.st_size != opened.st_size
                or before.st_mtime_ns != opened.st_mtime_ns
            ):
                raise SafetyError("generated recovery output changed while being secured")
            data = bytearray()
            read_limit = maximum_size + 1
            while len(data) < read_limit:
                chunk = os.read(
                    descriptor,
                    min(1024 * 1024, read_limit - len(data)),
                )
                if not chunk:
                    break
                data.extend(chunk)
            after = os.fstat(descriptor)
            if _FileIdentity.from_stat(before) != _FileIdentity.from_stat(after):
                raise SafetyError("generated recovery output changed while being read")
            if len(data) > maximum_size:
                raise SafetyError("generated recovery output exceeds its size limit")
            if expected_size is not None and len(data) != expected_size:
                raise SafetyError("generated recovery output has an unexpected size")
            if len(data) != before.st_size:
                raise SafetyError("generated recovery output changed while being read")
            return bytes(data)
        finally:
            os.close(descriptor)


def _create_work_dir(path: Path | str) -> PinnedWorkDirectory:
    requested = os.fspath(path)
    if (
        not requested
        or not os.path.isabs(requested)
        or requested != os.path.normpath(requested)
        or any(character in requested for character in "\r\n\0")
    ):
        raise SafetyError(
            "mutation work directory must be a new absolute path with no dot or slash ambiguity"
        )
    requested_path = Path(requested)
    if os.path.lexists(requested):
        raise SafetyError("mutation work directory must not already exist")
    parent = requested_path.parent
    leaf = requested_path.name
    if not leaf or leaf in {".", ".."}:
        raise SafetyError("mutation work directory must end in one ordinary component")
    try:
        resolved_parent = parent.resolve(strict=True)
    except OSError as error:
        raise SafetyError("mutation work-directory parent must already exist") from error
    if resolved_parent != parent:
        raise SafetyError("mutation work-directory parent must be canonical without symlinks")
    _validate_no_symlink_ancestry(parent / "unused-child", "mutation work-directory parent")
    parent_metadata = _validate_secure_component(
        parent, "mutation work-directory parent", require_directory=True
    )
    if parent_metadata.st_uid != os.geteuid():
        raise SafetyError("mutation work-directory parent must be owned by the operator")
    directory_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_DIRECTORY"):
        directory_flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        directory_flags |= os.O_NOFOLLOW
    try:
        parent_descriptor = os.open(parent, directory_flags)
    except OSError as error:
        raise SafetyError("could not pin the mutation work-directory parent") from error
    try:
        opened_parent_metadata = os.fstat(parent_descriptor)
        if _inode_identity(opened_parent_metadata) != _inode_identity(parent_metadata):
            raise SafetyError("mutation work-directory parent changed during validation")
        try:
            os.mkdir(leaf, 0o700, dir_fd=parent_descriptor)
        except OSError as error:
            raise SafetyError("could not exclusively create the mutation work directory") from error
        try:
            work_descriptor = os.open(leaf, directory_flags, dir_fd=parent_descriptor)
        except OSError as error:
            try:
                os.rmdir(leaf, dir_fd=parent_descriptor)
            except OSError:
                pass
            raise SafetyError("could not pin the new mutation work directory") from error
        work_metadata = os.fstat(work_descriptor)
        if (
            not stat.S_ISDIR(work_metadata.st_mode)
            or work_metadata.st_uid != os.geteuid()
            or work_metadata.st_mode & 0o077
        ):
            os.close(work_descriptor)
            raise SafetyError("mutation work directory is not private")
        return PinnedWorkDirectory(
            requested_path,
            parent,
            leaf,
            parent_descriptor,
            work_descriptor,
            _inode_identity(opened_parent_metadata),
            _inode_identity(work_metadata),
        )
    except BaseException:
        os.close(parent_descriptor)
        raise


def _write_private(work_dir: PinnedWorkDirectory, name: str, data: bytes) -> Path:
    work_dir.revalidate()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(name, flags, 0o600, dir_fd=work_dir.work_descriptor)
    except OSError as error:
        raise SafetyError(f"could not exclusively create private recovery file {name}") from error
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as output:
            output.write(data)
            output.flush()
            os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return work_dir / name


def _write_audit(
    work_dir: PinnedWorkDirectory,
    operation: str,
    phase: str,
    plan: InstallPlan | UpgradePlan,
) -> None:
    document = {
        "operation": operation,
        "phase": phase,
        "backup_sha256": plan.backup_sha256,
        "original_slot": plan.original_slot,
        "target_slot": plan.target_slot,
        "target_offset": plan.target_offset,
        "image_sha256": plan.image_sha256,
    }
    if isinstance(plan, UpgradePlan):
        document["current_image_sha256"] = plan.current_image_sha256
        document["install_audit_sha256"] = plan.install_audit_sha256
    encoded = (
        json.dumps(document, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    temporary_name = ".audit.json.tmp"
    _write_private(work_dir, temporary_name, encoded)
    work_dir.revalidate()
    try:
        existing = os.stat(
            "audit.json",
            dir_fd=work_dir.work_descriptor,
            follow_symlinks=False,
        )
    except FileNotFoundError:
        existing = None
    except OSError as error:
        raise SafetyError("could not inspect the existing recovery audit") from error
    if existing is not None and (
        not stat.S_ISREG(existing.st_mode) or existing.st_uid != os.geteuid()
    ):
        raise SafetyError("existing recovery audit is not an operator-owned regular file")
    try:
        os.replace(
            temporary_name,
            "audit.json",
            src_dir_fd=work_dir.work_descriptor,
            dst_dir_fd=work_dir.work_descriptor,
        )
        os.fsync(work_dir.work_descriptor)
    except OSError as error:
        raise SafetyError("could not atomically replace the recovery audit") from error


def _read_security_report(
    idf_python: str,
    port: str,
    work_dir: PinnedWorkDirectory,
    runner: Runner,
) -> None:
    report_name = ".security.json"
    report = work_dir / report_name
    work_dir.revalidate()
    runner(
        [
            idf_python,
            "-I", "-B", "-m", "espefuse",
            "--chip", "esp32s3",
            "--port", port,
            "summary",
            "--format", "json",
            "--file", str(report),
            "SPI_BOOT_CRYPT_CNT", "SECURE_BOOT_EN", "SECURE_VERSION",
        ],
        "read-only security eFuse probe",
        None,
    )
    try:
        work_dir.revalidate()
        encoded = work_dir.read_generated(
            report_name, MAX_SECURITY_REPORT_BYTES
        )
        parse_security_summary(json.loads(encoded.decode("utf-8")))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SafetyError("could not parse the security eFuse report") from error
    finally:
        work_dir.unlink_if_present(report_name)


def _preflight_live_backup_match(
    plan: InstallPlan,
    table: PartitionTable,
    selection: OtaSelection,
    backup: PinnedBackup,
    espflash: str,
    idf_python: str,
    port: str,
    work_dir: PinnedWorkDirectory,
    runner: Runner,
) -> bytes:
    _read_security_report(idf_python, port, work_dir, runner)
    live_table = _read_live_region(
        espflash, port, PARTITION_TABLE_OFFSET, PARTITION_TABLE_BYTES, work_dir,
        "partition-table", runner,
    )
    if live_table != table.raw_sector:
        raise SafetyError("live partition table differs from the twin backups")
    live_otadata = _read_live_region(
        espflash, port, table.otadata.offset, table.otadata.size, work_dir,
        "otadata", runner,
    )
    if live_otadata != _read_region(backup, table.otadata.offset, table.otadata.size):
        raise SafetyError("live otadata differs from the twin backups")
    live_selection = parse_otadata(live_otadata, len(table.ota_apps))
    if live_selection != selection:
        raise SafetyError("live OTA selection differs from the offline plan")
    for part in table.ota_apps:
        expected = _md5_region(backup, part.offset, part.size)
        if _live_md5(espflash, port, part.offset, part.size, runner) != expected:
            raise SafetyError(f"live OTA partition {part.label!r} differs from the backup")
    _write_audit(work_dir, "install", "live-preflight-verified", plan)
    return live_otadata


def _validate_install_bindings(
    plan: InstallPlan,
    table: PartitionTable,
    selection: OtaSelection,
    backup: PinnedBackup,
    app: Path,
) -> None:
    if plan.original_slot != selection.active_slot or plan.target_slot == selection.active_slot:
        raise SafetyError("install plan no longer identifies the inactive slot")
    target = table.ota_apps[plan.target_slot]
    if target.offset != plan.target_offset or target.size != plan.target_capacity:
        raise SafetyError("install plan target differs from the parsed partition table")
    if plan.selector_sector_to_preserve != selection.active_sector:
        raise SafetyError("install plan does not preserve the active selector sector")
    if plan.selector_sector_to_update == plan.selector_sector_to_preserve:
        raise SafetyError("install plan would overwrite the active selector sector")
    current_image = parse_esp32s3_app_image(
        app, maximum_size=plan.target_capacity
    )
    if current_image.sha256 != plan.image_sha256 or current_image.size != plan.image_size:
        raise SafetyError("application image changed after the offline plan")
    if backup.revalidate_digest() != plan.backup_sha256:
        raise SafetyError("full-flash backup changed after the offline plan")


def _with_pinned_work_directory(function):
    signature = inspect.signature(function)

    @functools.wraps(function)
    def wrapped(*args, **kwargs):
        bound = signature.bind(*args, **kwargs)
        bound.apply_defaults()
        requested = bound.arguments["work_dir"]
        with _create_work_dir(requested) as pinned:
            bound.arguments["work_dir"] = pinned
            return function(*bound.args, **bound.kwargs)

    return wrapped


@_with_pinned_work_directory
def mutate_install(
    plan: InstallPlan,
    table: PartitionTable,
    selection: OtaSelection,
    backup: PinnedBackup,
    app: Path,
    espflash: str,
    idf_python: str,
    port: str,
    work_dir: PinnedWorkDirectory,
    runner: Runner = _default_runner,
) -> None:
    _write_private(work_dir, "partition-table.bin", table.raw_sector)
    _validate_install_bindings(plan, table, selection, backup, app)
    app_bytes = _read_bounded_file(
        app,
        "application image",
        maximum_size=plan.target_capacity,
        exact_size=plan.image_size,
    )
    if hashlib.sha256(app_bytes).hexdigest() != plan.image_sha256:
        raise SafetyError("application image changed while preparing the mutation")
    app_for_write = _write_private(work_dir, "application.bin", app_bytes)
    before = _preflight_live_backup_match(
        plan, table, selection, backup, espflash, idf_python, port, work_dir, runner
    )
    _write_private(work_dir, "otadata-before.bin", before)

    # This is the first mutation. The offset comes exclusively from the
    # validated backup table and is asserted to be the inactive app slot.
    write_error: SafetyError | None = None
    try:
        _run_idempotent_serial_command(
            espflash_write_command(
                espflash, port, plan.target_offset, app_for_write
            ),
            "inactive OTA application write",
            runner,
            WRITE_ATTEMPTS,
            before_attempt=work_dir.revalidate,
        )
    except SafetyError as error:
        # A CH340 disconnect can lose the command acknowledgement after flash
        # has already completed. Verification below is authoritative; the
        # active selector remains untouched throughout this phase.
        write_error = error
    try:
        readback = _read_live_region(
            espflash, port, plan.target_offset, plan.image_size, work_dir,
            "application", runner,
        )
        if hashlib.sha256(readback).hexdigest() != plan.image_sha256:
            raise SafetyError("inactive OTA application SHA-256 readback mismatch")
        if _live_md5(
            espflash, port, plan.target_offset, plan.image_size, runner
        ) != hashlib.md5(app_bytes, usedforsecurity=False).hexdigest():
            raise SafetyError("inactive OTA application ROM-MD5 mismatch")
    except SafetyError as verification_error:
        if write_error is not None:
            raise SafetyError(
                "inactive OTA application write was neither acknowledged nor verified"
            ) from verification_error
        raise
    _write_audit(work_dir, "install", "inactive-app-written-and-verified", plan)

    selector_sector = build_selector_sector(
        before, plan.selector_sector_to_update, plan.expected_target_sequence
    )
    selector_file = _write_private(work_dir, "selector-next.bin", selector_sector)
    selector_offset = (
        table.otadata.offset
        + plan.selector_sector_to_update * FLASH_SECTOR_BYTES
    )
    selector_write_error: SafetyError | None = None
    try:
        _run_idempotent_serial_command(
            espflash_write_command(
                espflash, port, selector_offset, selector_file
            ),
            "inactive OTA selector-sector write",
            runner,
            WRITE_ATTEMPTS,
            before_attempt=work_dir.revalidate,
        )
    except SafetyError as error:
        # Rewriting this same inactive 4 KiB selector sector is idempotent; the
        # original selector sector is never a retry target.
        selector_write_error = error
    try:
        after = _read_live_region(
            espflash, port, table.otadata.offset, table.otadata.size, work_dir,
            "otadata-after", runner,
        )
    except SafetyError as verification_error:
        if selector_write_error is not None:
            raise SafetyError(
                "selector-sector write was neither acknowledged nor readable"
            ) from verification_error
        raise
    allowed_changes = set()
    sector_start = plan.selector_sector_to_update * FLASH_SECTOR_BYTES
    allowed_changes.update(range(sector_start, sector_start + 4))
    allowed_changes.update(range(sector_start + 28, sector_start + 32))
    unexpected = [index for index, pair in enumerate(zip(before, after)) if pair[0] != pair[1] and index not in allowed_changes]
    if unexpected:
        raise SafetyError("selector write changed bytes outside the audited sequence/CRC fields")
    preserved_start = plan.selector_sector_to_preserve * FLASH_SECTOR_BYTES
    if after[preserved_start:preserved_start + OTA_ENTRY_BYTES] != selection.entries[
        plan.selector_sector_to_preserve
    ].raw:
        raise SafetyError("original rollback selector was not preserved")
    after_selection = parse_otadata(after, len(table.ota_apps))
    if (
        after_selection.active_slot != plan.target_slot
        or after_selection.active_sequence != plan.expected_target_sequence
    ):
        raise SafetyError("post-switch otadata does not select the verified inactive image")
    if _read_live_region(
        espflash, port, PARTITION_TABLE_OFFSET, PARTITION_TABLE_BYTES, work_dir,
        "partition-table-after", runner,
    ) != table.raw_sector:
        raise SafetyError("partition table changed during installation")
    original = table.ota_apps[plan.original_slot]
    if _live_md5(espflash, port, original.offset, original.size, runner) != _md5_region(
        backup, original.offset, original.size
    ):
        raise SafetyError("original OpenDisplay OTA slot changed during installation")
    _write_private(work_dir, "otadata-after.bin", after)
    _write_audit(work_dir, "install", "selector-switched-and-verified", plan)


def _mutate_selector_transition(
    before: bytes,
    table: PartitionTable,
    update_sector: int,
    expected_sequence: int,
    expected_slot: int,
    espflash: str,
    port: str,
    work_dir: PinnedWorkDirectory,
    stem: str,
    runner: Runner,
) -> bytes:
    selector = build_selector_sector(before, update_sector, expected_sequence)
    selector_file = _write_private(work_dir, f"selector-{stem}.bin", selector)
    selector_offset = table.otadata.offset + update_sector * FLASH_SECTOR_BYTES
    write_error: SafetyError | None = None
    try:
        _run_idempotent_serial_command(
            espflash_write_command(espflash, port, selector_offset, selector_file),
            f"{stem} OTA selector-sector write",
            runner,
            WRITE_ATTEMPTS,
            before_attempt=work_dir.revalidate,
        )
    except SafetyError as error:
        write_error = error
    try:
        after = _read_live_region(
            espflash,
            port,
            table.otadata.offset,
            table.otadata.size,
            work_dir,
            f"otadata-{stem}",
            runner,
        )
        _validate_selector_transition(before, after, update_sector)
        selection = parse_otadata(after, len(table.ota_apps))
        if (
            selection.active_slot != expected_slot
            or selection.active_sequence != expected_sequence
            or selection.active_sector != update_sector
        ):
            raise SafetyError(f"{stem} selector verification failed")
    except SafetyError as verification_error:
        if write_error is not None:
            raise SafetyError(
                f"{stem} selector write was neither acknowledged nor verified"
            ) from verification_error
        raise
    return after


@_with_pinned_work_directory
def mutate_upgrade_custom(
    plan: UpgradePlan,
    table: PartitionTable,
    original_selection: OtaSelection,
    backup: PinnedBackup,
    current_app: Path,
    expected_otadata: bytes,
    app: Path,
    espflash: str,
    idf_python: str,
    port: str,
    work_dir: PinnedWorkDirectory,
    runner: Runner = _default_runner,
) -> None:
    """Upgrade app1 only after atomically selecting intact stock app0."""
    _write_private(work_dir, "partition-table.bin", table.raw_sector)
    if plan.original_slot not in (0, 1) or plan.target_slot != 1 - plan.original_slot:
        raise SafetyError("upgrade plan does not identify opposite stock/custom slots")
    if original_selection.active_slot != plan.original_slot:
        raise SafetyError("upgrade plan original slot differs from stock selectors")
    target = table.ota_apps[plan.target_slot]
    if target.offset != plan.target_offset or target.size != plan.target_capacity:
        raise SafetyError("upgrade plan target differs from the partition table")
    planned_selection = parse_otadata(expected_otadata, len(table.ota_apps))
    stock_sector, stock_sequence = plan_selector_switch(
        planned_selection, plan.original_slot, len(table.ota_apps)
    )
    if (
        stock_sector != plan.stock_selector_sector_to_update
        or stock_sequence != plan.expected_stock_sequence
    ):
        raise SafetyError("upgrade plan stock selector binding is invalid")
    planned_stock_sector = build_selector_sector(
        expected_otadata, stock_sector, stock_sequence
    )
    planned_after_stock = bytearray(expected_otadata)
    planned_start = stock_sector * FLASH_SECTOR_BYTES
    planned_after_stock[
        planned_start:planned_start + FLASH_SECTOR_BYTES
    ] = planned_stock_sector
    custom_sector, custom_sequence = plan_selector_switch(
        parse_otadata(bytes(planned_after_stock), len(table.ota_apps)),
        plan.target_slot,
        len(table.ota_apps),
    )
    if (
        custom_sector != plan.custom_selector_sector_to_update
        or custom_sequence != plan.expected_custom_sequence
    ):
        raise SafetyError("upgrade plan custom selector binding is invalid")
    if backup.revalidate_digest() != plan.backup_sha256:
        raise SafetyError("full-flash backup changed after the upgrade plan")
    old_image = parse_esp32s3_app_image(
        current_app, maximum_size=plan.target_capacity
    )
    new_image = parse_esp32s3_app_image(
        app, maximum_size=plan.target_capacity
    )
    if (
        old_image.sha256 != plan.current_image_sha256
        or old_image.size != plan.current_image_size
    ):
        raise SafetyError("current audited application changed after planning")
    if new_image.sha256 != plan.image_sha256 or new_image.size != plan.image_size:
        raise SafetyError("new application changed after the upgrade plan")
    new_bytes = _read_bounded_file(
        app,
        "new application image",
        maximum_size=plan.target_capacity,
        exact_size=plan.image_size,
    )
    if hashlib.sha256(new_bytes).hexdigest() != plan.image_sha256:
        raise SafetyError("new application changed while preparing the mutation")
    app_for_write = _write_private(work_dir, "application.bin", new_bytes)
    previous_bytes = _read_bounded_file(
        current_app,
        "current audited application image",
        maximum_size=plan.target_capacity,
        exact_size=plan.current_image_size,
    )
    _write_private(work_dir, "application-previous.bin", previous_bytes)

    _read_security_report(idf_python, port, work_dir, runner)
    live_table = _read_live_region(
        espflash,
        port,
        PARTITION_TABLE_OFFSET,
        PARTITION_TABLE_BYTES,
        work_dir,
        "partition-table-live",
        runner,
    )
    if live_table != table.raw_sector:
        raise SafetyError("live partition table differs from the stock backup")
    before = _read_live_region(
        espflash,
        port,
        table.otadata.offset,
        table.otadata.size,
        work_dir,
        "otadata-before-live",
        runner,
    )
    if before != expected_otadata:
        raise SafetyError("live otadata differs from the completed current audit")
    live_selection = parse_otadata(before, len(table.ota_apps))
    if (
        live_selection.active_slot != plan.target_slot
        or live_selection.active_sector != plan.current_selector_sector
        or live_selection.active_sequence != plan.current_sequence
    ):
        raise SafetyError("live custom selector differs from the upgrade plan")

    original = table.ota_apps[plan.original_slot]
    expected_stock_md5 = _md5_region(backup, original.offset, original.size)
    if _live_md5(
        espflash, port, original.offset, original.size, runner
    ) != expected_stock_md5:
        raise SafetyError("stock OTA slot no longer matches the backup")
    current_readback = _read_live_region(
        espflash,
        port,
        plan.target_offset,
        plan.current_image_size,
        work_dir,
        "current-custom-application",
        runner,
    )
    if hashlib.sha256(current_readback).hexdigest() != plan.current_image_sha256:
        raise SafetyError("live current custom application SHA-256 mismatch")
    if _live_md5(
        espflash, port, plan.target_offset, plan.current_image_size, runner
    ) != hashlib.md5(previous_bytes, usedforsecurity=False).hexdigest():
        raise SafetyError("live current custom application ROM-MD5 mismatch")
    _write_private(work_dir, "otadata-before.bin", before)
    _write_audit(work_dir, "upgrade-custom", "live-preflight-verified", plan)

    # First select the untouched stock slot. If power disappears from this
    # point through application verification, the bootloader selects stock.
    after_stock = _mutate_selector_transition(
        before,
        table,
        plan.stock_selector_sector_to_update,
        plan.expected_stock_sequence,
        plan.original_slot,
        espflash,
        port,
        work_dir,
        "stock-fallback",
        runner,
    )
    _write_private(work_dir, "otadata-after-stock.bin", after_stock)
    if _live_md5(
        espflash, port, original.offset, original.size, runner
    ) != expected_stock_md5:
        raise SafetyError("stock OTA slot changed before the custom write")
    _write_audit(work_dir, "upgrade-custom", "stock-selector-verified", plan)

    write_error: SafetyError | None = None
    try:
        _run_idempotent_serial_command(
            espflash_write_command(
                espflash, port, plan.target_offset, app_for_write
            ),
            "custom OTA application upgrade write",
            runner,
            WRITE_ATTEMPTS,
            before_attempt=work_dir.revalidate,
        )
    except SafetyError as error:
        write_error = error
    try:
        readback = _read_live_region(
            espflash,
            port,
            plan.target_offset,
            plan.image_size,
            work_dir,
            "upgraded-custom-application",
            runner,
        )
        if hashlib.sha256(readback).hexdigest() != plan.image_sha256:
            raise SafetyError("upgraded custom application SHA-256 mismatch")
        if _live_md5(
            espflash, port, plan.target_offset, plan.image_size, runner
        ) != hashlib.md5(new_bytes, usedforsecurity=False).hexdigest():
            raise SafetyError("upgraded custom application ROM-MD5 mismatch")
    except SafetyError as verification_error:
        if write_error is not None:
            raise SafetyError(
                "custom application upgrade was neither acknowledged nor verified"
            ) from verification_error
        raise
    selector_check = _read_live_region(
        espflash,
        port,
        table.otadata.offset,
        table.otadata.size,
        work_dir,
        "otadata-before-custom-switch",
        runner,
    )
    if selector_check != after_stock:
        raise SafetyError("stock selector changed during custom application write")
    if _read_live_region(
        espflash,
        port,
        PARTITION_TABLE_OFFSET,
        PARTITION_TABLE_BYTES,
        work_dir,
        "partition-table-after-app",
        runner,
    ) != table.raw_sector:
        raise SafetyError("partition table changed during custom application write")
    if _live_md5(
        espflash, port, original.offset, original.size, runner
    ) != expected_stock_md5:
        raise SafetyError("stock OTA slot changed during custom application write")
    _write_audit(work_dir, "upgrade-custom", "custom-app-written-and-verified", plan)

    after = _mutate_selector_transition(
        after_stock,
        table,
        plan.custom_selector_sector_to_update,
        plan.expected_custom_sequence,
        plan.target_slot,
        espflash,
        port,
        work_dir,
        "custom-restored",
        runner,
    )
    _write_private(work_dir, "otadata-after.bin", after)
    if _read_live_region(
        espflash,
        port,
        PARTITION_TABLE_OFFSET,
        PARTITION_TABLE_BYTES,
        work_dir,
        "partition-table-after-upgrade",
        runner,
    ) != table.raw_sector:
        raise SafetyError("partition table changed during custom upgrade")
    if _live_md5(
        espflash, port, original.offset, original.size, runner
    ) != expected_stock_md5:
        raise SafetyError("stock OTA slot changed during custom upgrade")
    if _live_md5(
        espflash, port, plan.target_offset, plan.image_size, runner
    ) != hashlib.md5(new_bytes, usedforsecurity=False).hexdigest():
        raise SafetyError("custom application changed after selector restoration")
    _write_audit(
        work_dir,
        "upgrade-custom",
        "custom-selector-restored-and-verified",
        plan,
    )


@_with_pinned_work_directory
def mutate_resume_upgrade_custom(
    plan: UpgradePlan,
    table: PartitionTable,
    original_selection: OtaSelection,
    backup: PinnedBackup,
    current_app: Path,
    current_otadata: bytes,
    app: Path,
    partial_audit: Path,
    espflash: str,
    idf_python: str,
    port: str,
    work_dir: PinnedWorkDirectory,
    runner: Runner = _default_runner,
) -> None:
    """Resume only the final selector switch after a verified app1 write."""
    after_stock = authenticate_partial_upgrade_audit(
        partial_audit, plan, table, current_app, current_otadata, app
    )
    if backup.revalidate_digest() != plan.backup_sha256:
        raise SafetyError("full-flash backup changed after the resume plan")
    image = parse_esp32s3_app_image(
        app, maximum_size=plan.target_capacity
    )
    if image.size != plan.image_size or image.sha256 != plan.image_sha256:
        raise SafetyError("resume application changed after planning")
    if original_selection.active_slot != plan.original_slot:
        raise SafetyError("resume plan original slot differs from the stock backup")

    stock_selection = parse_otadata(after_stock, len(table.ota_apps))
    custom_sector, custom_sequence = plan_selector_switch(
        stock_selection, plan.target_slot, len(table.ota_apps)
    )
    if (
        custom_sector != plan.custom_selector_sector_to_update
        or custom_sequence != plan.expected_custom_sequence
        or custom_sector == stock_selection.active_sector
    ):
        raise SafetyError("resume custom selector binding is invalid")

    app_bytes = _read_bounded_file(
        app,
        "resume application image",
        maximum_size=plan.target_capacity,
        exact_size=plan.image_size,
    )
    previous_bytes = _read_bounded_file(
        current_app,
        "current audited application image",
        maximum_size=plan.target_capacity,
        exact_size=plan.current_image_size,
    )
    _write_private(work_dir, "application.bin", app_bytes)
    _write_private(work_dir, "application-previous.bin", previous_bytes)
    _write_private(work_dir, "partition-table.bin", table.raw_sector)
    _write_private(work_dir, "otadata-before.bin", current_otadata)
    _write_private(work_dir, "otadata-after-stock.bin", after_stock)

    _read_security_report(idf_python, port, work_dir, runner)
    if _read_live_region(
        espflash,
        port,
        PARTITION_TABLE_OFFSET,
        PARTITION_TABLE_BYTES,
        work_dir,
        "resume-partition-table",
        runner,
    ) != table.raw_sector:
        raise SafetyError("live partition table differs from the authenticated resume audit")
    live_before = _read_live_region(
        espflash,
        port,
        table.otadata.offset,
        table.otadata.size,
        work_dir,
        "resume-otadata-before",
        runner,
    )
    if live_before != after_stock:
        raise SafetyError("live selector differs from the authenticated stock checkpoint")
    live_selection = parse_otadata(live_before, len(table.ota_apps))
    if (
        live_selection.active_slot != plan.original_slot
        or live_selection.active_sector != plan.stock_selector_sector_to_update
        or live_selection.active_sequence != plan.expected_stock_sequence
    ):
        raise SafetyError("live selector is not the expected stable stock checkpoint")

    original = table.ota_apps[plan.original_slot]
    expected_stock_md5 = _md5_region(backup, original.offset, original.size)
    if _live_md5(
        espflash, port, original.offset, original.size, runner
    ) != expected_stock_md5:
        raise SafetyError("stock OTA slot no longer matches the backup")

    app_readback = _read_live_region(
        espflash,
        port,
        plan.target_offset,
        plan.image_size,
        work_dir,
        "resume-custom-application",
        runner,
    )
    if hashlib.sha256(app_readback).hexdigest() != plan.image_sha256:
        raise SafetyError("resumed custom application SHA-256 mismatch")
    expected_app_md5 = hashlib.md5(app_bytes, usedforsecurity=False).hexdigest()
    if _live_md5(
        espflash, port, plan.target_offset, plan.image_size, runner
    ) != expected_app_md5:
        raise SafetyError("resumed custom application ROM-MD5 mismatch")
    selector_recheck = _read_live_region(
        espflash,
        port,
        table.otadata.offset,
        table.otadata.size,
        work_dir,
        "resume-otadata-before-switch",
        runner,
    )
    if selector_recheck != after_stock:
        raise SafetyError("live selector changed during resumed application verification")
    _write_audit(work_dir, "upgrade-custom", "custom-app-written-and-verified", plan)

    after = _mutate_selector_transition(
        selector_recheck,
        table,
        plan.custom_selector_sector_to_update,
        plan.expected_custom_sequence,
        plan.target_slot,
        espflash,
        port,
        work_dir,
        "custom-restored",
        runner,
    )
    stock_start = plan.stock_selector_sector_to_update * FLASH_SECTOR_BYTES
    if after[stock_start:stock_start + FLASH_SECTOR_BYTES] != after_stock[
        stock_start:stock_start + FLASH_SECTOR_BYTES
    ]:
        raise SafetyError("resume changed the original stock selector sector")
    if _read_live_region(
        espflash,
        port,
        PARTITION_TABLE_OFFSET,
        PARTITION_TABLE_BYTES,
        work_dir,
        "resume-partition-table-after",
        runner,
    ) != table.raw_sector:
        raise SafetyError("partition table changed during resumed selector switch")
    if _live_md5(
        espflash, port, original.offset, original.size, runner
    ) != expected_stock_md5:
        raise SafetyError("stock OTA slot changed during resumed selector switch")
    if _live_md5(
        espflash, port, plan.target_offset, plan.image_size, runner
    ) != expected_app_md5:
        raise SafetyError("custom application changed during resumed selector switch")
    _write_private(work_dir, "otadata-after.bin", after)
    _write_audit(
        work_dir,
        "upgrade-custom",
        "custom-selector-restored-and-verified",
        plan,
    )


@_with_pinned_work_directory
def mutate_rollback(
    plan: InstallPlan,
    table: PartitionTable,
    backup: PinnedBackup,
    espflash: str,
    idf_python: str,
    port: str,
    work_dir: PinnedWorkDirectory,
    runner: Runner = _default_runner,
) -> None:
    _write_private(work_dir, "partition-table.bin", table.raw_sector)
    if plan.original_slot not in (0, 1):
        raise SafetyError("rollback plan has no valid original OTA slot")
    if backup.revalidate_digest() != plan.backup_sha256:
        raise SafetyError("full-flash backup changed after the rollback plan")
    _read_security_report(idf_python, port, work_dir, runner)
    if _read_live_region(
        espflash, port, PARTITION_TABLE_OFFSET, PARTITION_TABLE_BYTES, work_dir,
        "partition-table", runner,
    ) != table.raw_sector:
        raise SafetyError("live partition table differs from the twin backups")
    original = table.ota_apps[plan.original_slot]
    if _live_md5(espflash, port, original.offset, original.size, runner) != _md5_region(
        backup, original.offset, original.size
    ):
        raise SafetyError("original OpenDisplay OTA slot no longer matches the backup")
    before = _read_live_region(
        espflash, port, table.otadata.offset, table.otadata.size, work_dir,
        "otadata-before-rollback", runner,
    )
    _write_private(work_dir, "otadata-before-rollback.bin", before)
    live_selection = parse_otadata(before, len(table.ota_apps))
    if live_selection.active_slot == plan.original_slot:
        _write_audit(work_dir, "rollback", "original-slot-already-active", plan)
        return
    update_sector, expected_sequence = plan_selector_switch(
        live_selection, plan.original_slot, len(table.ota_apps)
    )
    selector_sector = build_selector_sector(before, update_sector, expected_sequence)
    selector_file = _write_private(
        work_dir, "selector-rollback.bin", selector_sector
    )
    selector_offset = table.otadata.offset + update_sector * FLASH_SECTOR_BYTES
    selector_write_error: SafetyError | None = None
    try:
        _run_idempotent_serial_command(
            espflash_write_command(
                espflash, port, selector_offset, selector_file
            ),
            "original OTA selector-sector write",
            runner,
            WRITE_ATTEMPTS,
            before_attempt=work_dir.revalidate,
        )
    except SafetyError as error:
        selector_write_error = error
    try:
        after = _read_live_region(
            espflash, port, table.otadata.offset, table.otadata.size, work_dir,
            "otadata-after-rollback", runner,
        )
    except SafetyError as verification_error:
        if selector_write_error is not None:
            raise SafetyError(
                "rollback selector write was neither acknowledged nor readable"
            ) from verification_error
        raise
    allowed_changes = set(range(update_sector * FLASH_SECTOR_BYTES, update_sector * FLASH_SECTOR_BYTES + 4))
    allowed_changes.update(range(update_sector * FLASH_SECTOR_BYTES + 28, update_sector * FLASH_SECTOR_BYTES + 32))
    if any(
        old != new and index not in allowed_changes
        for index, (old, new) in enumerate(zip(before, after))
    ):
        raise SafetyError("rollback changed bytes outside the audited sequence/CRC fields")
    after_selection = parse_otadata(after, len(table.ota_apps))
    if (
        after_selection.active_slot != plan.original_slot
        or after_selection.active_sequence != expected_sequence
    ):
        raise SafetyError("rollback selector verification failed")
    if _read_live_region(
        espflash, port, PARTITION_TABLE_OFFSET, PARTITION_TABLE_BYTES, work_dir,
        "partition-table-after-rollback", runner,
    ) != table.raw_sector:
        raise SafetyError("partition table changed during rollback")
    if _live_md5(espflash, port, original.offset, original.size, runner) != _md5_region(
        backup, original.offset, original.size
    ):
        raise SafetyError("original OpenDisplay OTA slot changed during rollback")
    _write_private(work_dir, "otadata-after-rollback.bin", after)
    _write_audit(work_dir, "rollback", "original-selector-restored-and-verified", plan)


def _run_mutation_with_final_reset(
    operation: Callable[[str], None],
    espflash: str,
    port: str,
    runner: Runner = _default_runner,
) -> None:
    """Run a validated mutation and always leave the target booting normally."""
    port = _validate_serial_port(port)
    try:
        operation(port)
    except BaseException as operation_error:
        try:
            _run_idempotent_serial_command(
                espflash_reset_command(espflash, port),
                "final device reset after failed mutation",
                runner,
                RESET_ATTEMPTS,
            )
        except SafetyError as reset_error:
            raise SafetyError(
                f"{operation_error}; final device reset also failed"
            ) from reset_error
        raise
    _run_idempotent_serial_command(
        espflash_reset_command(espflash, port),
        "final device reset",
        runner,
        RESET_ATTEMPTS,
    )


def _print_plan(plan: InstallPlan, operation: str, mutate: bool) -> None:
    if operation == "rollback":
        view = {
            "backup_sha256": plan.backup_sha256,
            "mode": "MUTATE" if mutate else "DRY-RUN (no device access)",
            "operation": operation,
            "original_label": plan.original_label,
            "original_slot": plan.original_slot,
            "otadata_offset": hex(plan.otadata_offset),
            "partition_table_offset": hex(plan.partition_table_offset),
            "rollback_label": plan.original_label,
            "rollback_slot": plan.original_slot,
        }
        print(json.dumps(view, indent=2, sort_keys=True))
        return
    view = asdict(plan)
    view["mode"] = "MUTATE" if mutate else "DRY-RUN (no device access)"
    view["operation"] = operation
    for field in (
        "partition_table_offset", "otadata_offset", "target_offset", "target_capacity",
    ):
        view[field] = hex(view[field])
    print(json.dumps(view, indent=2, sort_keys=True))


def _validate_backup_mode(
    operation: str,
    mutate: bool,
    backup_b: Path | None,
    accept_single_backup: bool,
) -> None:
    if accept_single_backup:
        if operation == "install" and not mutate:
            raise SafetyError(
                "install --accept-single-backup is valid only with --mutate"
            )
        if operation not in {"install", "upgrade-custom", "resume-upgrade-custom"}:
            raise SafetyError(
                "--accept-single-backup is valid only for install, upgrade-custom, "
                "or resume-upgrade-custom"
            )
        if backup_b is not None:
            raise SafetyError(
                "--accept-single-backup requires omitting --backup-b"
            )
    elif backup_b is None:
        raise SafetyError(
            "--backup-b is required unless an eligible operation uses "
            "--accept-single-backup"
        )


def build_parser() -> argparse.ArgumentParser:
    # Keep argv[0] out of diagnostics: callers can select it independently of
    # this fixed script, and argparse otherwise prints it before main() can
    # apply the common human-output sanitizer.
    parser = TerminalSafeArgumentParser(
        prog="e1003_inactive_ota.py",
        description=__doc__,
    )
    parser.add_argument(
        "operation",
        choices=("install", "upgrade-custom", "resume-upgrade-custom", "rollback"),
    )
    parser.add_argument("--backup-a", required=True, type=Path)
    parser.add_argument("--backup-b", type=Path)
    parser.add_argument(
        "--app",
        type=Path,
        help="raw ESP32-S3 application image (required for install/upgrade-custom)",
    )
    parser.add_argument(
        "--current-audit",
        type=Path,
        help=(
            "completed private install/upgrade audit (required for "
            "upgrade-custom and resume-upgrade-custom)"
        ),
    )
    parser.add_argument(
        "--partial-audit",
        type=Path,
        help="private stock-selector-verified audit to resume",
    )
    parser.add_argument("--idf-path", required=True, type=Path, help=f"exact ESP-IDF {AUDITED_IDF_VERSION} tree")
    parser.add_argument(
        "--idf-python",
        default=sys.executable,
        help="absolute Python executable from the ESP-IDF environment",
    )
    parser.add_argument(
        "--espflash",
        required=True,
        help=f"canonical absolute espflash {AUDITED_ESPFLASH_VERSION} executable",
    )
    parser.add_argument("--port", help="explicit E1003 WCH/CH340 serial path; required with --mutate")
    parser.add_argument(
        "--work-dir",
        help="new canonical absolute private audit directory; required with --mutate",
    )
    parser.add_argument(
        "--mutate",
        action="store_true",
        help="perform the audited inactive-slot/otadata writes; omitted means offline dry-run",
    )
    parser.add_argument(
        "--accept-single-backup",
        action="store_true",
        help=(
            "explicitly waive only the independent second backup for a mutating "
            "install, or for a custom upgrade; requires omission of --backup-b"
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        _validate_backup_mode(
            args.operation,
            args.mutate,
            args.backup_b,
            args.accept_single_backup,
        )
        if not args.mutate and (args.port is not None or args.work_dir is not None):
            raise SafetyError("dry-run does not accept --port or --work-dir")
        upgrade_operations = {"upgrade-custom", "resume-upgrade-custom"}
        if args.operation in {"install", *upgrade_operations} and args.app is None:
            raise SafetyError(f"{args.operation} requires --app")
        if args.operation == "rollback" and args.app is not None:
            raise SafetyError("rollback does not accept --app")
        if args.operation in upgrade_operations and args.current_audit is None:
            raise SafetyError(f"{args.operation} requires --current-audit")
        if args.operation not in upgrade_operations and args.current_audit is not None:
            raise SafetyError(
                "--current-audit is valid only for upgrade-custom or "
                "resume-upgrade-custom"
            )
        if args.operation == "resume-upgrade-custom" and args.partial_audit is None:
            raise SafetyError("resume-upgrade-custom requires --partial-audit")
        if args.operation != "resume-upgrade-custom" and args.partial_audit is not None:
            raise SafetyError("--partial-audit is valid only for resume-upgrade-custom")

        if args.operation == "install":
            plan, table, selection, backup, _image = prepare_install_plan(
                args.backup_a,
                args.backup_b,
                args.app,
                accept_single_backup=args.accept_single_backup,
            )
            app = args.app.resolve(strict=True)
            current_app = None
            current_otadata = None
        elif args.operation in upgrade_operations:
            assert args.app is not None
            assert args.current_audit is not None
            (
                plan,
                table,
                selection,
                backup,
                current_app,
                current_otadata,
            ) = prepare_upgrade_plan(
                args.backup_a,
                args.backup_b,
                args.current_audit,
                args.app,
                accept_single_backup=args.accept_single_backup,
            )
            app = args.app.resolve(strict=True)
            if args.operation == "resume-upgrade-custom":
                assert args.partial_audit is not None
                authenticate_partial_upgrade_audit(
                    args.partial_audit,
                    plan,
                    table,
                    current_app,
                    current_otadata,
                    app,
                )
        else:
            # Rollback derives the original selector from the same twin backups.
            # A tiny synthetic app is not needed: parse just the backup/table state
            # and construct the immutable portion of the installation plan.
            assert args.backup_b is not None
            backup_a, _backup_b, backup_hash = compare_backups(
                args.backup_a, args.backup_b
            )
            table = parse_partition_table(
                _read_region(backup_a, PARTITION_TABLE_OFFSET, PARTITION_TABLE_BYTES)
            )
            selection = parse_otadata(
                _read_region(backup_a, table.otadata.offset, table.otadata.size), 2
            )
            original = table.ota_apps[selection.active_slot]
            target = table.ota_apps[1 - selection.active_slot]
            target_slot = target.ota_slot
            if target_slot is None:
                raise SafetyError("inactive application does not have an OTA slot subtype")
            update_sector, next_sequence = plan_selector_switch(selection, target_slot, 2)
            plan = InstallPlan(
                backup_hash, PARTITION_TABLE_OFFSET, table.otadata.offset,
                selection.active_slot, original.label,
                target_slot,
                target.label, target.offset, target.size,
                selection.active_sector, update_sector, next_sequence,
                0, "", "",
            )
            backup = backup_a
            app = None
            current_app = None
            current_otadata = None

        toolchain = validate_toolchain(
            args.espflash, args.idf_python, args.idf_path, app
        )
        espflash, idf_python, idf_path = toolchain
        mutation_runner = toolchain.secure_runner()
        _print_plan(plan, args.operation, args.mutate)
        if not args.mutate:
            return 0
        if args.port is None or args.work_dir is None:
            raise SafetyError("--mutate requires both --port and a new --work-dir")
        if args.operation == "install":
            assert app is not None
            _run_mutation_with_final_reset(
                lambda port: mutate_install(
                    plan, table, selection, backup, app, espflash, idf_python,
                    port, args.work_dir, mutation_runner,
                ),
                espflash,
                args.port,
                mutation_runner,
            )
        elif args.operation == "upgrade-custom":
            assert app is not None
            assert current_app is not None
            assert current_otadata is not None
            assert isinstance(plan, UpgradePlan)
            _run_mutation_with_final_reset(
                lambda port: mutate_upgrade_custom(
                    plan,
                    table,
                    selection,
                    backup,
                    current_app,
                    current_otadata,
                    app,
                    espflash,
                    idf_python,
                    port,
                    args.work_dir,
                    mutation_runner,
                ),
                espflash,
                args.port,
                mutation_runner,
            )
        elif args.operation == "resume-upgrade-custom":
            assert app is not None
            assert current_app is not None
            assert current_otadata is not None
            assert args.partial_audit is not None
            assert isinstance(plan, UpgradePlan)
            _run_mutation_with_final_reset(
                lambda port: mutate_resume_upgrade_custom(
                    plan,
                    table,
                    selection,
                    backup,
                    current_app,
                    current_otadata,
                    app,
                    args.partial_audit,
                    espflash,
                    idf_python,
                    port,
                    args.work_dir,
                    mutation_runner,
                ),
                espflash,
                args.port,
                mutation_runner,
            )
        else:
            _run_mutation_with_final_reset(
                lambda port: mutate_rollback(
                    plan, table, backup, espflash, idf_python, port,
                    args.work_dir, mutation_runner,
                ),
                espflash,
                args.port,
                mutation_runner,
            )
        return 0
    except (SafetyError, OSError) as error:
        print(f"refused: {terminal_safe_text(error)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

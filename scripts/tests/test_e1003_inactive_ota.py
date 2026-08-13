import hashlib
import io
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import e1003_inactive_ota as ota


def partition_record(label, part_type, subtype, offset, size, flags=0):
    encoded = label.encode("ascii")
    if len(encoded) > 15:
        raise ValueError(label)
    return (
        ota.PARTITION_MAGIC
        + bytes((part_type, subtype))
        + struct.pack("<II", offset, size)
        + encoded.ljust(16, b"\0")
        + struct.pack("<I", flags)
    )


def partition_sector(records=None):
    if records is None:
        records = [
            partition_record("nvs", ota.TYPE_DATA, 0x02, 0x9000, 0x4000),
            partition_record(
                "otadata", ota.TYPE_DATA, ota.SUBTYPE_DATA_OTADATA, 0xD000, 0x2000
            ),
            partition_record("app0", ota.TYPE_APP, 0x10, 0x10000, 0x100000),
            partition_record("app1", ota.TYPE_APP, 0x11, 0x110000, 0x100000),
        ]
    body = b"".join(records)
    marker = ota.PARTITION_MD5_MARKER + hashlib.md5(
        body, usedforsecurity=False
    ).digest()
    return (body + marker + ota.PARTITION_END).ljust(ota.PARTITION_TABLE_BYTES, b"\xff")


def selector_entry(sequence, state=ota.OTA_STATE_VALID, *, corrupt_crc=False):
    raw = bytearray(b"\xff" * ota.OTA_ENTRY_BYTES)
    struct.pack_into("<I", raw, 0, sequence)
    struct.pack_into("<I", raw, 24, state)
    crc = ota.ota_crc(sequence)
    struct.pack_into("<I", raw, 28, crc ^ int(corrupt_crc))
    return bytes(raw)


def otadata(first, second=b"\xff" * ota.OTA_ENTRY_BYTES):
    image = bytearray(b"\xff" * ota.OTADATA_BYTES)
    image[: ota.OTA_ENTRY_BYTES] = first
    image[ota.FLASH_SECTOR_BYTES : ota.FLASH_SECTOR_BYTES + ota.OTA_ENTRY_BYTES] = second
    return bytes(image)


def app_image(
    *,
    mode=ota.ESP_IMAGE_SPI_MODE_DIO,
    chip=ota.ESP32S3_IMAGE_CHIP_ID,
    entry_point=0x40370000,
):
    header = bytearray(24)
    struct.pack_into(
        "<BBBBI", header, 0, ota.ESP_IMAGE_MAGIC, 1, mode, 0x50, entry_point
    )
    header[8] = 0xEE
    struct.pack_into("<H", header, 12, chip)
    struct.pack_into("<H", header, 17, 0xFFFF)
    header[23] = 1
    segment = struct.pack("<II", 0x3C000020, 8) + struct.pack(
        "<II", ota.ESP_APP_DESC_MAGIC, 0
    )
    checksum = ota.ESP_IMAGE_CHECKSUM_MAGIC
    for byte in segment[8:]:
        checksum ^= byte
    core = bytes(header) + segment
    checksum_offset = len(core) + (15 - len(core) % 16)
    core = core.ljust(checksum_offset, b"\0") + bytes((checksum,))
    return core + hashlib.sha256(core).digest()


def write_private(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


def write_executable(path, body=b"#!/bin/sh\nexit 0\n"):
    path.write_bytes(body)
    path.chmod(0o700)
    return path


def virtualenv_python(root):
    runtime = root / "base-runtime"
    runtime_bin = runtime / "bin"
    runtime_lib = runtime / "lib" / "python3.9"
    runtime_bin.mkdir(parents=True, mode=0o755)
    runtime_lib.mkdir(parents=True, mode=0o755)
    base = write_executable(runtime_bin / "python3.9")
    runtime_module = runtime_lib / "os.py"
    runtime_module.write_bytes(b"name = 'posix'\n")
    runtime_module.chmod(0o644)
    virtualenv = root / "idf-python-env"
    binary_dir = virtualenv / "bin"
    module_dir = virtualenv / "lib" / "python3.9" / "site-packages" / "esptool"
    module_dir.mkdir(parents=True, mode=0o755)
    binary_dir.mkdir(mode=0o755)
    write_private(
        virtualenv / "pyvenv.cfg",
        b"home = /secure/base\ninclude-system-site-packages = false\n",
    )
    module = module_dir / "__init__.py"
    module.write_bytes(b"VERSION = '4.12.0'\n")
    module.chmod(0o644)
    link = binary_dir / "python"
    link.symlink_to(base)
    return base, virtualenv, link, module


def full_backup(path, table=None, selectors=None):
    with path.open("wb") as output:
        output.truncate(ota.FLASH_BYTES)
        output.seek(ota.PARTITION_TABLE_OFFSET)
        output.write(table or partition_sector())
        output.seek(0xD000)
        output.write(selectors or otadata(selector_entry(1)))
    path.chmod(0o600)


def completed_install_audit(path, plan, table, selection, backup, app):
    path.mkdir(mode=0o700)
    before = ota._read_region(
        backup, table.otadata.offset, table.otadata.size
    )
    selector = ota.build_selector_sector(
        before, plan.selector_sector_to_update, plan.expected_target_sequence
    )
    after = bytearray(before)
    start = plan.selector_sector_to_update * ota.FLASH_SECTOR_BYTES
    after[start : start + ota.FLASH_SECTOR_BYTES] = selector
    write_private(path / "application.bin", app.read_bytes())
    write_private(path / "partition-table.bin", table.raw_sector)
    write_private(path / "otadata-before.bin", before)
    write_private(path / "otadata-after.bin", bytes(after))
    document = {
        "operation": "install",
        "phase": "selector-switched-and-verified",
        "backup_sha256": plan.backup_sha256,
        "original_slot": selection.active_slot,
        "target_slot": plan.target_slot,
        "target_offset": plan.target_offset,
        "image_sha256": plan.image_sha256,
    }
    write_private(
        path / "audit.json",
        (json.dumps(document, sort_keys=True) + "\n").encode("utf-8"),
    )
    return bytes(after)


def partial_upgrade_audit(path, plan, table, current_app, current_otadata, app):
    path.mkdir(mode=0o700)
    stock_sector = ota.build_selector_sector(
        current_otadata,
        plan.stock_selector_sector_to_update,
        plan.expected_stock_sequence,
    )
    after_stock = bytearray(current_otadata)
    start = plan.stock_selector_sector_to_update * ota.FLASH_SECTOR_BYTES
    after_stock[start : start + ota.FLASH_SECTOR_BYTES] = stock_sector
    write_private(path / "application.bin", app.read_bytes())
    write_private(path / "application-previous.bin", current_app.read_bytes())
    write_private(path / "partition-table.bin", table.raw_sector)
    write_private(path / "otadata-before.bin", current_otadata)
    write_private(path / "otadata-after-stock.bin", bytes(after_stock))
    write_private(path / "selector-stock-fallback.bin", stock_sector)
    document = {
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
    write_private(
        path / "audit.json",
        (json.dumps(document, sort_keys=True) + "\n").encode("utf-8"),
    )
    return bytes(after_stock)


class PartitionTableTests(unittest.TestCase):
    def test_parses_real_binary_layout_and_md5(self):
        table = ota.parse_partition_table(partition_sector())
        self.assertEqual(table.otadata.offset, 0xD000)
        self.assertEqual([part.label for part in table.ota_apps], ["app0", "app1"])

    def test_rejects_bad_md5(self):
        sector = bytearray(partition_sector())
        sector[16] ^= 1
        with self.assertRaisesRegex(ota.SafetyError, "MD5"):
            ota.parse_partition_table(bytes(sector))

    def test_rejects_overlap(self):
        records = [
            partition_record("otadata", ota.TYPE_DATA, 0, 0x9000, 0x2000),
            partition_record("app0", ota.TYPE_APP, 0x10, 0x10000, 0x20000),
            partition_record("app1", ota.TYPE_APP, 0x11, 0x20000, 0x20000),
        ]
        with self.assertRaisesRegex(ota.SafetyError, "overlap"):
            ota.parse_partition_table(partition_sector(records))

    def test_rejects_encrypted_partition_flag(self):
        records = [
            partition_record("otadata", ota.TYPE_DATA, 0, 0x9000, 0x2000),
            partition_record("app0", ota.TYPE_APP, 0x10, 0x10000, 0x10000),
            partition_record(
                "app1", ota.TYPE_APP, 0x11, 0x20000, 0x10000,
                ota.PARTITION_FLAG_ENCRYPTED,
            ),
        ]
        with self.assertRaisesRegex(ota.SafetyError, "encrypted"):
            ota.parse_partition_table(partition_sector(records))

    def test_rejects_missing_or_noncontiguous_ota_slots(self):
        records = [
            partition_record("otadata", ota.TYPE_DATA, 0, 0x9000, 0x2000),
            partition_record("app0", ota.TYPE_APP, 0x10, 0x10000, 0x10000),
            partition_record("app2", ota.TYPE_APP, 0x12, 0x20000, 0x10000),
        ]
        with self.assertRaisesRegex(ota.SafetyError, "contiguous"):
            ota.parse_partition_table(partition_sector(records))


class SelectorTests(unittest.TestCase):
    def test_crc_matches_esp_idf_reference_vectors(self):
        self.assertEqual(ota.ota_crc(0), 0xFFFFFFFF)
        self.assertEqual(ota.ota_crc(1), 0x4743989A)
        self.assertEqual(ota.ota_crc(2), 0x55F63774)

    def test_selects_highest_valid_sequence_and_maps_slot(self):
        selection = ota.parse_otadata(
            otadata(selector_entry(1), selector_entry(2)), 2
        )
        self.assertEqual(selection.active_sector, 1)
        self.assertEqual(selection.active_slot, 1)

    def test_tie_uses_first_sector_like_bootloader(self):
        selection = ota.parse_otadata(
            otadata(selector_entry(3), selector_entry(3)), 2
        )
        self.assertEqual(selection.active_sector, 0)

    def test_rejects_crc_invalid_ambiguous_fallback(self):
        with self.assertRaisesRegex(ota.SafetyError, "no valid"):
            ota.parse_otadata(
                otadata(selector_entry(1, corrupt_crc=True)), 2
            )

    def test_rejects_otatool_bootloader_state_disagreement(self):
        image = otadata(
            selector_entry(1, ota.OTA_STATE_VALID),
            selector_entry(4, ota.OTA_STATE_ABORTED),
        )
        with self.assertRaisesRegex(ota.SafetyError, "disagree"):
            ota.parse_otadata(image, 2)

    def test_rejects_pending_active_selector(self):
        with self.assertRaisesRegex(ota.SafetyError, "NEW/PENDING"):
            ota.parse_otadata(
                otadata(selector_entry(1, ota.OTA_STATE_PENDING_VERIFY)), 2
            )

    def test_switch_preserves_active_sector_and_advances_sequence(self):
        selection = ota.parse_otadata(otadata(selector_entry(1)), 2)
        update_sector, sequence = ota.plan_selector_switch(selection, 1, 2)
        self.assertEqual(update_sector, 1)
        self.assertEqual(sequence, 2)

    def test_accepts_stock_unused_zero_selector_and_generates_sequence_two(self):
        # ESP-IDF 5.5.3 treats seq=0/crc=UINT32_MAX as CRC-valid, then both its
        # bootloader and otatool select the larger seq=1 entry. Stock E1003
        # leaves the remaining 28 bytes erased (all ones).
        stock = otadata(
            selector_entry(1, ota.OTA_STATE_UNDEFINED),
            ota.UNUSED_ZERO_SELECTOR,
        )
        selection = ota.parse_otadata(stock, 2)
        self.assertEqual(selection.active_sector, 0)
        self.assertEqual(selection.active_slot, 0)
        update_sector, sequence = ota.plan_selector_switch(selection, 1, 2)
        self.assertEqual((update_sector, sequence), (1, 2))
        generated = ota.build_selector_sector(stock, update_sector, sequence)
        self.assertEqual(struct.unpack_from("<I", generated, 0)[0], 2)
        self.assertEqual(
            struct.unpack_from("<I", generated, 28)[0], ota.ota_crc(2)
        )

    def test_rejects_active_or_non_erased_sequence_zero_selector(self):
        with self.assertRaisesRegex(ota.SafetyError, "exact unused"):
            ota.parse_otadata(
                otadata(ota.UNUSED_ZERO_SELECTOR, selector_entry(1, corrupt_crc=True)),
                2,
            )

        near_match = bytearray(ota.UNUSED_ZERO_SELECTOR)
        near_match[4] = 0
        with self.assertRaisesRegex(ota.SafetyError, "exact unused"):
            ota.parse_otadata(
                otadata(selector_entry(1), bytes(near_match)), 2
            )

    def test_near_counter_exhaustion_fails_without_iteration(self):
        selection = ota.parse_otadata(
            otadata(selector_entry(0xFFFFFFFE)), 2
        )
        with self.assertRaisesRegex(ota.SafetyError, "strictly newer"):
            ota.plan_selector_switch(selection, 1 - selection.active_slot, 2)

    def test_generated_sector_changes_only_sequence_and_crc(self):
        before = otadata(selector_entry(1))
        generated = ota.build_selector_sector(before, 1, 2)
        original_sector = before[ota.FLASH_SECTOR_BYTES :]
        changed = [
            index
            for index, (old, new) in enumerate(zip(original_sector, generated))
            if old != new
        ]
        self.assertTrue(changed)
        self.assertTrue(all(index in {*range(4), *range(28, 32)} for index in changed))
        self.assertEqual(struct.unpack_from("<I", generated, 0)[0], 2)
        self.assertEqual(struct.unpack_from("<I", generated, 28)[0], ota.ota_crc(2))


class ImageTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "app.bin"

    def tearDown(self):
        self.directory.cleanup()

    def parse(self, data):
        write_private(self.path, data)
        return ota.parse_esp32s3_app_image(self.path)

    def test_validates_header_checksum_digest_and_app_descriptor(self):
        info = self.parse(app_image())
        self.assertEqual(info.chip_id, ota.ESP32S3_IMAGE_CHIP_ID)
        self.assertEqual(info.flash_mode, ota.ESP_IMAGE_SPI_MODE_DIO)
        self.assertEqual(info.size, 80)

    def test_accepts_valid_image_at_explicit_size_boundary(self):
        data = app_image()
        write_private(self.path, data)
        info = ota.parse_esp32s3_app_image(
            self.path, maximum_size=len(data)
        )
        self.assertEqual(info.size, len(data))

    def test_rejects_oversized_sparse_image_before_whole_file_read(self):
        with self.path.open("wb") as output:
            output.truncate(ota.FLASH_BYTES + 1)
        self.path.chmod(0o600)
        with (
            mock.patch.object(
                Path,
                "read_bytes",
                side_effect=AssertionError("whole-file allocation attempted"),
            ),
            self.assertRaisesRegex(ota.SafetyError, "at most"),
        ):
            ota.parse_esp32s3_app_image(self.path)

    def test_rejects_image_metadata_change_during_bounded_read(self):
        write_private(self.path, app_image())
        real_read = os.read
        touched = False

        def read_then_touch(descriptor, size):
            nonlocal touched
            chunk = real_read(descriptor, size)
            if chunk and not touched:
                touched = True
                metadata = self.path.stat()
                os.utime(
                    self.path,
                    ns=(metadata.st_atime_ns, metadata.st_mtime_ns + 1_000_000_000),
                )
            return chunk

        with (
            mock.patch.object(ota.os, "read", side_effect=read_then_touch),
            self.assertRaisesRegex(ota.SafetyError, "changed while"),
        ):
            ota.parse_esp32s3_app_image(self.path)

    def test_rejects_non_dio(self):
        with self.assertRaisesRegex(ota.SafetyError, "DIO"):
            self.parse(app_image(mode=0))

    def test_rejects_wrong_chip(self):
        with self.assertRaisesRegex(ota.SafetyError, "ESP32-S3"):
            self.parse(app_image(chip=0))

    def test_rejects_nonzero_image_secure_version(self):
        image = bytearray(app_image())
        struct.pack_into("<I", image, 36, 1)
        with self.assertRaisesRegex(ota.SafetyError, "anti-rollback"):
            self.parse(bytes(image))

    def test_rejects_bad_checksum(self):
        image = bytearray(app_image())
        image[47] ^= 1
        with self.assertRaisesRegex(ota.SafetyError, "checksum"):
            self.parse(bytes(image))

    def test_rejects_bad_validation_digest(self):
        image = bytearray(app_image())
        image[-1] ^= 1
        with self.assertRaisesRegex(ota.SafetyError, "digest"):
            self.parse(bytes(image))

    def test_rejects_secure_boot_signature_or_padding(self):
        with self.assertRaisesRegex(ota.SafetyError, "trailing data"):
            self.parse(app_image() + b"\xff" * 4096)


class BackupAndPlanTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        # Recovery mutation paths deliberately require their physical macOS
        # spelling (`/private/var/...`, not the `/var` compatibility symlink).
        self.root = Path(self.directory.name).resolve()
        self.first = self.root / "first.bin"
        self.second = self.root / "second.bin"
        self.app = self.root / "app.bin"
        full_backup(self.first)
        shutil_source = self.first.read_bytes()
        write_private(self.second, shutil_source)
        write_private(self.app, app_image())

    def tearDown(self):
        self.directory.cleanup()

    def test_requires_two_distinct_paths(self):
        with self.assertRaisesRegex(ota.SafetyError, "independent"):
            ota.compare_backups(self.first, self.first)

    def test_rejects_two_hardlinks_to_one_backup(self):
        linked = self.root / "linked.bin"
        os.link(self.first, linked)
        linked.chmod(0o600)
        with self.assertRaisesRegex(ota.SafetyError, "underlying file"):
            ota.compare_backups(self.first, linked)

    def test_rejects_backup_difference(self):
        with self.second.open("r+b") as output:
            output.seek(1)
            output.write(b"x")
        with self.assertRaisesRegex(ota.SafetyError, "not byte-for-byte"):
            ota.compare_backups(self.first, self.second)

    def test_builds_inactive_slot_plan_from_backup_not_constant(self):
        plan, _table, _selection, _backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        self.assertEqual(plan.original_slot, 0)
        self.assertEqual(plan.target_slot, 1)
        self.assertEqual(plan.target_offset, 0x110000)
        self.assertEqual(plan.selector_sector_to_preserve, 0)
        self.assertEqual(plan.selector_sector_to_update, 1)

    def test_explicit_single_backup_override_builds_the_same_install_plan(self):
        twin_plan, _table, _selection, _backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        single_plan, _table, _selection, backup, _image = ota.prepare_install_plan(
            self.first, None, self.app, accept_single_backup=True
        )
        self.assertEqual(single_plan, twin_plan)
        self.assertEqual(backup.path, self.first.resolve())

    def test_single_backup_exact_boundary_uses_bounded_descriptor_regions(self):
        backup, digest = ota.validate_single_backup(self.first)
        calls = []
        real_pread = os.pread

        def recording_pread(descriptor, size, offset):
            calls.append((size, offset))
            return real_pread(descriptor, size, offset)

        with mock.patch.object(ota.os, "pread", side_effect=recording_pread):
            region = backup.read_region(ota.PARTITION_TABLE_OFFSET, 4096)

        self.assertEqual(len(region), 4096)
        self.assertEqual(len(digest), 64)
        self.assertEqual(calls[0], (4096, ota.PARTITION_TABLE_OFFSET))
        self.assertEqual(calls[-1], (1, ota.FLASH_BYTES))

    def test_single_backup_rejects_sparse_overflow_and_final_symlink(self):
        oversized = self.root / "oversized.bin"
        with oversized.open("wb") as output:
            output.truncate(ota.FLASH_BYTES + 1)
        oversized.chmod(0o600)
        with (
            mock.patch.object(
                ota,
                "_pread_exact",
                side_effect=AssertionError("backup content was read before size rejection"),
            ),
            self.assertRaisesRegex(ota.SafetyError, "exactly"),
        ):
            ota.validate_single_backup(oversized)

        linked = self.root / "linked-backup.bin"
        linked.symlink_to(self.first)
        with self.assertRaisesRegex(ota.SafetyError, "safely open"):
            ota.validate_single_backup(linked)

    def test_single_backup_detects_during_read_mutation(self):
        real_pread = os.pread
        changed = False

        def read_then_touch(descriptor, size, offset):
            nonlocal changed
            data = real_pread(descriptor, size, offset)
            if data and not changed:
                changed = True
                metadata = self.first.stat()
                os.utime(
                    self.first,
                    ns=(metadata.st_atime_ns, metadata.st_mtime_ns + 1_000_000_000),
                )
            return data

        with (
            mock.patch.object(ota.os, "pread", side_effect=read_then_touch),
            self.assertRaisesRegex(ota.SafetyError, "changed while"),
        ):
            ota.validate_single_backup(self.first)

    def test_single_backup_rejects_growth_and_truncation_during_read(self):
        for mutation in ("grow", "truncate"):
            with self.subTest(mutation=mutation):
                full_backup(self.first)
                real_pread = os.pread
                changed = False

                def read_then_resize(descriptor, size, offset):
                    nonlocal changed
                    data = real_pread(descriptor, size, offset)
                    if data and not changed:
                        changed = True
                        if mutation == "grow":
                            with self.first.open("ab") as output:
                                output.write(b"x")
                        else:
                            with self.first.open("r+b") as output:
                                output.truncate(ota.FLASH_BYTES - 1)
                    return data

                with (
                    mock.patch.object(ota.os, "pread", side_effect=read_then_resize),
                    self.assertRaises(ota.SafetyError),
                ):
                    ota.validate_single_backup(self.first)

    @unittest.skipIf(os.geteuid() == 0, "foreign-owner simulation needs non-root")
    def test_single_backup_rejects_foreign_owner(self):
        owner = self.first.stat().st_uid
        with (
            mock.patch.object(ota.os, "geteuid", return_value=owner + 1),
            self.assertRaisesRegex(ota.SafetyError, "owned by root or the operator"),
        ):
            ota.validate_single_backup(self.first)

    @unittest.skipUnless(sys.platform == "darwin", "macOS ACL validation")
    def test_single_backup_rejects_allow_acl_on_file_or_ancestor(self):
        user = subprocess.run(
            ["/usr/bin/id", "-un"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        subprocess.run(
            ["/bin/chmod", "+a", f"{user} allow read", str(self.first)],
            check=True,
        )
        try:
            with self.assertRaisesRegex(ota.SafetyError, "extended ALLOW ACL"):
                ota.validate_single_backup(self.first)
        finally:
            subprocess.run(["/bin/chmod", "-N", str(self.first)], check=True)

        subprocess.run(
            ["/bin/chmod", "+a", f"{user} allow add_file", str(self.root)],
            check=True,
        )
        try:
            with self.assertRaisesRegex(ota.SafetyError, "write access by ACL"):
                ota.validate_single_backup(self.first)
        finally:
            subprocess.run(["/bin/chmod", "-N", str(self.root)], check=True)

    def test_pinned_backup_detects_path_replacement_before_region_read(self):
        backup, _digest = ota.validate_single_backup(self.first)
        displaced = self.root / "displaced.bin"
        self.first.rename(displaced)
        full_backup(self.first)

        with self.assertRaisesRegex(ota.SafetyError, "replaced after validation"):
            backup.read_region(ota.PARTITION_TABLE_OFFSET, 4096)

    def test_stock_seq1_plus_unused_seq0_transcript_targets_app1_with_seq2(self):
        stock_selectors = otadata(
            selector_entry(1, ota.OTA_STATE_UNDEFINED),
            ota.UNUSED_ZERO_SELECTOR,
        )
        full_backup(self.first, selectors=stock_selectors)
        plan, _table, selection, _backup, _image = ota.prepare_install_plan(
            self.first, None, self.app, accept_single_backup=True
        )
        self.assertEqual(selection.active_sector, 0)
        self.assertEqual(selection.active_slot, 0)
        self.assertEqual(selection.active_sequence, 1)
        self.assertEqual(plan.target_slot, 1)
        self.assertEqual(plan.target_label, "app1")
        self.assertEqual(plan.selector_sector_to_update, 1)
        self.assertEqual(plan.expected_target_sequence, 2)

    def test_single_backup_override_still_requires_exact_private_full_flash(self):
        short = self.root / "short.bin"
        write_private(short, b"short")
        with self.assertRaisesRegex(ota.SafetyError, "exactly"):
            ota.validate_single_backup(short)

        self.first.chmod(0o644)
        with self.assertRaisesRegex(ota.SafetyError, "group/other"):
            ota.validate_single_backup(self.first)

    def test_single_backup_override_rejects_a_second_path(self):
        with self.assertRaisesRegex(ota.SafetyError, "second backup"):
            ota.prepare_install_plan(
                self.first,
                self.second,
                self.app,
                accept_single_backup=True,
            )

    def test_upgrade_plan_requires_completed_audit_and_two_selector_switches(self):
        install_plan, table, selection, backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        audit = self.root / "current-install-audit"
        completed_install_audit(
            audit, install_plan, table, selection, backup, self.app
        )
        new_app = self.root / "new-app.bin"
        write_private(new_app, app_image(entry_point=0x40370004))

        plan, _table, _selection, _backup, current_app, current_otadata = (
            ota.prepare_upgrade_plan(
                self.first,
                None,
                audit,
                new_app,
                accept_single_backup=True,
            )
        )
        self.assertEqual(plan.original_slot, 0)
        self.assertEqual(plan.target_slot, 1)
        self.assertEqual(plan.current_sequence, 2)
        self.assertEqual(plan.stock_selector_sector_to_update, 0)
        self.assertEqual(plan.expected_stock_sequence, 3)
        self.assertEqual(plan.custom_selector_sector_to_update, 1)
        self.assertEqual(plan.expected_custom_sequence, 4)
        self.assertEqual(current_app, (audit / "application.bin").resolve())
        self.assertEqual(ota.parse_otadata(current_otadata, 2).active_slot, 1)

    def test_upgrade_plan_rejects_tampered_current_audit(self):
        install_plan, table, selection, backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        audit = self.root / "tampered-install-audit"
        completed_install_audit(
            audit, install_plan, table, selection, backup, self.app
        )
        document = json.loads((audit / "audit.json").read_text())
        document["target_offset"] += ota.FLASH_SECTOR_BYTES
        write_private(
            audit / "replacement.json",
            (json.dumps(document) + "\n").encode(),
        )
        (audit / "replacement.json").replace(audit / "audit.json")
        new_app = self.root / "new-app.bin"
        write_private(new_app, app_image(entry_point=0x40370004))
        with self.assertRaisesRegex(ota.SafetyError, "target_offset"):
            ota.prepare_upgrade_plan(
                self.first,
                None,
                audit,
                new_app,
                accept_single_backup=True,
            )

    def test_current_audit_json_accepts_exact_schema_cap(self):
        install_plan, table, selection, backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        audit = self.root / "boundary-install-audit"
        completed_install_audit(
            audit, install_plan, table, selection, backup, self.app
        )
        audit_json = audit / "audit.json"
        encoded = audit_json.read_bytes()
        self.assertLess(len(encoded), ota.MAX_AUDIT_JSON_BYTES)
        audit_json.write_bytes(
            encoded + b" " * (ota.MAX_AUDIT_JSON_BYTES - len(encoded))
        )
        audit_json.chmod(0o600)
        new_app = self.root / "boundary-new-app.bin"
        write_private(new_app, app_image(entry_point=0x40370004))

        plan, *_rest = ota.prepare_upgrade_plan(
            self.first,
            None,
            audit,
            new_app,
            accept_single_backup=True,
        )

        self.assertEqual(len(plan.install_audit_sha256), 64)

    def test_current_audit_rejects_oversized_sparse_json_before_text_read(self):
        install_plan, table, selection, backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        audit = self.root / "oversized-install-audit"
        completed_install_audit(
            audit, install_plan, table, selection, backup, self.app
        )
        audit_json = audit / "audit.json"
        with audit_json.open("wb") as output:
            output.truncate(ota.MAX_AUDIT_JSON_BYTES + 1)
        audit_json.chmod(0o600)
        new_app = self.root / "oversized-new-app.bin"
        write_private(new_app, app_image(entry_point=0x40370004))

        with (
            mock.patch.object(
                Path,
                "read_text",
                side_effect=AssertionError("unbounded text read attempted"),
            ),
            self.assertRaisesRegex(
                ota.SafetyError,
                f"at most {ota.MAX_AUDIT_JSON_BYTES}",
            ),
        ):
            ota.prepare_upgrade_plan(
                self.first,
                None,
                audit,
                new_app,
                accept_single_backup=True,
            )

    def test_custom_upgrade_selects_stock_before_overwriting_app1(self):
        install_plan, table, selection, backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        audit = self.root / "current-install-audit"
        current_otadata = completed_install_audit(
            audit, install_plan, table, selection, backup, self.app
        )
        new_app = self.root / "new-app.bin"
        write_private(new_app, app_image(entry_point=0x40370004))
        plan, table, selection, backup, current_app, expected_otadata = (
            ota.prepare_upgrade_plan(
                self.first,
                None,
                audit,
                new_app,
                accept_single_backup=True,
            )
        )

        flash = bytearray(self.first.read_bytes())
        old_bytes = self.app.read_bytes()
        old_erase = (
            len(old_bytes) + ota.FLASH_SECTOR_BYTES - 1
        ) & ~(ota.FLASH_SECTOR_BYTES - 1)
        flash[plan.target_offset : plan.target_offset + old_erase] = b"\xff" * old_erase
        flash[plan.target_offset : plan.target_offset + len(old_bytes)] = old_bytes
        flash[
            table.otadata.offset : table.otadata.offset + table.otadata.size
        ] = current_otadata
        original_before = bytes(
            flash[
                table.ota_apps[plan.original_slot].offset :
                table.ota_apps[plan.original_slot].end
            ]
        )
        writes = []

        def runner(command, _description, _environment):
            command = list(command)
            if "write-bin" in command:
                offset = int(command[-2], 0)
                payload = Path(command[-1]).read_bytes()
                active_before = ota.parse_otadata(
                    bytes(
                        flash[
                            table.otadata.offset :
                            table.otadata.offset + table.otadata.size
                        ]
                    ),
                    2,
                ).active_slot
                writes.append((offset, len(payload), active_before))
                erase = (
                    len(payload) + ota.FLASH_SECTOR_BYTES - 1
                ) & ~(ota.FLASH_SECTOR_BYTES - 1)
                flash[offset : offset + erase] = b"\xff" * erase
                flash[offset : offset + len(payload)] = payload
            return mock.Mock(returncode=0, stdout="", stderr="")

        def read_live(
            _espflash, _port, offset, size, _work_dir, _stem, _runner
        ):
            return bytes(flash[offset : offset + size])

        def live_md5(_espflash, _port, offset, size, _runner):
            return hashlib.md5(
                flash[offset : offset + size], usedforsecurity=False
            ).hexdigest()

        with (
            mock.patch.object(ota, "_read_security_report", return_value=None),
            mock.patch.object(ota, "_read_live_region", side_effect=read_live),
            mock.patch.object(ota, "_live_md5", side_effect=live_md5),
        ):
            ota.mutate_upgrade_custom(
                plan,
                table,
                selection,
                backup,
                current_app,
                expected_otadata,
                new_app,
                "/usr/bin/espflash",
                "/idf/python",
                "/dev/cu.wchusbserial-test",
                self.root / "upgrade-audit",
                runner,
            )

        self.assertEqual(
            writes,
            [
                (table.otadata.offset, ota.FLASH_SECTOR_BYTES, 1),
                (plan.target_offset, plan.image_size, 0),
                (
                    table.otadata.offset + ota.FLASH_SECTOR_BYTES,
                    ota.FLASH_SECTOR_BYTES,
                    0,
                ),
            ],
        )
        final_selection = ota.parse_otadata(
            bytes(
                flash[
                    table.otadata.offset :
                    table.otadata.offset + table.otadata.size
                ]
            ),
            2,
        )
        self.assertEqual(final_selection.active_slot, plan.target_slot)
        self.assertEqual(final_selection.active_sequence, 4)
        self.assertEqual(
            bytes(
                flash[
                    table.ota_apps[plan.original_slot].offset :
                    table.ota_apps[plan.original_slot].end
                ]
            ),
            original_before,
        )
        final_audit = json.loads(
            (self.root / "upgrade-audit" / "audit.json").read_text()
        )
        self.assertEqual(
            final_audit["phase"], "custom-selector-restored-and-verified"
        )

    def test_mock_install_and_rollback_only_write_inactive_regions(self):
        plan, table, selection, backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        flash = bytearray(self.first.read_bytes())
        writes = []

        def runner(command, _description, _environment):
            command = list(command)
            if "write-bin" in command:
                offset = int(command[-2], 0)
                payload = Path(command[-1]).read_bytes()
                erase_size = (
                    len(payload) + ota.FLASH_SECTOR_BYTES - 1
                ) & ~(ota.FLASH_SECTOR_BYTES - 1)
                flash[offset : offset + erase_size] = b"\xff" * erase_size
                flash[offset : offset + len(payload)] = payload
                writes.append((offset, len(payload)))
            return mock.Mock(returncode=0, stdout="", stderr="")

        def read_live(
            _espflash, _port, offset, size, _work_dir, _stem, _runner
        ):
            return bytes(flash[offset : offset + size])

        def live_md5(_espflash, _port, offset, size, _runner):
            return hashlib.md5(
                flash[offset : offset + size], usedforsecurity=False
            ).hexdigest()

        original_app = bytes(
            flash[
                table.ota_apps[plan.original_slot].offset :
                table.ota_apps[plan.original_slot].end
            ]
        )
        original_selector = selection.entries[selection.active_sector].raw
        with (
            mock.patch.object(ota, "_read_security_report", return_value=None),
            mock.patch.object(ota, "_read_live_region", side_effect=read_live),
            mock.patch.object(ota, "_live_md5", side_effect=live_md5),
        ):
            ota.mutate_install(
                plan, table, selection, backup, self.app,
                "/usr/bin/espflash", "/idf/python",
                "/dev/cu.wchusbserial-test", self.root / "install-audit", runner,
            )

        self.assertEqual(
            writes,
            [
                (plan.target_offset, plan.image_size),
                (
                    table.otadata.offset
                    + plan.selector_sector_to_update * ota.FLASH_SECTOR_BYTES,
                    ota.FLASH_SECTOR_BYTES,
                ),
            ],
        )
        self.assertEqual(
            bytes(
                flash[
                    table.ota_apps[plan.original_slot].offset :
                    table.ota_apps[plan.original_slot].end
                ]
            ),
            original_app,
        )
        self.assertEqual(
            bytes(
                flash[
                    table.otadata.offset :
                    table.otadata.offset + ota.OTA_ENTRY_BYTES
                ]
            ),
            original_selector,
        )
        self.assertEqual(
            ota.parse_otadata(
                bytes(
                    flash[
                        table.otadata.offset :
                        table.otadata.offset + table.otadata.size
                    ]
                ),
                2,
            ).active_slot,
            plan.target_slot,
        )

        with (
            mock.patch.object(ota, "_read_security_report", return_value=None),
            mock.patch.object(ota, "_read_live_region", side_effect=read_live),
            mock.patch.object(ota, "_live_md5", side_effect=live_md5),
        ):
            ota.mutate_rollback(
                plan, table, backup, "/usr/bin/espflash", "/idf/python",
                "/dev/cu.wchusbserial-test", self.root / "rollback-audit", runner,
            )
        self.assertEqual(writes[-1][0], table.otadata.offset)
        self.assertEqual(writes[-1][1], ota.FLASH_SECTOR_BYTES)
        self.assertEqual(
            ota.parse_otadata(
                bytes(
                    flash[
                        table.otadata.offset :
                        table.otadata.offset + table.otadata.size
                    ]
                ),
                2,
            ).active_slot,
            plan.original_slot,
        )

    def test_install_accepts_only_verified_completion_after_all_write_acks_are_lost(self):
        plan, table, selection, backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        flash = bytearray(self.first.read_bytes())
        write_transcript = []

        def runner(command, _description, _environment):
            command = list(command)
            if "write-bin" in command:
                offset = int(command[-2], 0)
                payload = Path(command[-1]).read_bytes()
                erase_size = (
                    len(payload) + ota.FLASH_SECTOR_BYTES - 1
                ) & ~(ota.FLASH_SECTOR_BYTES - 1)
                flash[offset : offset + erase_size] = b"\xff" * erase_size
                flash[offset : offset + len(payload)] = payload
                write_transcript.append(tuple(command))
                raise ota.SafetyError("synthetic lost write acknowledgement")
            return mock.Mock(returncode=0, stdout="", stderr="")

        def read_live(
            _espflash, _port, offset, size, _work_dir, _stem, _runner
        ):
            return bytes(flash[offset : offset + size])

        def live_md5(_espflash, _port, offset, size, _runner):
            return hashlib.md5(
                flash[offset : offset + size], usedforsecurity=False
            ).hexdigest()

        with (
            mock.patch.object(ota, "_read_security_report", return_value=None),
            mock.patch.object(ota, "_read_live_region", side_effect=read_live),
            mock.patch.object(ota, "_live_md5", side_effect=live_md5),
        ):
            ota.mutate_install(
                plan, table, selection, backup, self.app,
                "/usr/bin/espflash", "/idf/python",
                "/dev/cu.wchusbserial-test", self.root / "lost-acks-audit", runner,
            )

        app_writes = [
            command for command in write_transcript
            if int(command[-2], 0) == plan.target_offset
        ]
        selector_offset = (
            table.otadata.offset
            + plan.selector_sector_to_update * ota.FLASH_SECTOR_BYTES
        )
        selector_writes = [
            command for command in write_transcript
            if int(command[-2], 0) == selector_offset
        ]
        self.assertEqual(len(app_writes), ota.WRITE_ATTEMPTS)
        self.assertEqual(len(selector_writes), ota.WRITE_ATTEMPTS)
        self.assertTrue(all(command == app_writes[0] for command in app_writes))
        self.assertTrue(
            all(command == selector_writes[0] for command in selector_writes)
        )
        self.assertEqual(
            ota.parse_otadata(
                bytes(
                    flash[
                        table.otadata.offset :
                        table.otadata.offset + table.otadata.size
                    ]
                ),
                2,
            ).active_slot,
            plan.target_slot,
        )

    def test_install_stops_after_bounded_unverified_application_write_failures(self):
        plan, table, selection, backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        flash = bytearray(self.first.read_bytes())
        write_transcript = []

        def runner(command, _description, _environment):
            command = list(command)
            if "write-bin" in command:
                write_transcript.append(tuple(command))
                raise ota.SafetyError("synthetic write failure")
            return mock.Mock(returncode=0, stdout="", stderr="")

        def read_live(
            _espflash, _port, offset, size, _work_dir, _stem, _runner
        ):
            return bytes(flash[offset : offset + size])

        def live_md5(_espflash, _port, offset, size, _runner):
            return hashlib.md5(
                flash[offset : offset + size], usedforsecurity=False
            ).hexdigest()

        with (
            mock.patch.object(ota, "_read_security_report", return_value=None),
            mock.patch.object(ota, "_read_live_region", side_effect=read_live),
            mock.patch.object(ota, "_live_md5", side_effect=live_md5),
            self.assertRaisesRegex(
                ota.SafetyError, "neither acknowledged nor verified"
            ),
        ):
            ota.mutate_install(
                plan, table, selection, backup, self.app,
                "/usr/bin/espflash", "/idf/python",
                "/dev/cu.wchusbserial-test", self.root / "failed-write-audit", runner,
            )

        self.assertEqual(len(write_transcript), ota.WRITE_ATTEMPTS)
        self.assertTrue(
            all(command == write_transcript[0] for command in write_transcript)
        )
        self.assertTrue(
            all(int(command[-2], 0) == plan.target_offset for command in write_transcript)
        )

    def test_resume_upgrade_authenticates_checkpoint_and_only_writes_selector(self):
        install_plan, table, selection, backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        current_audit = self.root / "current-audit"
        current_otadata = completed_install_audit(
            current_audit, install_plan, table, selection, backup, self.app
        )
        new_app = self.root / "new-app.bin"
        write_private(new_app, app_image(entry_point=0x40370004))
        plan, table, selection, backup, current_app, expected_otadata = (
            ota.prepare_upgrade_plan(
                self.first,
                None,
                current_audit,
                new_app,
                accept_single_backup=True,
            )
        )
        partial = self.root / "partial-audit"
        after_stock = partial_upgrade_audit(
            partial, plan, table, current_app, current_otadata, new_app
        )
        self.assertEqual(
            ota.authenticate_partial_upgrade_audit(
                partial, plan, table, current_app, expected_otadata, new_app
            ),
            after_stock,
        )

        flash = bytearray(self.first.read_bytes())
        flash[
            table.otadata.offset : table.otadata.offset + table.otadata.size
        ] = after_stock
        flash[plan.target_offset : plan.target_offset + plan.image_size] = (
            new_app.read_bytes()
        )
        stock_selector_before = bytes(
            flash[
                table.otadata.offset :
                table.otadata.offset + ota.FLASH_SECTOR_BYTES
            ]
        )
        writes = []

        def runner(command, _description, _environment):
            command = list(command)
            if "write-bin" in command:
                offset = int(command[-2], 0)
                payload = Path(command[-1]).read_bytes()
                writes.append((offset, payload))
                flash[offset : offset + len(payload)] = payload
            return mock.Mock(returncode=0, stdout="", stderr="")

        def read_live(
            _espflash, _port, offset, size, _work_dir, _stem, _runner
        ):
            return bytes(flash[offset : offset + size])

        def live_md5(_espflash, _port, offset, size, _runner):
            return hashlib.md5(
                flash[offset : offset + size], usedforsecurity=False
            ).hexdigest()

        with (
            mock.patch.object(ota, "_read_security_report", return_value=None),
            mock.patch.object(ota, "_read_live_region", side_effect=read_live),
            mock.patch.object(ota, "_live_md5", side_effect=live_md5),
        ):
            flash[plan.target_offset + 10] ^= 1
            with self.assertRaisesRegex(ota.SafetyError, "SHA-256 mismatch"):
                ota.mutate_resume_upgrade_custom(
                    plan,
                    table,
                    selection,
                    backup,
                    current_app,
                    expected_otadata,
                    new_app,
                    partial,
                    "/usr/bin/espflash",
                    "/idf/python",
                    "/dev/cu.wchusbserial-test",
                    self.root / "refused-resume-audit",
                    runner,
                )
            self.assertEqual(writes, [])
            flash[plan.target_offset + 10] ^= 1

            original_read_live = read_live
            otadata_reads = 0

            def drifting_read_live(
                espflash, port, offset, size, work_dir, stem, nested_runner
            ):
                nonlocal otadata_reads
                if offset == table.otadata.offset and size == table.otadata.size:
                    otadata_reads += 1
                    if otadata_reads == 2:
                        drifted = bytearray(after_stock)
                        drifted[-1] ^= 1
                        return bytes(drifted)
                return original_read_live(
                    espflash, port, offset, size, work_dir, stem, nested_runner
                )

            with (
                mock.patch.object(
                    ota, "_read_live_region", side_effect=drifting_read_live
                ),
                self.assertRaisesRegex(ota.SafetyError, "selector changed"),
            ):
                ota.mutate_resume_upgrade_custom(
                    plan,
                    table,
                    selection,
                    backup,
                    current_app,
                    expected_otadata,
                    new_app,
                    partial,
                    "/usr/bin/espflash",
                    "/idf/python",
                    "/dev/cu.wchusbserial-test",
                    self.root / "drifted-resume-audit",
                    runner,
                )
            self.assertEqual(writes, [])

            ota.mutate_resume_upgrade_custom(
                plan,
                table,
                selection,
                backup,
                current_app,
                expected_otadata,
                new_app,
                partial,
                "/usr/bin/espflash",
                "/idf/python",
                "/dev/cu.wchusbserial-test",
                self.root / "resumed-audit",
                runner,
            )

        self.assertEqual(len(writes), 1)
        self.assertEqual(
            writes[0][0],
            table.otadata.offset
            + plan.custom_selector_sector_to_update * ota.FLASH_SECTOR_BYTES,
        )
        self.assertEqual(len(writes[0][1]), ota.FLASH_SECTOR_BYTES)
        self.assertEqual(
            bytes(
                flash[
                    table.otadata.offset :
                    table.otadata.offset + ota.FLASH_SECTOR_BYTES
                ]
            ),
            stock_selector_before,
        )
        final_selection = ota.parse_otadata(
            bytes(
                flash[
                    table.otadata.offset :
                    table.otadata.offset + table.otadata.size
                ]
            ),
            2,
        )
        self.assertEqual(final_selection.active_slot, plan.target_slot)
        self.assertEqual(final_selection.active_sequence, plan.expected_custom_sequence)
        final_audit = json.loads(
            (self.root / "resumed-audit" / "audit.json").read_text()
        )
        self.assertEqual(
            final_audit["phase"], "custom-selector-restored-and-verified"
        )

    def test_resume_upgrade_refuses_tampered_partial_audit(self):
        install_plan, table, selection, backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        current_audit = self.root / "current-audit"
        current_otadata = completed_install_audit(
            current_audit, install_plan, table, selection, backup, self.app
        )
        new_app = self.root / "new-app.bin"
        write_private(new_app, app_image(entry_point=0x40370004))
        plan, table, _selection, _backup, current_app, expected_otadata = (
            ota.prepare_upgrade_plan(
                self.first,
                None,
                current_audit,
                new_app,
                accept_single_backup=True,
            )
        )
        partial = self.root / "partial-audit"
        partial_upgrade_audit(
            partial, plan, table, current_app, current_otadata, new_app
        )
        tampered = bytearray((partial / "otadata-after-stock.bin").read_bytes())
        tampered[-1] ^= 1
        replacement = partial / "replacement.bin"
        write_private(replacement, bytes(tampered))
        replacement.replace(partial / "otadata-after-stock.bin")
        with self.assertRaisesRegex(ota.SafetyError, "transcript differs"):
            ota.authenticate_partial_upgrade_audit(
                partial, plan, table, current_app, expected_otadata, new_app
            )

    def test_partial_audit_rejects_oversized_selector_transcript(self):
        install_plan, table, selection, backup, _image = ota.prepare_install_plan(
            self.first, self.second, self.app
        )
        current_audit = self.root / "selector-current-audit"
        current_otadata = completed_install_audit(
            current_audit, install_plan, table, selection, backup, self.app
        )
        new_app = self.root / "selector-new-app.bin"
        write_private(new_app, app_image(entry_point=0x40370004))
        plan, table, _selection, _backup, current_app, expected_otadata = (
            ota.prepare_upgrade_plan(
                self.first,
                None,
                current_audit,
                new_app,
                accept_single_backup=True,
            )
        )
        partial = self.root / "oversized-selector-audit"
        partial_upgrade_audit(
            partial, plan, table, current_app, current_otadata, new_app
        )
        selector = partial / "selector-stock-fallback.bin"
        with selector.open("wb") as output:
            output.truncate(ota.FLASH_SECTOR_BYTES + 1)
        selector.chmod(0o600)

        with self.assertRaisesRegex(
            ota.SafetyError,
            f"exactly {ota.FLASH_SECTOR_BYTES}",
        ):
            ota.authenticate_partial_upgrade_audit(
                partial, plan, table, current_app, expected_otadata, new_app
            )


class ExecutableTrustTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name).resolve()

    def tearDown(self):
        self.directory.cleanup()

    def test_rejects_bare_writable_and_symlinked_espflash_paths(self):
        with self.assertRaisesRegex(ota.SafetyError, "explicit absolute"):
            ota._resolve_executable("espflash", "espflash")

        writable = write_executable(self.root / "writable-espflash")
        writable.chmod(0o722)
        with self.assertRaisesRegex(ota.SafetyError, "group/world writable"):
            ota._resolve_executable(str(writable), "espflash")

        writable_parent = self.root / "writable-bin"
        writable_parent.mkdir(mode=0o700)
        parent_tool = write_executable(writable_parent / "espflash")
        writable_parent.chmod(0o777)
        with self.assertRaisesRegex(ota.SafetyError, "group/world writable"):
            ota._resolve_executable(str(parent_tool), "espflash")

        real = write_executable(self.root / "real-espflash")
        linked = self.root / "linked-espflash"
        linked.symlink_to(real)
        with self.assertRaisesRegex(ota.SafetyError, "must not be a symlink"):
            ota._resolve_executable(str(linked), "espflash")

    def test_virtualenv_final_python_link_is_pinned_but_not_canonicalized_for_invocation(self):
        base, _virtualenv, link, _module = virtualenv_python(self.root)

        pin = ota._resolve_executable(
            str(link), "ESP-IDF Python", allow_virtualenv_link=True
        )

        self.assertEqual(pin.invocation_path, link)
        self.assertEqual(pin.canonical_path, base)
        pin.revalidate()

    @unittest.skipUnless(sys.platform == "darwin", "macOS ACL validation")
    def test_rejects_executable_with_write_granting_acl(self):
        executable = write_executable(self.root / "acl-espflash")
        user = subprocess.run(
            ["/usr/bin/id", "-un"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        subprocess.run(
            ["/bin/chmod", "+a", f"{user} allow write", str(executable)],
            check=True,
        )
        try:
            with self.assertRaisesRegex(ota.SafetyError, "write access by ACL"):
                ota._resolve_executable(str(executable), "espflash")
        finally:
            subprocess.run(["/bin/chmod", "-N", str(executable)], check=True)

    def test_validated_runner_uses_exact_paths_and_detects_digest_change(self):
        espflash = write_executable(self.root / "espflash")
        _base, _virtualenv, python, _module = virtualenv_python(self.root)
        commands = []
        environments = []

        def runner(command, _description, environment):
            commands.append(tuple(command))
            environments.append(environment)
            if command[-1] == "--version":
                stdout = "espflash 4.5.0\n"
            else:
                stdout = "esptool.py v4.12.0\n4.12.0\n"
            return mock.Mock(returncode=0, stdout=stdout, stderr="")

        with mock.patch.object(
            ota, "validate_idf_tree", return_value=self.root / "idf"
        ):
            toolchain = ota.validate_toolchain(
                str(espflash), str(python), self.root / "idf", None, runner
            )
        self.assertTrue(commands)
        self.assertEqual(commands[0][0], str(espflash))
        self.assertEqual(commands[1][0], str(python))
        self.assertEqual(commands[1][1:4], ("-I", "-B", "-m"))
        self.assertEqual(
            environments[0],
            {
                "HOME": "/var/empty",
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": "/usr/bin:/bin",
            },
        )
        self.assertEqual(environments[1]["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertEqual(environments[1]["PYTHONNOUSERSITE"], "1")
        for hostile in (
            "DYLD_INSERT_LIBRARIES",
            "LD_PRELOAD",
            "PYTHONPATH",
            "PYTHONHOME",
        ):
            self.assertNotIn(hostile, environments[0])
            self.assertNotIn(hostile, environments[1])

        checked = toolchain.secure_runner(runner)
        for command in (
            [str(python), "-c", "__import__('os').system('id')", "-m", "esptool"],
            [str(python), "-I", "-B", "-c", "pass", "-m", "esptool"],
            [str(python), "-I", "-B", "-m", "os"],
        ):
            with self.subTest(command=command):
                with self.assertRaisesRegex(ota.SafetyError, "exact isolated"):
                    checked(command, "malicious module invocation", None)
        with self.assertRaisesRegex(ota.SafetyError, "caller environment"):
            checked(
                [str(python), "-I", "-B", "-m", "esptool", "version"],
                "environment injection",
                {"DYLD_INSERT_LIBRARIES": "/attacker.dylib"},
            )

        write_executable(espflash, b"#!/bin/sh\n# changed\nexit 0\n")
        with self.assertRaisesRegex(ota.SafetyError, "identity or SHA-256 changed"):
            toolchain.secure_runner(runner)(
                [str(espflash), "--version"], "changed tool", None
            )

    def test_python_environment_rejects_writable_and_escaping_module_entries(self):
        _base, _virtualenv, python, module = virtualenv_python(self.root)
        interpreter = ota._resolve_executable(
            str(python), "ESP-IDF Python", allow_virtualenv_link=True
        )

        module.chmod(0o666)
        with self.assertRaisesRegex(ota.SafetyError, "group/world writable"):
            ota._pin_python_environment(interpreter)

        module.unlink()
        outside = self.root / "outside-module.py"
        outside.write_bytes(b"VERSION = 'attacker'\n")
        outside.chmod(0o644)
        module.symlink_to(outside)
        with self.assertRaisesRegex(ota.SafetyError, "escapes its trusted root"):
            ota._pin_python_environment(interpreter)

    def test_python_environment_detects_replacement_before_and_mutation_during_run(self):
        espflash = write_executable(self.root / "espflash")
        _base, _virtualenv, python, module = virtualenv_python(self.root)
        espflash_pin = ota._resolve_executable(str(espflash), "espflash")
        python_pin = ota._resolve_executable(
            str(python), "ESP-IDF Python", allow_virtualenv_link=True
        )
        environment_pin = ota._pin_python_environment(python_pin)
        toolchain = ota.ValidatedToolchain(
            espflash_pin, python_pin, environment_pin, self.root / "idf"
        )
        command = [str(python), "-I", "-B", "-m", "esptool", "version"]

        displaced = module.with_suffix(".old")
        module.rename(displaced)
        module.write_bytes(displaced.read_bytes())
        module.chmod(0o644)
        called = False

        def should_not_run(_command, _description, _environment):
            nonlocal called
            called = True
            return mock.Mock(returncode=0, stdout="", stderr="")

        with self.assertRaisesRegex(ota.SafetyError, "identity or content changed"):
            toolchain.secure_runner(should_not_run)(command, "module probe", None)
        self.assertFalse(called)

        displaced.unlink()
        python_pin = ota._resolve_executable(
            str(python), "ESP-IDF Python", allow_virtualenv_link=True
        )
        environment_pin = ota._pin_python_environment(python_pin)
        toolchain = ota.ValidatedToolchain(
            espflash_pin, python_pin, environment_pin, self.root / "idf"
        )

        def mutate_during_run(_command, _description, _environment):
            module.write_bytes(b"VERSION = 'changed'\n")
            module.chmod(0o644)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with self.assertRaisesRegex(ota.SafetyError, "identity or content changed"):
            toolchain.secure_runner(mutate_during_run)(command, "module probe", None)

    def test_python_base_runtime_is_manifested_and_rejects_escape_and_mutation(self):
        espflash = write_executable(self.root / "espflash")
        base, _virtualenv, python, _module = virtualenv_python(self.root)
        runtime_module = base.parent.parent / "lib" / "python3.9" / "os.py"
        outside = self.root / "outside-runtime.py"
        outside.write_bytes(b"name = 'attacker'\n")
        outside.chmod(0o644)
        saved = runtime_module.read_bytes()
        runtime_module.unlink()
        runtime_module.symlink_to(outside)
        interpreter = ota._resolve_executable(
            str(python), "ESP-IDF Python", allow_virtualenv_link=True
        )
        with self.assertRaisesRegex(ota.SafetyError, "escapes its trusted root"):
            ota._pin_python_environment(interpreter)

        runtime_module.unlink()
        runtime_module.write_bytes(saved)
        runtime_module.chmod(0o644)
        interpreter = ota._resolve_executable(
            str(python), "ESP-IDF Python", allow_virtualenv_link=True
        )
        environment_pin = ota._pin_python_environment(interpreter)
        toolchain = ota.ValidatedToolchain(
            ota._resolve_executable(str(espflash), "espflash"),
            interpreter,
            environment_pin,
            self.root / "idf",
        )

        def mutate_runtime(_command, _description, environment):
            self.assertNotIn("DYLD_INSERT_LIBRARIES", environment)
            runtime_module.write_bytes(b"name = 'changed'\n")
            runtime_module.chmod(0o644)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with self.assertRaisesRegex(ota.SafetyError, "base runtime identity or content"):
            toolchain.secure_runner(mutate_runtime)(
                [str(python), "-I", "-B", "-m", "esptool", "version"],
                "runtime mutation",
                None,
            )

    def test_python_runtime_manifest_caps_and_pth_escape_fail_closed(self):
        _base, virtualenv, python, _module = virtualenv_python(self.root)
        interpreter = ota._resolve_executable(
            str(python), "ESP-IDF Python", allow_virtualenv_link=True
        )
        with (
            mock.patch.object(ota, "MAX_PYTHON_RUNTIME_ENTRIES", 1),
            self.assertRaisesRegex(ota.SafetyError, "too many entries"),
        ):
            ota._pin_python_environment(interpreter)

        site_packages = virtualenv / "lib" / "python3.9" / "site-packages"
        escape = site_packages / "escape.pth"
        escape.write_text("/attacker/modules\n", encoding="utf-8")
        escape.chmod(0o644)
        with self.assertRaisesRegex(ota.SafetyError, "pth entry escapes"):
            ota._pin_python_environment(interpreter)


class WorkDirectorySafetyTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name).resolve()

    def tearDown(self):
        self.directory.cleanup()

    @staticmethod
    def audit_plan():
        return mock.Mock(
            backup_sha256="b" * 64,
            original_slot=0,
            target_slot=1,
            target_offset=0x110000,
            image_sha256="a" * 64,
        )

    def test_rejects_writable_symlinked_and_ambiguous_work_parents(self):
        writable = self.root / "writable"
        writable.mkdir(mode=0o700)
        writable.chmod(0o777)
        with self.assertRaisesRegex(ota.SafetyError, "group/world writable"):
            ota._create_work_dir(writable / "work")

        physical = self.root / "physical"
        physical.mkdir(mode=0o700)
        alias = self.root / "alias"
        alias.symlink_to(physical)
        with self.assertRaisesRegex(ota.SafetyError, "canonical without symlinks"):
            ota._create_work_dir(alias / "work")

        ambiguous = f"{self.root}/physical/../ambiguous"
        with self.assertRaisesRegex(ota.SafetyError, "dot or slash ambiguity"):
            ota._create_work_dir(ambiguous)

    @unittest.skipUnless(sys.platform == "darwin", "macOS ACL validation")
    def test_rejects_work_parent_with_write_granting_acl(self):
        parent = self.root / "acl-parent"
        parent.mkdir(mode=0o700)
        user = subprocess.run(
            ["/usr/bin/id", "-un"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        subprocess.run(
            ["/bin/chmod", "+a", f"{user} allow add_file", str(parent)],
            check=True,
        )
        try:
            with self.assertRaisesRegex(ota.SafetyError, "write access by ACL"):
                ota._create_work_dir(parent / "work")
        finally:
            subprocess.run(["/bin/chmod", "-N", str(parent)], check=True)

    def test_audit_temp_symlink_is_rejected_without_touching_target(self):
        victim = self.root / "victim.txt"
        write_private(victim, b"preserve me")
        with ota._create_work_dir(self.root / "audit") as work_dir:
            (work_dir / ".audit.json.tmp").symlink_to(victim)
            with self.assertRaisesRegex(ota.SafetyError, "exclusively create"):
                ota._write_audit(
                    work_dir, "install", "live-preflight-verified", self.audit_plan()
                )
        self.assertEqual(victim.read_bytes(), b"preserve me")

    def test_generated_output_is_secured_before_stable_bounded_read(self):
        with ota._create_work_dir(self.root / "generated-audit") as work_dir:
            generated = work_dir / "generated.bin"
            generated.write_bytes(b"read")
            generated.chmod(0o644)

            self.assertEqual(
                work_dir.read_generated(
                    "generated.bin", 4, expected_size=4
                ),
                b"read",
            )
            self.assertEqual(stat.S_IMODE(generated.stat().st_mode), 0o600)

            oversized = work_dir / "oversized.bin"
            oversized.write_bytes(b"large")
            oversized.chmod(0o644)
            with self.assertRaisesRegex(ota.SafetyError, "unexpected size"):
                work_dir.read_generated(
                    "oversized.bin", 4, expected_size=4
                )

            changing = work_dir / "changing.bin"
            changing.write_bytes(b"move")
            changing.chmod(0o644)
            real_read = os.read
            touched = False

            def read_then_touch(descriptor, size):
                nonlocal touched
                chunk = real_read(descriptor, size)
                if chunk and not touched:
                    touched = True
                    os.fchmod(descriptor, 0o640)
                return chunk

            with (
                mock.patch.object(ota, "_path_has_write_acl", return_value=False),
                mock.patch.object(ota.os, "read", side_effect=read_then_touch),
                self.assertRaisesRegex(ota.SafetyError, "changed while being read"),
            ):
                work_dir.read_generated(
                    "changing.bin", 4, expected_size=4
                )

    def test_work_directory_replacement_is_detected_before_flash_runner(self):
        destination = self.root / "work"
        runner_called = False

        def runner(_command, _description, _environment):
            nonlocal runner_called
            runner_called = True
            return mock.Mock(returncode=0, stdout="", stderr="")

        with ota._create_work_dir(destination) as work_dir:
            displaced = self.root / "displaced-work"
            destination.rename(displaced)
            attacker_directory = self.root / "attacker-work"
            attacker_directory.mkdir(mode=0o700)
            destination.symlink_to(attacker_directory)
            with self.assertRaisesRegex(ota.SafetyError, "replaced"):
                ota._run_idempotent_serial_command(
                    ["/secure/espflash", "write-bin"],
                    "synthetic flash write",
                    runner,
                    1,
                    before_attempt=work_dir.revalidate,
                )
        self.assertFalse(runner_called)

    def test_parent_replacement_is_detected_before_flash_runner(self):
        parent = self.root / "parent"
        parent.mkdir(mode=0o700)
        destination = parent / "work"
        runner_called = False

        def runner(_command, _description, _environment):
            nonlocal runner_called
            runner_called = True
            return mock.Mock(returncode=0, stdout="", stderr="")

        with ota._create_work_dir(destination) as work_dir:
            displaced = self.root / "displaced-parent"
            parent.rename(displaced)
            parent.mkdir(mode=0o700)
            with self.assertRaisesRegex(ota.SafetyError, "replaced"):
                ota._run_idempotent_serial_command(
                    ["/secure/espflash", "write-bin"],
                    "synthetic flash write",
                    runner,
                    1,
                    before_attempt=work_dir.revalidate,
                )
        self.assertFalse(runner_called)


class TerminalOutputSafetyTests(unittest.TestCase):
    def test_argparse_sanitizes_unknown_argument_and_fixed_program_name(self):
        malicious = (
            "--evil\n\x1b]52;c;Zm9yZ2Vk\x07"
            "\u0085\u202e\u200b\u2066"
        )
        stderr = io.StringIO()
        with (
            mock.patch("sys.argv", ["bad\n\x1b]52;c;prog\x07"]),
            mock.patch("sys.stderr", stderr),
            self.assertRaises(SystemExit) as raised,
        ):
            ota.build_parser().parse_args([malicious])

        self.assertEqual(raised.exception.code, 2)
        rendered = stderr.getvalue()
        self.assertIn("e1003_inactive_ota.py: error:", rendered)
        self.assertNotIn("bad", rendered)
        for character in (
            "\x1b",
            "\x07",
            "\u0085",
            "\u202e",
            "\u200b",
            "\u2066",
        ):
            self.assertNotIn(character, rendered)
        self.assertNotIn(malicious, rendered)

    def test_terminal_safe_text_escapes_controls_and_formatting_unicode(self):
        unsafe = (
            "path café\n"
            "\x1b[2J"
            "\x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x1b\\"
            "\x1b]52;c;Zm9yZ2Vk\x07"
            "\u0085\u00ad\u202e\u200b\u2066\U0001bca0\U000e0020"
        )

        rendered = ota.terminal_safe_text(unsafe)

        self.assertIn("path café", rendered)
        for expected in (
            r"\n",
            r"\u{1b}",
            r"\u{7}",
            r"\u{85}",
            r"\u{ad}",
            r"\u{202e}",
            r"\u{200b}",
            r"\u{2066}",
            r"\u{1bca0}",
            r"\u{e0020}",
        ):
            self.assertIn(expected, rendered)
        for character in (
            "\n",
            "\x1b",
            "\x07",
            "\u0085",
            "\u00ad",
            "\u202e",
            "\u200b",
            "\u2066",
            "\U0001bca0",
            "\U000e0020",
        ):
            self.assertNotIn(character, rendered)

    def test_terminal_safe_text_preserves_plain_paths_and_ordinary_unicode(self):
        plain = "/private/e1003 recovery/café — dashboard.bin"
        self.assertEqual(ota.terminal_safe_text(plain), plain)

    def test_main_sanitizes_the_single_human_error_boundary(self):
        malicious = (
            "bad /tmp/café\n\x1b[2J\x1b]52;c;Zm9yZ2Vk\x07"
            "\u0085\u202e\u200b\u2066"
        )
        stderr = io.StringIO()
        argv = [
            "install",
            "--backup-a",
            "a",
            "--backup-b",
            "b",
            "--app",
            "app",
            "--idf-path",
            "idf",
            "--espflash",
            "/absolute/espflash",
        ]
        with (
            mock.patch.object(
                ota,
                "_validate_backup_mode",
                side_effect=ota.SafetyError(malicious),
            ),
            mock.patch("sys.stderr", stderr),
        ):
            self.assertEqual(ota.main(argv), 2)

        rendered = stderr.getvalue()
        self.assertTrue(rendered.startswith("refused: bad /tmp/café"))
        self.assertEqual(rendered.count("\n"), 1)
        self.assertTrue(rendered.endswith("\n"))
        for character in (
            "\x1b",
            "\x07",
            "\u0085",
            "\u202e",
            "\u200b",
            "\u2066",
        ):
            self.assertNotIn(character, rendered)
        self.assertIn(r"\n\u{1b}[2J", rendered)
        self.assertIn(r"\u{1b}]52;c;Zm9yZ2Vk\u{7}", rendered)


class SecurityAndCommandTests(unittest.TestCase):
    @staticmethod
    def report(secure=False, crypt="0x0", readable=True):
        return {
            "SECURE_BOOT_EN": {
                "name": "SECURE_BOOT_EN",
                "raw_value": "0x1" if secure else "0x0",
                "value": secure,
                "readable": readable,
            },
            "SPI_BOOT_CRYPT_CNT": {
                "name": "SPI_BOOT_CRYPT_CNT",
                "raw_value": crypt,
                "value": "Disable" if crypt == "0x0" else "Enable",
                "readable": readable,
            },
            "SECURE_VERSION": {
                "name": "SECURE_VERSION",
                "raw_value": "0x0",
                "value": 0,
                "readable": readable,
            },
        }

    def test_accepts_only_unambiguously_disabled_security(self):
        ota.parse_security_summary(self.report())
        with self.assertRaisesRegex(ota.SafetyError, "secure boot"):
            ota.parse_security_summary(self.report(secure=True))
        with self.assertRaisesRegex(ota.SafetyError, "flash encryption"):
            ota.parse_security_summary(self.report(crypt="0x1"))
        with self.assertRaisesRegex(ota.SafetyError, "readable"):
            ota.parse_security_summary(self.report(readable=False))
        secure_version = self.report()
        secure_version["SECURE_VERSION"]["raw_value"] = "0x1"
        with self.assertRaisesRegex(ota.SafetyError, "anti-rollback"):
            ota.parse_security_summary(secure_version)

    def test_write_command_can_only_name_validated_app_offset(self):
        command = ota.espflash_write_command(
            "/usr/bin/espflash", "/dev/cu.wchusbserial-test", 0x650000,
            Path("/private/app.bin"),
        )
        self.assertIn("write-bin", command)
        self.assertIn("0x650000", command)
        self.assertNotIn("0x0", command)
        self.assertNotIn("erase-flash", command)

    def test_toolchain_rejects_near_match_esptool_version(self):
        def runner(command, _description, _environment):
            if command[-1] == "--version":
                output = "espflash 4.5.0\n"
            else:
                output = "esptool.py v4.12.01\n4.12.01\n"
            return mock.Mock(returncode=0, stdout=output, stderr="")

        def fake_pin(value, _description, **_kwargs):
            return mock.Mock(invocation_path=Path(value), revalidate=mock.Mock())

        with (
            mock.patch.object(ota, "_resolve_executable", side_effect=fake_pin),
            mock.patch.object(
                ota,
                "_pin_python_environment",
                return_value=mock.Mock(revalidate=mock.Mock()),
            ),
            mock.patch.object(ota, "validate_idf_tree", return_value=Path("/idf")),
            self.assertRaisesRegex(ota.SafetyError, "exact esptool 4.12.0"),
        ):
            ota.validate_toolchain(
                "/usr/bin/espflash", "/idf/python", Path("/idf"), None, runner
            )

    def test_selector_write_command_targets_one_derived_sector(self):
        command = ota.espflash_write_command(
            "/usr/bin/espflash", "/dev/cu.wchusbserial-test", 0xE000,
            Path("/private/selector-next.bin"),
        )
        self.assertIn("write-bin", command)
        self.assertIn("0xe000", command)
        self.assertIn("/private/selector-next.bin", command)
        self.assertNotIn("erase-flash", command)

    def test_default_cli_mode_is_non_mutating(self):
        parser = ota.build_parser()
        parsed = parser.parse_args(
            [
                "install", "--backup-a", "a", "--backup-b", "b",
                "--app", "app", "--idf-path", "idf",
                "--espflash", "/absolute/espflash",
            ]
        )
        self.assertFalse(parsed.mutate)

    def test_single_backup_cli_waiver_scope_is_explicit(self):
        ota._validate_backup_mode("install", True, None, True)
        ota._validate_backup_mode("upgrade-custom", False, None, True)
        ota._validate_backup_mode("upgrade-custom", True, None, True)
        with self.assertRaisesRegex(ota.SafetyError, "only with --mutate"):
            ota._validate_backup_mode("install", False, None, True)
        with self.assertRaisesRegex(ota.SafetyError, "resume-upgrade-custom"):
            ota._validate_backup_mode("rollback", True, None, True)
        with self.assertRaisesRegex(ota.SafetyError, "omitting --backup-b"):
            ota._validate_backup_mode("install", True, Path("b.bin"), True)
        with self.assertRaisesRegex(ota.SafetyError, "--backup-b is required"):
            ota._validate_backup_mode("install", True, None, False)

    def test_dry_run_refuses_serial_arguments_before_work(self):
        with self.assertRaisesRegex(ota.SafetyError, "dry-run"):
            args = ota.build_parser().parse_args(
                [
                    "install", "--backup-a", "a", "--backup-b", "b",
                    "--app", "app", "--idf-path", "idf",
                    "--espflash", "/absolute/espflash",
                    "--port", "/dev/cu.wchusbserial-test",
                ]
            )
            if not args.mutate and (args.port is not None or args.work_dir is not None):
                raise ota.SafetyError("dry-run does not accept --port or --work-dir")

    def test_mutation_wrapper_resets_after_success_and_failure(self):
        port = "/dev/cu.wchusbserial-test"
        commands = []

        def runner(command, _description, _environment):
            commands.append(list(command))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(ota, "_validate_serial_port", return_value=port):
            ota._run_mutation_with_final_reset(
                lambda _port: None, "/usr/bin/espflash", port, runner
            )
        self.assertIn("reset", commands[-1])

        commands.clear()
        with mock.patch.object(ota, "_validate_serial_port", return_value=port):
            with self.assertRaisesRegex(ota.SafetyError, "synthetic failure"):
                ota._run_mutation_with_final_reset(
                    lambda _port: (_ for _ in ()).throw(
                        ota.SafetyError("synthetic failure")
                    ),
                    "/usr/bin/espflash", port, runner,
                )
        self.assertIn("reset", commands[-1])

    def test_idempotent_serial_retry_is_byte_identical_and_bounded(self):
        command = ["espflash", "write-bin", "0x650000", "/private/app.bin"]
        transcript = []

        def eventual_success(received, description, environment):
            transcript.append((tuple(received), description, environment))
            if len(transcript) < 3:
                raise ota.SafetyError("synthetic transport failure")
            return mock.Mock(returncode=0, stdout="", stderr="")

        ota._run_idempotent_serial_command(
            command, "synthetic write", eventual_success, 3
        )
        self.assertEqual(len(transcript), 3)
        self.assertTrue(all(entry == transcript[0] for entry in transcript))

        exhausted = []

        def always_fails(received, description, environment):
            exhausted.append((tuple(received), description, environment))
            raise ota.SafetyError("synthetic transport failure")

        with self.assertRaisesRegex(ota.SafetyError, "after 3"):
            ota._run_idempotent_serial_command(
                command, "synthetic write", always_fails, 3
            )
        self.assertEqual(len(exhausted), 3)
        self.assertTrue(all(entry == exhausted[0] for entry in exhausted))

    def test_live_md5_retries_transport_and_parse_failures(self):
        transcript = []

        def runner(command, description, environment):
            transcript.append((tuple(command), description, environment))
            if len(transcript) == 1:
                raise ota.SafetyError("synthetic transport failure")
            if len(transcript) == 2:
                return mock.Mock(returncode=0, stdout="no digest", stderr="")
            return mock.Mock(returncode=0, stdout="MD5: 0x1", stderr="")

        self.assertEqual(
            ota._live_md5(
                "/usr/bin/espflash", "/dev/cu.wchusbserial-test",
                0x10000, 0x1000, runner,
            ),
            "00000000000000000000000000000001",
        )
        self.assertEqual(len(transcript), 3)
        self.assertTrue(
            all(entry[0] == transcript[0][0] for entry in transcript)
        )

        transcript.clear()

        def never_parseable(command, description, environment):
            transcript.append((tuple(command), description, environment))
            return mock.Mock(returncode=0, stdout="no digest", stderr="")

        with self.assertRaisesRegex(ota.SafetyError, "both 460800 and 115200"):
            ota._live_md5(
                "/usr/bin/espflash", "/dev/cu.wchusbserial-test",
                0x10000, 0x1000, never_parseable,
            )
        self.assertEqual(len(transcript), ota.MD5_ATTEMPTS * 2)
        first_commands = transcript[: ota.MD5_ATTEMPTS]
        fallback_commands = transcript[ota.MD5_ATTEMPTS :]
        self.assertTrue(all(entry == first_commands[0] for entry in first_commands))
        self.assertTrue(
            all(entry == fallback_commands[0] for entry in fallback_commands)
        )
        self.assertIn(str(ota.SERIAL_BAUD), first_commands[0][0])
        self.assertIn(str(ota.MD5_FALLBACK_BAUD), fallback_commands[0][0])

    def test_final_reset_retries_then_exhausts_at_fixed_limit(self):
        port = "/dev/cu.wchusbserial-test"
        commands = []

        def eventual_success(command, _description, _environment):
            commands.append(tuple(command))
            if len(commands) < ota.RESET_ATTEMPTS:
                raise ota.SafetyError("synthetic reset failure")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(ota, "_validate_serial_port", return_value=port):
            ota._run_mutation_with_final_reset(
                lambda _port: None, "/usr/bin/espflash", port, eventual_success
            )
        self.assertEqual(len(commands), ota.RESET_ATTEMPTS)
        self.assertTrue(all(command == commands[0] for command in commands))

        commands.clear()

        def always_fails(command, _description, _environment):
            commands.append(tuple(command))
            raise ota.SafetyError("synthetic reset failure")

        with (
            mock.patch.object(ota, "_validate_serial_port", return_value=port),
            self.assertRaisesRegex(ota.SafetyError, "after 3"),
        ):
            ota._run_mutation_with_final_reset(
                lambda _port: None, "/usr/bin/espflash", port, always_fails
            )
        self.assertEqual(len(commands), ota.RESET_ATTEMPTS)
        self.assertTrue(all(command == commands[0] for command in commands))


if __name__ == "__main__":
    unittest.main()

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Optional, Union


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "backup-e1003-flash.sh"
MISSING_SERIAL = "/dev/cu.wchusbserial-publication-test-missing"


def write_fake_espflash(path: Path, version: str = "espflash 4.5.0") -> Path:
    path.write_text(
        "#!/bin/zsh\n"
        "if [[ ${1-} == --version ]]; then\n"
        f"  print -r -- {version!r}\n"
        "  exit 0\n"
        "fi\n"
        "exit 97\n",
        encoding="utf-8",
    )
    path.chmod(0o700)
    return path


def run_backup(
    destination: Union[Path, str],
    espflash: Union[Path, str] = "/nonexistent/secure/espflash",
    environment: Optional[dict[str, str]] = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(SCRIPT), MISSING_SERIAL, str(destination), str(espflash)],
        cwd=ROOT,
        env=environment,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


class BackupDestinationSafetyTests(unittest.TestCase):
    def test_hostile_single_byte_locale_cannot_disable_sanitizer(self) -> None:
        environment = os.environ.copy()
        environment.update({"LC_ALL": "C", "LANG": "C"})
        dangerous = "recovery\n\x1b]52;c;Zm9yZ2Vk\x07\u202e\u2066"
        with tempfile.TemporaryDirectory(prefix="e1003-backup-test-") as parent:
            destination = Path(parent).resolve() / dangerous
            destination.mkdir(mode=0o700)
            result = run_backup(destination, environment=environment)

        self.assertEqual(result.returncode, 73)
        self.assertIn("must not already exist", result.stderr)
        for character in ("\x1b", "\x07", "\u202e", "\u2066"):
            self.assertNotIn(character, result.stderr)
        self.assertNotIn("\n", result.stderr.rstrip("\n"))

    def test_terminal_diagnostics_escape_control_and_format_characters(self) -> None:
        dangerous = (
            "recovery\n\x1b[2J\x1b]8;;evil.invalid\x1b\\link"
            "\x1b]52;c;Zm9yZ2Vk\x07\u0085\u00ad\u202e\u200b\u2066"
        )
        with tempfile.TemporaryDirectory(prefix="e1003-backup-café-") as parent:
            destination = Path(parent).resolve() / dangerous
            destination.mkdir(mode=0o700)
            result = run_backup(destination)

        self.assertEqual(result.returncode, 73)
        self.assertIn("must not already exist", result.stderr)
        self.assertIn("café", str(Path(parent)))
        for character in (
            "\n",
            "\x1b",
            "\x07",
            "\u0085",
            "\u00ad",
            "\u202e",
            "\u200b",
            "\u2066",
        ):
            self.assertNotIn(character, result.stderr.rstrip("\n"))

    def test_external_tool_output_is_never_forwarded_raw(self) -> None:
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn('"$lsof_cmd" "$device_port" >&2', source)
        self.assertNotIn('"$tail_cmd" -20 "$read_log" >&2', source)
        self.assertIn("emit_safe_file", source)
        self.assertIn("terminal_safe", source)

    def test_version_probe_discards_hostile_tool_stderr(self) -> None:
        malicious = (
            "tool\n\x1b]52;c;Zm9yZ2Vk\x07"
            "\u0085\u202e\u200b\u2066"
        )
        with tempfile.TemporaryDirectory(prefix="e1003-backup-test-") as parent:
            physical = Path(parent).resolve()
            destination = physical / "recovery"
            espflash = physical / "espflash"
            espflash.write_text(
                "#!/bin/zsh\n"
                "if [[ ${1-} == --version ]]; then\n"
                "  print -r -- 'espflash 4.5.0'\n"
                f"  print -ru2 -- {malicious!r}\n"
                "  exit 0\n"
                "fi\n"
                "exit 97\n",
                encoding="utf-8",
            )
            espflash.chmod(0o700)
            result = run_backup(destination, espflash)

        self.assertEqual(result.returncode, 66)
        self.assertIn("serial device is not present", result.stderr)
        self.assertNotIn("tool", result.stderr)
        for character in (
            "\x1b",
            "\x07",
            "\u0085",
            "\u202e",
            "\u200b",
            "\u2066",
        ):
            self.assertNotIn(character, result.stderr)

    def test_recovery_scripts_use_fixed_absolute_interpreters(self) -> None:
        self.assertEqual(
            SCRIPT.read_text(encoding="utf-8").splitlines()[0], "#!/bin/zsh"
        )
        python_script = ROOT / "scripts" / "e1003_inactive_ota.py"
        self.assertEqual(
            python_script.read_text(encoding="utf-8").splitlines()[0],
            "#!/usr/bin/python3",
        )

    def test_relative_destination_is_rejected_before_serial_probe(self) -> None:
        result = run_backup("relative/recovery")
        self.assertEqual(result.returncode, 64)
        self.assertIn("must be an absolute path", result.stderr)
        self.assertNotIn("serial device", result.stderr)

    def test_existing_destination_is_never_reused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e1003-backup-test-") as parent:
            result = run_backup(parent)
        self.assertEqual(result.returncode, 73)
        self.assertIn("must not already exist", result.stderr)

    def test_symlink_in_any_parent_component_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e1003-backup-test-") as root:
            physical = Path(root) / "physical"
            nested = physical / "nested"
            nested.mkdir(parents=True)
            alias = Path(root) / "alias"
            os.symlink(physical, alias)

            destination = alias / "nested" / "recovery"
            result = run_backup(destination)

            self.assertEqual(result.returncode, 73)
            self.assertIn("without symlinked ancestors", result.stderr)
            self.assertFalse((nested / "recovery").exists())

    def test_writable_destination_parent_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e1003-backup-test-") as root:
            writable = Path(root).resolve() / "writable"
            writable.mkdir(mode=0o700)
            writable.chmod(0o777)

            result = run_backup(writable / "recovery")

            self.assertEqual(result.returncode, 73)
            self.assertIn("not group/world writable", result.stderr)
            self.assertFalse((writable / "recovery").exists())

    @unittest.skipUnless(sys.platform == "darwin", "macOS ACL validation")
    def test_write_granting_destination_parent_acl_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e1003-backup-test-") as root:
            parent = Path(root).resolve() / "acl-parent"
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
                result = run_backup(parent / "recovery")
            finally:
                subprocess.run(["/bin/chmod", "-N", str(parent)], check=True)

            self.assertEqual(result.returncode, 73)
            self.assertIn("write access through an ACL", result.stderr)
            self.assertFalse((parent / "recovery").exists())

    def test_canonical_new_destination_reaches_serial_validation_without_creation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e1003-backup-test-") as parent:
            physical = Path(parent).resolve()
            destination = physical / "recovery"
            espflash = write_fake_espflash(physical / "espflash")
            result = run_backup(destination, espflash)
            self.assertEqual(result.returncode, 66)
            self.assertIn("serial device is not present", result.stderr)
            self.assertFalse(destination.exists())

    def test_bare_writable_symlinked_and_wrong_version_tools_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e1003-backup-test-") as parent:
            physical = Path(parent).resolve()
            destination = physical / "recovery"

            bare = run_backup(destination, "espflash")
            self.assertEqual(bare.returncode, 69)
            self.assertIn("canonical absolute path", bare.stderr)

            writable = write_fake_espflash(physical / "writable-espflash")
            writable.chmod(0o722)
            writable_result = run_backup(destination, writable)
            self.assertEqual(writable_result.returncode, 69)
            self.assertIn("writable mode", writable_result.stderr)

            real = write_fake_espflash(physical / "real-espflash")
            linked = physical / "linked-espflash"
            linked.symlink_to(real)
            linked_result = run_backup(destination, linked)
            self.assertEqual(linked_result.returncode, 69)
            self.assertIn("without symlinks", linked_result.stderr)

            wrong = write_fake_espflash(
                physical / "wrong-version-espflash", "espflash 4.5.1"
            )
            wrong_result = run_backup(destination, wrong)
            self.assertEqual(wrong_result.returncode, 69)
            self.assertIn("exact espflash 4.5.0", wrong_result.stderr)

    @unittest.skipUnless(sys.platform == "darwin", "macOS ACL validation")
    def test_write_granting_espflash_acl_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e1003-backup-test-") as parent:
            physical = Path(parent).resolve()
            destination = physical / "recovery"
            espflash = write_fake_espflash(physical / "acl-espflash")
            user = subprocess.run(
                ["/usr/bin/id", "-un"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            subprocess.run(
                ["/bin/chmod", "+a", f"{user} allow write", str(espflash)],
                check=True,
            )
            try:
                result = run_backup(destination, espflash)
            finally:
                subprocess.run(["/bin/chmod", "-N", str(espflash)], check=True)

            self.assertEqual(result.returncode, 69)
            self.assertIn("write ACL", result.stderr)

    def test_exact_absolute_espflash_path_is_invoked_despite_hostile_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e1003-backup-test-") as parent:
            physical = Path(parent).resolve()
            destination = physical / "recovery"
            marker = physical / "marker"
            secure = physical / "secure-espflash"
            secure.write_text(
                "#!/bin/zsh\n"
                "if [[ ${1-} == --version ]]; then\n"
                f"  /usr/bin/touch {str(marker)!r}\n"
                "  print -r -- 'espflash 4.5.0'\n"
                "  exit 0\n"
                "fi\n"
                "exit 97\n",
                encoding="utf-8",
            )
            secure.chmod(0o700)
            hostile_bin = physical / "hostile-bin"
            hostile_bin.mkdir(mode=0o700)
            hostile = write_fake_espflash(hostile_bin / "espflash")

            environment = os.environ.copy()
            environment["PATH"] = str(hostile_bin)
            result = subprocess.run(
                [str(SCRIPT), MISSING_SERIAL, str(destination), str(secure)],
                cwd=ROOT,
                env=environment,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )

            self.assertEqual(result.returncode, 66)
            self.assertTrue(marker.exists())


if __name__ == "__main__":
    unittest.main()

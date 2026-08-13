# E1003 recovery and flashing safety

Replacing firmware is reversible only if the original flash can be obtained
again. Preserve a device-specific backup before the first write. A full image
contains stock firmware, partitions, configuration, Wi-Fi credentials, the
OpenDisplay master key, and possibly user content; handle it as a secret.

## Non-negotiable rules

- Use a data-capable USB cable and stable external power.
- Confirm the exact E1003 serial port before every command.
- Never use a backup from another device.
- Never erase flash as a troubleshooting shortcut.
- Keep two matching 32 MiB reads and their SHA-256 out of Git and cloud logs.
- Do not flash while a backup/read/monitor process owns the serial port.
- Do not modify panel VCOM. The Rust firmware reads and preserves it.
- Run and review the offline installer plan before adding `--mutate`.

All commands below assume macOS and the E1003's CH340/WCH USB-to-UART bridge.
Linux users should reproduce the same two-read/compare discipline with their
actual `/dev/tty*` port rather than weakening the script's port guard.

## 1. Install and identify tooling

The checked procedure requires exact `espflash` 4.5.0. Record its version:

```sh
cargo install espflash --version 4.5.0 --locked
export E1003_ESPFLASH=/canonical/absolute/path/to/espflash
"$E1003_ESPFLASH" --version
ls /dev/cu.wchusbserial*
```

Recovery commands deliberately do not search `PATH`. `E1003_ESPFLASH` must be
the physical, canonical absolute path to a regular executable owned by root or
the operator. The executable and every ancestor must not be symlinked or
group/world writable. Both recovery tools require the exact version, pin its
file identity and SHA-256, and revalidate it before device operations. Keep it
in an operator-owned private tool directory for the whole session. The scripts
also use fixed `/bin/zsh` and `/usr/bin/python3` interpreters and absolute macOS
system-tool paths.

If more than one matching device exists, disconnect unrelated adapters and
identify the E1003 unambiguously before continuing.

## 2. Make a verified stock backup

Choose an absolute path on encrypted storage outside the repository:

```sh
scripts/backup-e1003-flash.sh \
  /dev/cu.wchusbserialXXXX \
  /absolute/private/path/new-e1003-recovery \
  "$E1003_ESPFLASH"
```

The script:

1. refuses serial paths other than `/dev/cu.wchusbserial*` or
   `/dev/tty.wchusbserial*`;
2. requires a brand-new absolute recovery path beneath a canonical,
   operator-owned parent that is not group/world writable and grants no write
   ACL, then creates and pins the final directory with restrictive permissions;
3. uses `/bin/zsh`, absolute macOS system utilities, and only the validated
   absolute espflash path rather than the ambient `PATH`;
4. makes two fresh independent full-flash passes in 64 KiB chunks at a
   conservative transfer configuration; pre-existing/resumable chunks are
   deliberately rejected;
5. retries failed or short reads;
6. assembles both passes under unmistakable `.partial` names;
7. requires both 33,554,432-byte images to compare byte-for-byte, then promotes
   them to `e1003-full-a.bin` and `e1003-full-b.bin`; and
8. prints SHA-256 for both images before resetting into the stock application.

Do not proceed unless the final two SHA-256 values are identical. Copy both
images and the printed hash to protected offline storage. The repository ignores
`*.bin`, `recovery/`, and `backups/`, but ignore rules are not access control.

## 3. Build without touching the device

Follow [FIRMWARE.md](FIRMWARE.md), then build the release ELF:

```sh
cd firmware
cargo build --locked --release
```

The expected artifact is:

```text
firmware/target/xtensa-esp32s3-espidf/release/e1003-dashboard-firmware
```

Building is safe. The repository intentionally defines no Cargo runner, so
`cargo run` is not a supported installation path.

## 4. Generate an application-only image

Do not use `espflash flash`, `cargo run`, `erase-flash`, a write at address zero,
or an `espflash save-image --merge` artifact for the first installation. Those
paths can replace the stock bootloader and partition table. The inactive-slot
installer accepts one raw ESP32-S3 application image only.

After the release build, identify the exact ESP-IDF 5.5.3 tree and its Python
environment created under `firmware/.embuild/`. Use absolute paths on the real
machine; these examples are placeholders:

```sh
cd /absolute/repo
export E1003_IDF_PATH=/absolute/repo/firmware/.embuild/espressif/esp-idf/v5.5.3
export E1003_IDF_PYTHON=/absolute/repo/firmware/.embuild/espressif/python_env/idf5.5_py3.9_env/bin/python

"$E1003_IDF_PYTHON" -I -B -m esptool --chip esp32s3 elf2image \
  --flash_mode dio \
  --flash_size 32MB \
  --output /absolute/private/path/e1003-dashboard-app.bin \
  firmware/target/xtensa-esp32s3-espidf/release/e1003-dashboard-firmware

chmod 600 /absolute/private/path/e1003-dashboard-app.bin
```

The IDF Python argument must also be absolute. A normal final `bin/python`
virtualenv symlink is supported: the recovery utility validates the virtualenv
marker and private ancestry, retains that link for correct virtualenv package
selection, and pins both the link identity and the canonical interpreter target
plus target SHA-256. It also takes bounded deterministic no-follow identity and
SHA-256 manifests of every directory, regular file (including existing
bytecode), and symlink in both the virtualenv and the canonical interpreter's
complete base-runtime root. Every component must be operator/root-owned with no
group/world write bit or write ACL. Symlinks and `.pth` path entries may not
escape their manifested root, except for virtualenv `bin/python*` aliases
resolving to the authenticated interpreter. Both manifests are revalidated
immediately before and after each invocation. Python commands must have the
exact `python -I -B -m esptool ...` or `python -I -B -m espefuse ...` prefix;
alternate modules and pre-module options are rejected. Python bytecode and user
site loading are disabled. Python, espflash, `/bin/ls`, and `/usr/sbin/lsof` run
with a fixed minimal environment, not inherited `PATH`, `HOME`, Python, or
dynamic-loader variables. This protects the local recovery session from
co-user replacement; it does not establish the supply-chain provenance of an
environment that was already compromised before validation. On macOS, the
canonical Xcode Python target may traverse the
standard root-owned `admin`-group `/Applications` container; that one well-known
group-writable container is accepted because a non-admin local user cannot
modify it. No such exception applies to espflash or a work directory.

The installer requires DIO and a 32 MiB header, ESP32-S3 chip ID, an ESP-IDF app
descriptor, valid segment checksum, and valid appended SHA-256 digest. It
rejects extra padding or a secure-boot signature. This matches the existing DIO
device image and the checked-in runtime configuration; preserve the stock
bootloader/table rather than trying to force a different mode.

## 5. Produce and review the offline plan

The installer is non-mutating by default and does not accept a serial port for
planning. Run it with the two independent backups and application image:

```sh
scripts/e1003_inactive_ota.py install \
  --backup-a /absolute/private/path/e1003-recovery/e1003-full-a.bin \
  --backup-b /absolute/private/path/e1003-recovery/e1003-full-b.bin \
  --app /absolute/private/path/e1003-dashboard-app.bin \
  --idf-path "$E1003_IDF_PATH" \
  --idf-python "$E1003_IDF_PYTHON" \
  --espflash "$E1003_ESPFLASH"
```

The offline pass requires both backups to be private regular files, exactly
33,554,432 bytes, distinct files, and byte-for-byte identical.

Backup authentication and all later partition reads use owner/private-mode
validated `O_NOFOLLOW` descriptors pinned to the original inode. The utility
rejects unsafe ancestry ACLs and every extended `ALLOW` ACL on a backup file,
checks the exact 33,554,432-byte boundary before allocation, probes one byte past
it, uses bounded positional reads for individual regions, and rechecks descriptor
identity after every full or regional read. Replacing, growing, truncating, or
link-substituting a backup therefore fails closed before it can authorize a
flash mutation.

It then:

1. validates the standard `0x8000` ESP partition table, every entry, its MD5,
   alignment, bounds, overlap, flags, and end marker;
2. requires exactly one 8 KiB `otadata` partition and exactly OTA_0 plus OTA_1;
3. validates both standard OTA selector structures using the ESP ROM CRC32 and
   ESP-IDF 5.5.3 state/sequence rules;
4. derives the active and inactive slots from those selectors, never a pasted
   application offset;
5. proves the new image fits the inactive partition after erase-sector rounding;
6. independently runs esptool `image_info`; and
7. verifies exact espflash 4.5.0, esptool 4.12.0, ESP-IDF 5.5.3, and hashes of
   the Espressif OTA/partition sources used to cross-check selector semantics.

The JSON output says `DRY-RUN (no device access)` and records the original slot,
inactive target, backup hash, application hash, selector sector preserved, and
expected next sequence. Stop if any value is unexpected. A previously observed
`app1` offset such as `0x650000` is evidence from one backup, never a command-line
constant.

## 6. Explicit inactive-slot installation

Only after reviewing the dry-run output, repeat the same command with one exact
WCH serial path, a new private work-directory path whose parent already exists,
and `--mutate`:

```sh
scripts/e1003_inactive_ota.py install \
  --backup-a /absolute/private/path/e1003-recovery/e1003-full-a.bin \
  --backup-b /absolute/private/path/e1003-recovery/e1003-full-b.bin \
  --app /absolute/private/path/e1003-dashboard-app.bin \
  --idf-path "$E1003_IDF_PATH" \
  --idf-python "$E1003_IDF_PYTHON" \
  --espflash "$E1003_ESPFLASH" \
  --port /dev/cu.wchusbserialXXXX \
  --work-dir /absolute/private/path/e1003-install-audit \
  --mutate
```

If the second independent read cannot be completed and accepting that reduced
recovery evidence is an explicit decision, the mutating **install only** may
instead omit `--backup-b` and add `--accept-single-backup`. This waiver is
rejected in dry-run and rollback modes. The remaining backup must still be a
private, exact 32 MiB regular file; every live eFuse, partition-table,
`otadata`, both-slot ROM-MD5, application-readback, and selector check below is
unchanged:

```sh
scripts/e1003_inactive_ota.py install \
  --backup-a /absolute/private/path/e1003-recovery/e1003-full-a.bin \
  --app /absolute/private/path/e1003-dashboard-app.bin \
  --idf-path "$E1003_IDF_PATH" \
  --idf-python "$E1003_IDF_PYTHON" \
  --espflash "$E1003_ESPFLASH" \
  --port /dev/cu.wchusbserialXXXX \
  --work-dir /absolute/private/path/e1003-install-audit \
  --mutate \
  --accept-single-backup
```

Before its first write, the mutating pass performs read-only checks against the
connected chip: secure boot must be unequivocally disabled, flash encryption
must have raw count zero, anti-rollback `SECURE_VERSION` must be zero, the live
table and `otadata` must equal the backups, and ROM MD5 for both complete OTA
application partitions must match the backup.
Encrypted/read-only partition flags, unreadable eFuses, unstable NEW/PENDING
selectors, or disagreement between Espressif's host-tool and bootloader
selection semantics are hard failures.

The only application write is an `espflash write-bin` at the derived inactive
slot. The tool then obtains a conservative 64 KiB-chunk readback and checks its
SHA-256 plus ROM MD5. Only after that does it generate one standard 4 KiB OTA
selector sector with the audited ESP-IDF sequence and CRC32 rules. It writes the
inactive selector sector only; the original selector sector is never erased.
Readback must prove that only the new selector's sequence and CRC bytes changed,
the original selector remains byte-for-byte intact, the new selector chooses the
verified image, the partition table is unchanged, and the complete original
OpenDisplay slot still matches the backup. It never exposes a command to write
the bootloader, partition table, NVS, active app slot, or full flash.

The work directory must be a new, canonically spelled absolute path. Its
immediate parent must already exist, be owned by the operator, have no
group/world write bits or write-granting ACL, and contain no symlink ancestors.
The utility pins both parent and work-directory inodes, performs recovery file
operations relative to the pinned directory, uses a no-follow exclusive audit
temporary file, and refuses every flash write if either inode has been replaced.
The new work directory contains private partition/selector readbacks and a small
phase audit. Keep it with the two backups. The tool performs a final normal reset
on success and attempts the same reset after a refused/failed mutation. If the
application write verifies but selector switching is refused, OpenDisplay
remains selected.

The first-install operation intentionally has no automatic resume mode. If a mutating install
returns an error after the application write begins, do not rerun `install`
blindly: its unchanged-inactive-slot preflight will now refuse. Run the rollback
plan to determine whether the original slot is still selected and use the
mutating rollback only if it is not. `upgrade-custom` below accepts only a
completed, selected, verified custom installation; it is not a resume path for
a partial first install. Never weaken the preflight to force a retry.

## 7. Upgrade the installed custom firmware

Never overwrite the selected custom `app1` directly. A power loss during that
write would leave the bootloader selecting an incomplete image. The
`upgrade-custom` operation instead performs a two-selector transaction:

1. authenticate the completed install/previous-upgrade audit and its exact
   current application image;
2. validate live security eFuses, the stock partition table, the exact live
   selector transcript, the full stock `app0` hash, and the current custom image
   SHA-256 plus ROM MD5;
3. write and read back a newer selector for untouched stock `app0`;
4. only while stock is selected, replace `app1` and verify the complete new
   image by SHA-256 and ROM MD5; and
5. write and read back a newer selector for verified `app1`, leaving the stock
   selector as the recoverable fallback.

Thus a reset or power loss before the first selector change keeps the old custom
firmware; after the stock selector verifies and until the new custom selector
verifies, it boots stock OpenDisplay. It never writes the bootloader, partition
table, NVS, or stock application.

Review the offline plan first. `--current-audit` must be the private audit
directory produced by the successful install (or the immediately preceding
successful custom upgrade):

```sh
scripts/e1003_inactive_ota.py upgrade-custom \
  --backup-a /absolute/private/path/e1003-recovery/e1003-full-a.bin \
  --app /absolute/private/path/e1003-dashboard-app-new.bin \
  --current-audit /absolute/private/path/e1003-install-audit \
  --idf-path "$E1003_IDF_PATH" \
  --idf-python "$E1003_IDF_PYTHON" \
  --espflash "$E1003_ESPFLASH" \
  --accept-single-backup
```

The single-backup flag is an explicit evidence waiver for this already-installed
device. If two verified originals are available, provide `--backup-b` and omit
the waiver. The plan must identify the current custom sequence, then consecutive
new stock and custom sequences (for the first upgrade, normally 2, 3, and 4),
and must name `app0` as original and `app1` as target.

After review, use a new private audit directory and the exact WCH port:

```sh
scripts/e1003_inactive_ota.py upgrade-custom \
  --backup-a /absolute/private/path/e1003-recovery/e1003-full-a.bin \
  --app /absolute/private/path/e1003-dashboard-app-new.bin \
  --current-audit /absolute/private/path/e1003-install-audit \
  --idf-path "$E1003_IDF_PATH" \
  --idf-python "$E1003_IDF_PYTHON" \
  --espflash "$E1003_ESPFLASH" \
  --port /dev/cu.wchusbserialXXXX \
  --work-dir /absolute/private/path/e1003-upgrade-audit \
  --mutate \
  --accept-single-backup
```

Keep the new audit. It contains the previous and new images plus the selector
state before the upgrade, after selecting stock, and after returning to custom.
Use this new directory as `--current-audit` for the next upgrade. If the command
fails after reporting `stock-selector-verified`, a normal reset intentionally
boots stock; do not bypass the transcript checks or rerun `upgrade-custom`.
The narrowly scoped resume operation below exists for this exact checkpoint.

### Resume a verified custom upgrade after the stock checkpoint

`resume-upgrade-custom` never rewrites the application. It authenticates the
completed prior audit, the stopped upgrade audit, both source images, backup,
partition table, and exact stock-selector transcript. It then verifies the
live eFuses, stock slot, and every byte of the intended custom image by full
SHA-256 readback plus ROM MD5. The ROM checksum retries at 115200 baud if the
CH340 truncates all 460800-baud responses. Immediately before its only write,
the tool re-reads otadata and requires the stock checkpoint to be unchanged.

Run the offline plan using the same prior audit, application, and stopped audit
that produced `stock-selector-verified`:

```sh
scripts/e1003_inactive_ota.py resume-upgrade-custom \
  --backup-a /absolute/private/path/e1003-recovery/e1003-full-a.bin \
  --app /absolute/private/path/e1003-dashboard-app-new.bin \
  --current-audit /absolute/private/path/e1003-previous-completed-audit \
  --partial-audit /absolute/private/path/e1003-stopped-upgrade-audit \
  --idf-path "$E1003_IDF_PATH" \
  --idf-python "$E1003_IDF_PYTHON" \
  --espflash "$E1003_ESPFLASH" \
  --accept-single-backup
```

After reviewing the derived stock and custom sequence numbers, add a fresh,
nonexistent private audit directory and the exact serial port:

```sh
scripts/e1003_inactive_ota.py resume-upgrade-custom \
  --backup-a /absolute/private/path/e1003-recovery/e1003-full-a.bin \
  --app /absolute/private/path/e1003-dashboard-app-new.bin \
  --current-audit /absolute/private/path/e1003-previous-completed-audit \
  --partial-audit /absolute/private/path/e1003-stopped-upgrade-audit \
  --idf-path "$E1003_IDF_PATH" \
  --idf-python "$E1003_IDF_PYTHON" \
  --espflash "$E1003_ESPFLASH" \
  --port /dev/cu.wchusbserialXXXX \
  --work-dir /absolute/private/path/e1003-resumed-upgrade-audit \
  --mutate \
  --accept-single-backup
```

The only mutation is the inactive 4 KiB selector sector that selects the
already verified custom slot. The existing newer stock selector remains an
immediate fallback. Any audit mismatch, image mismatch, selector drift, or
unverifiable readback refuses before that selector write.

## 8. Immediate selector rollback

Rollback does not erase the custom slot. It derives the original OpenDisplay
slot from the same backups, requires its complete live partition MD5 to still
match, and writes a generated newer selector into the other 4 KiB selector
sector.
First run the rollback plan without a port:

```sh
scripts/e1003_inactive_ota.py rollback \
  --backup-a /absolute/private/path/e1003-recovery/e1003-full-a.bin \
  --backup-b /absolute/private/path/e1003-recovery/e1003-full-b.bin \
  --idf-path "$E1003_IDF_PATH" \
  --idf-python "$E1003_IDF_PYTHON" \
  --espflash "$E1003_ESPFLASH"
```

Then, if the original slot and backup hash are correct, add a fresh work
directory, the explicit port, and `--mutate`:

```sh
scripts/e1003_inactive_ota.py rollback \
  --backup-a /absolute/private/path/e1003-recovery/e1003-full-a.bin \
  --backup-b /absolute/private/path/e1003-recovery/e1003-full-b.bin \
  --idf-path "$E1003_IDF_PATH" \
  --idf-python "$E1003_IDF_PYTHON" \
  --espflash "$E1003_ESPFLASH" \
  --port /dev/cu.wchusbserialXXXX \
  --work-dir /absolute/private/path/e1003-rollback-audit \
  --mutate
```

If automatic download mode fails, Seeed's ESP32 guidance recommends holding the
Boot button while connecting USB. Do not improvise GPIO straps or erase flash;
consult the current
[Seeed flashing documentation](https://wiki.seeedstudio.com/epaper_work_with_platformio/).

## 9. Emergency full-image restoration

Restoration overwrites the complete 32 MiB flash. First compare the two original
images again and verify their size and saved hash. Stop every monitor, build,
and backup process that may own the port.

Full-image restore remains an emergency recovery operation, not the normal v1
rollback. Compare the two backups and verify their size and saved hash first:

```sh
cmp \
  /absolute/private/path/e1003-recovery/e1003-full-a.bin \
  /absolute/private/path/e1003-recovery/e1003-full-b.bin

shasum -a 256 \
  /absolute/private/path/e1003-recovery/e1003-full-a.bin
```

The repository deliberately does not provide a paste-ready full-image write
command. Use a separately reviewed recovery procedure tied to the installed
`espflash` version and the device-specific backup. Never add `--no-verify`, an
erase command, or a different flash size as a shortcut. After recovery, wait
for stock OpenDisplay to boot, then use the root host client to scan and
interrogate it. A successful serial write alone is not a completed rollback;
verify BLE/LAN identity and configuration as well.

## What the backup does not prove

Two matching reads strongly protect against transfer corruption, but do not by
themselves prove that every external peripheral state is recoverable. The
IT8951 panel controller can retain settings outside ESP32 flash. This firmware
therefore never writes VCOM. Preserve the original serial logs and stop if a
panel/controller identity check fails.

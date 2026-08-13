# reTerminal E1003 Rust stack

Rust software for the Seeed Studio reTerminal E1003 and its native 16-level
grayscale ED103TC2 display. The repository now has two deliberately separate
parts:

| Component | Purpose | Status |
| --- | --- | --- |
| [`firmware/`](firmware/) | Replacement ESP32-S3 firmware with an on-device dashboard editor | Core hardware path validated on the physical E1003; still experimental for power management and recovery |
| Root `opendisplay` crate | OpenDisplay discovery, authentication, configuration recovery, image conversion, and upload | Exercised end to end on the physical E1003 with OpenDisplay firmware 2.26.2 |

The replacement firmware does not implement the OpenDisplay wire protocol.
The root CLI keeps its recovery/migration tooling for stock OpenDisplay and
also provides `dashboard-upload` for the native firmware's HTTP frame API.

## Hardware and image format

The E1003 is an ESP32-S3R8 system with 8 MiB OPI PSRAM, 32 MiB flash, a GT911
touch controller, and an IT8951-controlled 1872×1404 ED103TC2 panel. A native
frame is 1,314,144 bytes: row-major packed 4bpp, left/even pixel in the high
nibble, palette index `0` black through `15` white. The firmware always uses
the faithful IT8951 GC16 grayscale waveform. Known local UI damage uses aligned
region loads/refreshes; raw frames, page changes, uncertain damage, and the
next update after 20 localized refreshes use a full-panel GC16 cleanup.

## Custom Rust firmware

The `e1003-dashboard-firmware` binary uses Rust with ESP-IDF 5.5.3 through
`esp-idf-svc`. Its workspace contains:

- `e1003-bsp`: E1003 pin assignments and touch-coordinate transform;
- `it8951`: a `no_std` IT8951 transport with dimension checks, bounded waits,
  VCOM readback without overwriting the panel value, and native 4bpp refresh;
- `e1003-ui`: an `embedded-graphics` 16-gray framebuffer and dashboard model;
- the firmware binary: ESP32-S3 GPIO/SPI/I2C integration, GT911 touch, front
  buttons, WPA2/WPA3 station networking with AP fallback, and an HTTP/WebSocket editor.

When station credentials are supplied at build time, the firmware joins that
network and renders its DHCP address plus a fresh per-boot setup token. If
association fails or credentials are absent, it creates `E1003-Dashboard` and
uses that same token as the WPA2 password; the fallback editor is at
`http://192.168.71.1/`. Dashboard Studio prompts for the token and keeps it only
in browser `sessionStorage`. Every fixed HTTP `/api` endpoint requires
`Authorization: Bearer <setup-token>`.

For completely custom layouts, `opendisplay dashboard-upload --host DEVICE_IP
IMAGE` converts an ordinary image to the exact Gray4 canvas and streams it to
the native firmware. Supply the displayed token with `--token` or, preferably,
through the temporary `E1003_DASHBOARD_TOKEN` environment variable so it is not
stored in shell history. Add `--wait` for a rendered-revision confirmation, or
use `dashboard-layout` to push one of the bounded JSON dashboard models
directly. Eight built-in styles and a bounded custom-widget layout with
touch-opened metric details, modal content, and tab navigation are documented in
the [style gallery](firmware/crates/e1003-ui/STYLE_PRESETS.md).

The editor also maintains a reconnecting versioned WebSocket: touch, front
button, page, modal, render lifecycle, and status events stream to clients as
they happen, while full models or targeted metric fields can stream back in.
Use `dashboard-watch` for newline-delimited live events or `dashboard-metric`
for a small indexed data patch. HTTP model and Gray4 endpoints remain available
as fallbacks. Clients authenticate before fetching the volatile, unguessable
WebSocket path. Possession of that capability authorizes the subsequent
WebSocket upgrade for the remainder of the boot; native clients also attach the
bearer token to the upgrade.

The current Rust firmware has been exercised on the physical device over its
station connection: a real content-area touch produced a dashboard navigation,
all eight presets plus the custom command-center example rendered, and both a
native 16-band test pattern and an ordinary PNG completed exact 1,314,144-byte
Gray4 uploads. Touch recovery succeeded after every tested panel refresh.
The versioned WebSocket was also exercised end to end from both the Rust CLI
and the embedded browser studio: targeted metric patches, full model
replacement, page and render events, no-op completion, capability rotation,
and automatic reconnect after a hardware reboot all succeeded with zero
dropped events. The browser's localized metric patch completed on the panel in
925 ms, including 189 ms rendering, 17 ms SPI upload, and the GC16 waveform.
With the 10 MHz interrupt-DMA display path, repeated interactions completed
without a driver, watchdog, Wi-Fi, or touch-recovery error. Full GC16 panel time
measured about 1.98–1.99 seconds (previously about 4.30 seconds). Exact
front/staging framebuffer comparison now localizes any changed pixels, skips
byte-identical revisions, and coalesces a superseded remote render before SPI.
On the physical device, small metric updates completed in about 0.94–1.20
seconds (8–34 ms SPI upload), while an identical model completed in about 0.21
seconds without touching the panel. A repeated metric soak reached 20 localized
refreshes cleanly; the following update performed the configured full GC16
cleanup. Modal cards use a compact requested 768×480 damage region,
which the mirrored controller aligns to an 800×480 transfer—76.7% fewer Gray4
bytes than the first localized modal implementation. A 20 MHz experiment was
rejected after visual inspection found severe diagonal tearing; 10 MHz remains
the production default despite the faster clock completing protocol-level
refreshes without reporting an error.

Dashboard state, setup token, fallback password, and WebSocket capability are
volatile. The API is authenticated, but there is currently no mDNS, TLS,
persistent model storage, in-app OTA, or signed recovery slot. Because HTTP does
not protect the token or dashboard contents from a party able to observe or
alter the network path, keep the device on its WPA2 fallback access point or an
isolated operator-controlled network and never expose its HTTP port publicly.
See [the dashboard API](docs/DASHBOARD_API.md) for the exact authentication
workflow, schemas, image format, touch telemetry, and response behavior.

### Build without flashing

Install the Espressif Rust prerequisites described by the
[`esp-idf-template`](https://github.com/esp-rs/esp-idf-template#prerequisites).
For macOS or Linux, the essential Rust tools are:

```sh
cargo install espup ldproxy
cargo install espflash --version 4.5.0 --locked
espup install
. "$HOME/export-esp.sh"

cd firmware
cargo build --locked --release
```

The workspace pins the target to `xtensa-esp32s3-espidf` and ESP-IDF to
`v5.5.3`. A build may download and compile ESP-IDF into `firmware/.embuild/`.
Building does not access the device.

The repository intentionally defines no Cargo runner, so `cargo run` is not a
supported flashing command. The safe v1 path is the fail-closed
[`scripts/e1003_inactive_ota.py`](scripts/e1003_inactive_ota.py) installer. It
defaults to an offline dry-run and requires an explicit `--mutate` before it can
write only audited OTA application/selector regions. It also provides a
power-loss-safe `upgrade-custom` flow that selects the untouched stock slot
before replacing the Rust slot. Read the full
[firmware build guide](docs/FIRMWARE.md) and
[recovery plan](docs/RECOVERY.md) first.

### Backup and recovery plan

Replacing firmware mutates the device and can remove the stock OpenDisplay
configuration, Wi-Fi credentials, and recovery partitions. Before the first
flash, make two matching reads of the complete 32 MiB flash and keep them
outside this repository:

```sh
scripts/backup-e1003-flash.sh \
  /dev/cu.wchusbserialXXXX \
  /absolute/private/path/new-e1003-recovery \
  "$E1003_ESPFLASH"
```

The backup script is intentionally conservative and currently macOS-specific:
it accepts only WCH USB-serial device names, requires a brand-new absolute
recovery directory beneath a canonical, operator-owned private parent, makes two
fresh independent 32 MiB passes in 64 KiB chunks, compares private partial
images, and publishes the final names only after they match. It then prints
their SHA-256 hashes. A full-flash
image contains credentials and encryption keys;
store it with mode `0600` or stronger controls and never commit it.

Installation, immediate selector rollback, and emergency full-image restoration
constraints are documented separately in
[recovery and flashing safety](docs/RECOVERY.md). The installer never exposes a
full-flash, erase, bootloader, partition-table, NVS, or active-slot write path.

## OpenDisplay recovery host

The root crate ports the host behavior needed from
[`py-opendisplay`](https://github.com/OpenDisplay/py-opendisplay): LAN discovery,
TLS-PSK, BLE discovery, application authentication and AES-CCM, lossless config
handling, image fitting and dithering, firmware-compatible zlib, and direct
image upload.

Rust 1.88 or newer is required. OpenSSL development libraries must be available
on platforms that do not provide them by default.

```sh
cargo install --locked --path .
opendisplay scan
```

mDNS discovery is an unauthenticated convenience signal, not a security
decision. When `--host` is omitted, the client proceeds only if discovery
returns exactly one bounded result; with multiple devices, run `scan` and pass
an explicit `--host`. Supplying `OPENDISPLAY_KEY` or `--key` always selects
TLS-PSK even if an advertisement omits or denies TLS. Unencrypted stock-device
TCP is never inferred: it requires the explicit `--plaintext` opt-in and cannot
be combined with a key. The CLI prints the selected endpoint and security mode
to stderr before connecting.

For a stock OpenDisplay device, prefer the environment variable over `--key` so
the key is not saved in shell history:

```sh
export OPENDISPLAY_KEY='<32 hex characters>'

# TLS LAN
opendisplay info --host ODABC123.local --tls

# Authenticated BLE
opendisplay info --ble-device ODABC123
```

`ODABC123` is an intentionally synthetic documentation identifier, not a real
device name or MAC-derived suffix.

The master key is the `key` value from the device's OpenDisplay landing/toolbox
URL. The parser accepts spaces, colons, and hyphens as separators. Configuration
objects redact their raw credential-bearing bytes from `Debug` output, but an
exported config or full flash image must still be treated as a secret.

`export-config` and the grayscale migration backup create a new file atomically
with mode `0600`; they never overwrite an existing leaf. The destination parent
must already exist, contain no symlink component or `..` traversal, be owned by
the current operator, be non-group/world-writable, and have no extended ALLOW
ACL. A normal `./backup.bin` remains supported when the repository directory
meets those conditions. Create a private destination first when needed, for
example `install -d -m 700 /absolute/private/path`.

### Enable native grayscale under OpenDisplay

Stock OpenDisplay E1003 configurations can identify the grayscale-capable panel
as mono panel `3000`. The guarded migration uses authenticated BLE, refuses
non-E1003 hardware, requires a new backup path, writes that backup mode `0600`
on Unix, changes only the known E1003 profile fields and CRC, checks an exact
readback, and reboots:

```sh
opendisplay enable-e1003-grayscale \
  --ble-device ODABC123 \
  --backup ./e1003-config-before-gray.bin
```

After it returns, `opendisplay info` should report panel `3001`, color scheme
`6`, and `partial=0`.

### Upload under OpenDisplay

```sh
# Native 16-band validation image
opendisplay upload --host ODABC123.local --tls \
  --test-pattern --dither none --preview /tmp/e1003-gray16.png

# Photograph or artwork
opendisplay upload --host ODABC123.local --tls photo.jpg \
  --fit contain --rotate 0 --dither burkes
```

PNG, JPEG, WebP, BMP, TIFF, and GIF inputs are supported. Fit modes are
`contain`, `cover`, `stretch`, and `crop`; rotations are clockwise 0, 90, 180,
or 270 degrees. Alpha is composited on white. Firmware-compatible zlib with a
9-bit window is used by default, with an uncompressed fallback.

The physical OpenDisplay validation covered authenticated BLE config
read/write, lossless migration, post-reboot TLS-PSK interrogation, and upload
plus full refresh of an exact 1872×1404 16-band image.

## Development

Host checks:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets
cargo deny --locked check advisories licenses bans sources
cargo package --locked
python3 -m unittest discover -s scripts/tests -v
```

Portable firmware crates can be tested on the host without ESP-IDF or a device:

```sh
cargo +stable test --manifest-path firmware/Cargo.toml --locked \
  -p e1003-bsp -p e1003-ui -p it8951
cargo +stable clippy --manifest-path firmware/Cargo.toml --locked \
  -p e1003-bsp -p e1003-ui -p it8951 --all-targets -- -D warnings
```

Opt-in OpenDisplay hardware tests are ignored by default and take credentials
from environment variables. Firmware flashing and hardware-in-the-loop checks
are deliberately not part of ordinary CI.

### Publication and local secret hygiene

This repository remains private unless and until its owner explicitly changes
visibility in GitHub's repository settings. A local commit, pushed branch,
security policy, or README change does not publish it. Before changing
visibility, review the exact commit, `git status --ignored`, `git ls-files`, and
the outgoing diff; run a trusted secret scanner; and confirm that no generated
or device-specific artifact is tracked. See [SECURITY.md](SECURITY.md) for the
reporting channel and release boundary.

Keep station credentials in a local ignored file or inject them with a secret
manager; never put real values directly in a command that shell history will
retain. [`.env.example`](.env.example) documents the accepted names with empty
placeholders only. One local-only workflow is:

```sh
cp .env.example .env.local
chmod 600 .env.local
# Set only E1003_WIFI_SSID and E1003_WIFI_PASSWORD; leave runtime tokens empty.
set -a
. ./.env.local
set +a
cargo build --manifest-path firmware/Cargo.toml --locked --release
unset OPENDISPLAY_KEY E1003_DASHBOARD_TOKEN \
  E1003_WIFI_SSID E1003_WIFI_PASSWORD
```

`.env.local`, Cargo credentials, build directories, firmware images, flash
backups, recovery outputs, and audit directories are ignored. The ignore rules
are only a guardrail: keep production backups and credential-bearing build
artifacts outside the checkout with mode `0600` or stronger access controls.
Never commit the per-boot dashboard token. Never publish a firmware binary built
with a real station SSID or password.

## Scope

The dashboard firmware is currently an E1003-specific renderer, local editor,
station client with AP fallback, and input loop. Low-power operation,
persistent settings, sensor and battery telemetry, TLS-protected or provisioned
remote management, in-app OTA, crash rollback, and production provisioning
remain future work.

The host CLI does not expose every `py-opendisplay` feature. OTA/DFU, NFC,
sensors, buzzer control, partial-update state, and BLE PIPE selective
retransmission are outside its current high-level API.

## License and attribution

Project code is currently declared MIT, with the local `it8951` crate declared
MIT OR Apache-2.0. Hardware and protocol behavior was informed by upstream
projects under their respective licenses. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
before redistributing source or firmware binaries.

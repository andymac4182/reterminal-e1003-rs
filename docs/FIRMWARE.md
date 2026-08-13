# E1003 custom firmware

## Status and safety boundary

`firmware/` is replacement firmware for one hardware target: the Seeed Studio
reTerminal E1003 with ESP32-S3R8, 8 MiB OPI PSRAM, 32 MiB flash, GT911 touch,
and the 1872×1404 ED103TC2/IT8951 display assembly.

Treat the firmware as experimental until the complete hardware checklist below
has passed and a stock-firmware restore has been rehearsed. Building and testing
do not mutate hardware. Explicit flashing, erasing, and restoring do. No Cargo
runner is configured in this repository.

Before any write, follow [RECOVERY.md](RECOVERY.md) and preserve two matching
full-flash images. The inactive-OTA-slot installer is dry-run by default and
fails closed unless the backup layout, OTA selectors, application image, live
security eFuses, and pinned Espressif tools all validate. Do not use this image
on another E1003 without a fresh pair of device-specific backups and confirmation
of its flash/PSRAM configuration and board revision.

## Architecture

| Path | Responsibility | Hardware-independent |
| --- | --- | --- |
| `crates/e1003-bsp` | Pin constants and native touch-coordinate clamping | Yes |
| `crates/it8951` | IT8951 command transport and 4bpp GC16 refresh | Yes, through the `It8951Io` trait |
| `crates/e1003-ui` | Packed Gray4 framebuffer, JSON model, renderer, touch zones | Yes |
| `src/hardware.rs` | ESP-IDF SPI/GPIO implementation of `It8951Io` | No |
| `src/touch.rs` | GT911 deterministic address selection, edge polling, scaling, recovery, and telemetry | No |
| `src/network.rs` | WPA2/WPA3 station client, AP fallback, HTTP editor, and JSON API | No |
| `src/main.rs` | Safe pin states, initialization, redraw loop, buttons, and logs | No |

The native framebuffer is 1,314,144 bytes in PSRAM. Each byte holds two pixels,
with the left/even pixel in the high nibble. The UI draws in ordinary display
coordinates; the IT8951 transport reverses each row and swaps its nibbles for
the panel's mirrored mounting.

The driver validates that the controller reports exactly 1872×1404 and a
non-zero image-buffer address. Ready waits and refresh waits are bounded. It
reads and logs VCOM but does not overwrite it. The temperature input is
currently fixed at 25 °C rather than sourced from a sensor, so waveform quality
outside ordinary indoor conditions has not yet been characterized.

## Current boot flow

1. Link ESP-IDF patches and initialize serial logging at 115200 baud.
2. Put the LED and switched microphone, SD, battery-divider, buzzer, and header
   rails into known inactive states.
3. Join the configured station network or start the fallback AP while both
   display rails remain off, then render the actual reachable address and a
   fresh per-boot setup token. In fallback mode that token is also the WPA2
   password.
4. Configure the front buttons, I2C/GT911, and SPI/IT8951 interfaces; power and
   reset the display controller, validate its geometry, read VCOM,
   render the default dashboard, perform one GC16 refresh, and enter standby.
5. Detect the GT911 at `0x14` or `0x5d`, then process web revisions, front
   buttons, tabs, and content touch zones. After every completed refresh, validate
   and resume touch with a reset/address scan as fallback.

This is not yet a low-power firmware. The access point and polling loop remain
active, and no deep-sleep/wake policy is implemented.

## Toolchain and build

The application uses the `std` ESP-IDF ecosystem because the dashboard needs
Wi-Fi and an HTTP server. The checked-in configuration selects:

- Rust edition 2024 and MSRV 1.88 for portable crates;
- Espressif's `esp` Rust toolchain for Xtensa;
- target `xtensa-esp32s3-espidf`;
- ESP-IDF `v5.5.3`;
- `esp-idf-svc 0.52.1` and `embedded-svc 0.29`;
- 32 MiB DIO flash and 8 MiB OPI PSRAM settings.

The DIO application header and runtime setting match the existing device image
and preserved bootloader. Do not rewrite the bootloader or partition table to
change flash mode. The OpenDisplay bootloader header advertises only 16 MiB;
`CONFIG_SPI_FLASH_SIZE_OVERRIDE` deliberately makes the application use its
independently validated 32 MiB image-header value, after which startup still
probes and requires the physical 32 MiB chip.

Install the platform prerequisites from the official
[`esp-idf-template` prerequisites](https://github.com/esp-rs/esp-idf-template#prerequisites),
then:

```sh
cargo install espup ldproxy
cargo install espflash --version 4.5.0 --locked
espup install
. "$HOME/export-esp.sh"

cd firmware
cargo build --locked --release
```

To build station credentials into a local image, provide both variables only
to the firmware build process. Keep the values out of shell history and source
them from an ignored, owner-readable local file or a secret manager. From the
repository root, one local-only workflow is:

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

The values are read with Rust's `option_env!`, so changing either variable
causes a rebuild and embeds the credential in the resulting ELF/application
image. `.env.local` is ignored, but ignore rules are not a secret store: neither
the file nor any credential-bearing build output belongs in source control or a
public release. The firmware never logs the station password and does not
persist it into the preserved OpenDisplay NVS partition. A missing, incomplete,
or unsuccessful station configuration falls back to the random-password device
access point.

The dashboard setup token is not a build variable. It is generated from the ESP
random source at every boot while ESP-IDF's non-RF hardware entropy source is
explicitly enabled, then the source is disabled before Wi-Fi or peripheral
initialization continues. The token is shown on the physical display and
rotated by a reboot. Do not add it to `.env.local`, source, build logs, or
release metadata.

The IT8951 is identified at 1 MHz, then uses the hardware-qualified 10 MHz run
clock after its device information has been validated. The exact target unit
showed severe diagonal image tearing at 20 MHz even though that clock is used
by another E1003 driver, so 20 MHz is deliberately not the default here.
Select 10 MHz explicitly when reproducing the qualified build:

```sh
E1003_IT8951_RUN_HZ=10000000 cargo build --locked --release
```

For fault isolation, the original conservative 4 MHz clock remains available:

```sh
E1003_IT8951_RUN_HZ=4000000 cargo build --locked --release
```

Decimal values from 4 MHz through the controller's 24 MHz limit are accepted.
The `IT8951_SPI_CONFIG` boot record reports the probe and run frequencies, the
named clock profile, whether the value is the default or a build override, and
the rejected experimental and conservative clocks. Values up to the
controller's 24 MHz electrical limit remain accepted for controlled diagnostic
builds, but must not be deployed without full controller-RAM readback and
optical qualification.

The display path batches complete mirrored Gray4 rows into word-aligned writes
no larger than the configured 4096-byte SPI DMA ceiling. Image payload uses
ESP-IDF interrupt-queued DMA, which blocks the display task while each transfer
runs and lets the watched FreeRTOS idle tasks execute. Short commands and reads
remain polling transactions. This removes the former explicit 1 ms delays that
rounded up to a full 10 ms scheduler tick every 64 rows at the configured
100 Hz tick rate. The buffer remains 4096 bytes because that is the configured
DMA transaction ceiling and a larger stack buffer is unsafe within the 16 KiB
main-task stack.
The hardware-independent driver retains its periodic watchdog-delay fallback
for adapters that do not declare a scheduler-cooperative bulk transport.

The application keeps separate displayed and staging Gray4 framebuffers in
PSRAM. Every accepted model or raw-frame update is rendered into staging, then
compared nibble-by-nibble with the last successfully displayed pixels. The
exact changed-pixel bounds are sent as a controller-aligned GC16 region; a
byte-identical update skips the panel entirely. A newer HTTP revision that
arrives during rendering supersedes the stale render before display I/O starts.
The main task yields one 100 Hz scheduler tick after preparing a remote frame,
giving the HTTP task a deterministic opportunity to publish that newer
revision; local touch and button interactions do not pay this settling cost.
Startup and a periodic cleanup after 20 localized updates still refresh the
whole panel. All display paths use legacy IT8951 `DPY_AREA` and GC16, so these
optimizations do not reduce grayscale fidelity. `GET /api/status` exposes
render, upload, waveform, standby, touch-resume, total, region, no-op, and
coalescing measurements for hardware qualification.

The first build can take a while because `esp-idf-sys` prepares ESP-IDF in
`.embuild/`. `ESP_IDF_VERSION=v5.5.3` is set in `.cargo/config.toml`. If an
external `IDF_PATH` is set, `esp-idf-sys` may use that checkout instead; unset
it when reproducing the repository configuration.

The `esp` channel installed by `espup` is not locked to an immutable compiler
artifact by this repository. Keep the exact `espup`, Rust, Clang, `espflash`,
and host-tool versions with any release artifact intended for repeatable builds.

The `esp-idf-svc` API tracks a matching `esp-idf-hal`, `esp-idf-sys`,
`embedded-svc`, and ESP-IDF generation. Examples written for older releases can
have different Wi-Fi configuration, peripheral lifetime, HTTP handler, or HAL
constructor APIs. Use `firmware/Cargo.lock` and update that stack as one tested
unit rather than upgrading one crate in isolation.

The ELF is not a directly installable OTA-slot payload. Generate a raw,
application-only ESP32-S3 image with the exact ESP-IDF Python environment and
`esptool elf2image`; do not use a merged image containing a bootloader or
partition table. [RECOVERY.md](RECOVERY.md) gives the checked DIO/32 MiB command
and the required offline installer dry-run.

### Host-only tests

The board support, UI, and IT8951 crates can be tested without ESP-IDF or a
connected device. Explicitly select an installed upstream Rust toolchain and a
host target when the firmware's default Xtensa target would otherwise apply:

```sh
cargo +stable test --manifest-path firmware/Cargo.toml --locked \
  -p e1003-bsp -p e1003-ui -p it8951

cargo +stable clippy --manifest-path firmware/Cargo.toml --locked \
  -p e1003-bsp -p e1003-ui -p it8951 --all-targets -- -D warnings
```

## Dashboard interface

The firmware serves a same-origin editor at the station-mode DHCP address, or
at `http://192.168.71.1/` when using its fallback access point. Its API accepts
both a bounded dashboard JSON model and an exact 1,314,144-byte native Gray4
frame, and reports read-only touch telemetry. The station DHCP request uses
hostname `e1003-dashboard`, but the firmware does not yet advertise mDNS; use
the numeric `STATION_READY` address from its boot log when `.local` resolution
is unavailable.

The HTML editor itself is public, then prompts for the per-boot setup token and
keeps it only in browser `sessionStorage`. Every fixed HTTP `/api` endpoint
requires `Authorization: Bearer <setup-token>`. CLI dashboard commands accept
`--token` or `E1003_DASHBOARD_TOKEN`; prefer temporary environment injection so
the token does not enter shell history. HTTP remains plaintext, so use the
fallback WPA2 access point or an isolated operator-controlled network and never
forward the device's port 80. See [DASHBOARD_API.md](DASHBOARD_API.md) for the
exact authentication workflow, schemas, limits, security properties, and
example requests.

## Hardware validation checklist

Record the firmware Git commit, ELF SHA-256, tool versions, serial log, and
backup SHA-256 while completing this checklist:

- [ ] Two independently assembled 32 MiB stock images compare byte-for-byte.
- [x] ESP32-S3, flash size, and PSRAM size in the boot log match the E1003.
- [x] The framebuffer log reports 1,314,144 bytes and external PSRAM.
- [x] `IT8951_READY` reports 1872×1404 and a non-zero image-buffer address.
- [x] VCOM readback succeeds and no VCOM write occurs.
- [x] A diagnostic build renders a 16-band page from black through white in order.
- [x] Repeated refreshes finish within the driver's 30-second deadline.
- [x] A 10 MHz 10-cycle full-screen style soak plus eight localized modal
      operations completed without a driver, watchdog, Wi-Fi, or touch-recovery
      error; full panel time was 2.08–2.10 seconds and one measured 1600×1032
      modal update was 1.58 seconds (1.78 seconds end to end).
- [x] The modal was subsequently compacted to a requested 768×480 damage region
      (800×480 after mirrored controller alignment), reducing its Gray4 payload
      from 825,600 to 192,000 bytes while retaining GC16 and the same touch
      semantics. Automated pixel-diff containment passed; physical timing is
      pending a fresh card tap on the compact build.
- [x] A 20 MHz candidate completed 29 protocol-level refreshes, but visual
      inspection found severe diagonal tearing and mixed-frame corruption.
      The candidate was rejected and 10 MHz remains the production default.
- [x] `GT911_READY` appears and on-screen tab touches trigger completed refreshes.
- [ ] The three front buttons select Overview, Detail, and Settings.
- [x] `STATION_READY` reports the expected SSID and a usable DHCP address.
- [x] Missing station credentials fall back to the random AP password and
      `http://192.168.71.1/` loads.
- [ ] A missing or incorrect setup token receives 401 on every fixed HTTP
      `/api` route, while the token shown for that boot authorizes a valid
      update.
- [ ] A disallowed Host or browser Origin receives 403 without changing state.
- [ ] A valid authenticated API update returns 202 and causes exactly one
      completed refresh.
- [x] Invalid/over-limit JSON does not change the displayed model.
- [x] All eight style presets, a custom-widget layout, a native test frame, and
      an ordinary PNG upload complete on the physical panel.
- [ ] Cold boot, reset, USB power removal, and battery power have been exercised.
- [ ] The verified stock image can be restored and OpenDisplay boots again.

Until that checklist passes, do not publish a firmware binary as production or
claim OTA, rollback, low-power, battery-life, or unattended remote-operation
support.

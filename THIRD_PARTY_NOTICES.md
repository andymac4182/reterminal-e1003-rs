# Third-party notices and source references

This file records upstream projects whose code, APIs, tests, documentation, or
hardware behavior informed this repository. `Cargo.lock` and
`firmware/Cargo.lock` are the authoritative resolved Rust dependency lists.

## py-opendisplay

The root host client ports protocol behavior and test vectors from
[`OpenDisplay/py-opendisplay`](https://github.com/OpenDisplay/py-opendisplay).

- License: MIT
- Copyright: OpenDisplay.org 2025

The OpenDisplay MIT notice must be retained with substantial portions derived
from that project. The MIT license text is also reproduced in this repository's
[`LICENSE`](LICENSE).

## epaper-dithering-core

Host-side image quantization uses
[`epaper-dithering-core`](https://crates.io/crates/epaper-dithering-core).

- License: MIT
- Copyright: OpenDisplay.org 2026

## FastEPD

The custom IT8951 implementation and E1003 controller bring-up were informed by
the public IT8951 protocol constants and behavior in
[`bitbank2/FastEPD`](https://github.com/bitbank2/FastEPD).

- License: Apache License 2.0
- Copyright: 2024 BitBank Software, Inc.

FastEPD is not linked into the Rust firmware. Preserve its copyright, patent,
and attribution terms if copying or redistributing FastEPD source. The upstream
license is reproduced at
[`docs/licenses/FastEPD-APACHE-2.0.txt`](docs/licenses/FastEPD-APACHE-2.0.txt).

## OpenDisplay Firmware

OpenDisplay firmware behavior was consulted to validate E1003 configuration,
frame packing, controller sequencing, and recovery interoperability.

- Source: [`OpenDisplay/Firmware`](https://github.com/OpenDisplay/Firmware)
- License: GNU General Public License version 3

The OpenDisplay firmware source is not vendored or linked into this repository.
GPL-covered source must remain under its upstream terms; do not copy it into an
MIT-only component without completing a license review and complying with the
GPL.

## Seeed Studio reTerminal E1003 material

Hardware identity, specifications, pin assignments, and controller facts were
cross-checked against Seeed Studio's public documentation and examples,
including:

- [Getting Started with reTerminal E1003](https://wiki.seeedstudio.com/getting_started_with_reterminal_e1003/)
- [Arduino E1003 and 16-gray examples](https://github.com/Seeed-Studio/wiki-documents/blob/docusaurus-version/sites/en/docs/Sensor/ePaper_Displays/reTerminal_E10xx/cookbooks/arduino.md)
- [Seeed flashing guidance](https://wiki.seeedstudio.com/epaper_work_with_platformio/)

Seeed Studio, reTerminal, ED103TC2, IT8951, GT911, ESP32, and other product
names remain trademarks of their respective owners. This project is not an
official Seeed Studio or OpenDisplay release.

## Direct firmware dependencies

The firmware directly uses the following third-party Rust projects, resolved at
the versions in `firmware/Cargo.lock`:

- `esp-idf-svc`, `embedded-svc`, and their ESP-IDF bindings — MIT OR Apache-2.0;
- `embedded-graphics` — MIT OR Apache-2.0;
- `gt911` — Apache-2.0;
- `serde` and `serde_json` — MIT OR Apache-2.0;
- `anyhow`, `thiserror`, and `log` — permissive MIT/Apache-family licenses.

Building firmware also downloads ESP-IDF and its components. ESP-IDF is
primarily Apache-2.0, but individual bundled components can carry their own
notices. Before distributing a firmware binary, preserve the exact build's
ESP-IDF component license inventory and all required notices.

## Recovery installer tooling

The inactive-OTA installer invokes, but does not vendor or link, `espflash` and
Espressif's `esptool`/`espefuse`. Its generated OTA selector logic is
cross-checked against ESP-IDF `otatool.py`, bootloader, and partition helper
sources. The audited versions are espflash 4.5.0, esptool 4.12.0, and ESP-IDF
5.5.3.

- `espflash`: MIT OR Apache-2.0
- `esptool` and `espefuse`: GPL-2.0-or-later
- ESP-IDF OTA and partition-table helpers: Apache-2.0

Those external tools remain under their upstream licenses. Their exact version
and selected helper hashes are verified before the installer permits mutation.

## Dependency policy

CI uses `cargo-deny` for Rust advisory, license, source, and dependency-policy
checks. Passing that automated policy is not a substitute for reviewing source
provenance or the licenses of ESP-IDF/C components included in a firmware
binary.

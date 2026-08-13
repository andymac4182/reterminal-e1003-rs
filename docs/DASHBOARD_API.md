# Dashboard editor and API

## Network boundary

When both `E1003_WIFI_SSID` and `E1003_WIFI_PASSWORD` were supplied to the
firmware build, the device joins that WPA2/WPA3-Personal network and serves HTTP
at its DHCP address. The boot log reports the address in a redacted marker such
as:

```text
STATION_READY ssid=example ip=192.0.2.42 hostname=e1003-dashboard url=http://192.0.2.42/
```

At every boot the firmware generates a 12-character setup token from the ESP
random source inside an explicit ESP-IDF hardware-entropy window, before Wi-Fi
initialization, and shows it on the e-paper dashboard beside the reachable
address. If station credentials were not built in, are incomplete, or
association/DHCP fails, the firmware creates a WPA2-Personal fallback access
point named `E1003-Dashboard` and uses that same token as its password. The
fallback HTTP address is:

```text
http://192.168.71.1/
```

The DHCP hostname is `e1003-dashboard`, but there is no mDNS advertisement or
TLS. The root editor page is public; every fixed HTTP `/api` route requires the
setup token as a bearer credential:

```http
Authorization: Bearer SETUP_TOKEN_SHOWN_ON_DEVICE
```

Dashboard Studio prompts once per browser-tab session, holds the token only in
`sessionStorage`, attaches it to authenticated fetches, and discards it when
the tab session ends. The token is never a build-time setting. Reboot the device
to rotate the token and WebSocket capability if either may have been exposed.

The firmware also validates the HTTP `Host` header. It accepts the device's
current numeric IP address or `e1003-dashboard`, with an optional `:80`. When a
browser sends `Origin`, it must exactly equal `http://` plus that allowed Host;
non-browser clients may omit Origin. A missing or incorrect bearer credential
returns 401 with `WWW-Authenticate: Bearer realm="e1003-dashboard"`; a
disallowed Host or Origin returns 403. These checks reduce unauthorized and
cross-site requests but do not make plaintext traffic confidential. Use the
device's WPA2 fallback access point or an isolated operator-controlled network,
and never expose port 80 through a router, public address, guest network, or
reverse proxy.

GET requests must not declare a body, content encoding, or transfer encoding;
such a request receives 400. Application-level authentication, Host/Origin,
body-contract, allocation, parse, and receive-deadline rejections include
`Connection: close`, fail the session receive path, and shut down its read half.
This prevents ESP-IDF's successful-handler cleanup from waiting to drain an
attacker-controlled unread `Content-Length` after the response has been sent.

Request headers are capped at 1,024 bytes and URIs at 96 bytes. A separate
admission watchdog inventories newly accepted sockets every 25 ms and shuts
down any connection that has not completed header parsing within three seconds.
This absolute limit covers byte-drip clients and clients that connect without
sending a first byte, even though ESP-IDF's HTTP task otherwise waits in its
pre-dispatch parser. Every non-WebSocket response is one-request-only and closes
the receive path, so a second keep-alive request cannot bypass admission. Its
response writes also share one absolute five-second deadline; intermittent
client reads do not extend that budget. Model and frame body reads use the same
absolute 15- and 90-second budgets at the native socket boundary, so a final
receive cannot overrun the advertised deadline. Session-close cleanup removes all
descriptor-keyed admission and deadline state before the descriptor can be
reused. The operator-network restriction above remains required because this is
still a small plaintext embedded server, not an Internet-facing reverse proxy.

The included Dashboard Studio edits the current JSON model, applies any of the
eight built-in styles, converts ordinary browser-supported images into native
Gray4 frames, previews them locally, and reports display and touch telemetry.

## Model schema

The API accepts one complete `DashboardModel`:

```json
{
  "title": "Workshop",
  "subtitle": "Local E1003 dashboard",
  "metrics": [
    {
      "label": "TEMPERATURE",
      "value": "23.4 C",
      "detail": "Updated locally",
      "tone": 13,
      "modal": {
        "title": "Workshop temperature",
        "body": "Comfort is inside the preferred operating range.",
        "detail": "24 hour range: 21.8-24.1 C",
        "dismiss_label": "Close details",
        "tone": 13
      }
    },
    {
      "label": "POWER",
      "value": "USB",
      "detail": "Battery telemetry not implemented",
      "tone": 10
    }
  ],
  "page": "overview",
  "status": "Tap a tab or use the front buttons"
}
```

Fields:

| Field | Required | Meaning |
| --- | --- | --- |
| `title` | Yes | Main heading |
| `subtitle` | No | Secondary heading; defaults to an empty string |
| `metrics` | No | Metric cards; defaults to an empty array |
| `page` | No | `overview`, `detail`, or `settings`; defaults to `overview` |
| `status` | No | Bottom status text; defaults to an empty string |
| `style` | No | Preset, layout, density, Gray4 overrides, or bounded custom widgets; omitted models keep the classic layout |
| `metrics[].label` | Yes | Card label |
| `metrics[].value` | Yes | Primary value |
| `metrics[].detail` | No | Card detail; defaults to an empty string |
| `metrics[].tone` | No | Gray fill from 0 (black) through 15 (white); values above 15 are clamped when rendered; defaults to 13 |
| `metrics[].modal` | No | Bounded detail overlay shown when that metric is touched; omitted metrics still open a detail overlay derived from their label, value, and detail |

The classic Overview renders at most four metrics; styled layouts may render up
to eight. Dashboard chrome and metric text use fixed layouts, while modal body
and detail text is bounded and wrapped. To bound render work, the firmware
accepts at most 8 metrics and limits UTF-8 byte lengths to:
title 64, subtitle 128, status 192, metric label 48, metric value 64, and metric
detail 128.

### Interactive details and navigation

Every ordinary metric panel is interactive. Touching it opens a modal overlay;
when no `modal` object is supplied, the overlay derives its content from the
metric's existing `label`, `value`, `detail`, and `tone`. An explicit modal can
provide richer bounded copy:

```json
{
  "modal": {
    "title": "Availability SLO",
    "body": "All regions are inside the monthly reliability objective.",
    "detail": "Error budget remaining: 86%",
    "dismiss_label": "Back to overview",
    "tone": 14
  }
}
```

Every modal field is optional. Empty fields inherit useful content from the
metric or widget. Limits are 64 UTF-8 bytes for `title`, 256 for `body`, 128 for
`detail`, and 32 for `dismiss_label`; `tone` must be an integer from 0 through
15. Modal state is runtime-only: it is neither accepted from nor returned in
dashboard JSON.

Custom widgets accept the same optional `modal` object. Their existing
`action` field remains backwards compatible and accepts `overview`, `detail`,
or `settings`. If a widget supplies both, `action` wins and navigates instead
of opening the modal. A metric widget with neither opens the referenced
metric's explicit or derived modal.

Touching the modal close control or backdrop dismisses it. The bottom tabs stay
available above an open modal: touching any tab closes the overlay and selects
that page, including touching the already-active tab. The three front buttons
likewise select their page and close an open modal.

### Styles and composed layouts

`style.preset` accepts `classic`, `executive`, `industrial`, `newspaper`,
`terminal`, `minimal`, `blueprint`, or `accessibility`. The optional
`metric_layout` accepts `auto`, `cards`, `rows`, `featured`, `columns`, or
`custom`. A custom layout can contain at most 16 bounded `text`, `metric`,
`card`, `rule`, or `image_placeholder` widgets. Widgets may open bounded modal
detail or navigate to Overview, Detail, or Settings when touched.

Complete API-ready JSON examples, the field limits, and commands for generating
full-resolution previews and a contact sheet are in the
[style gallery](../firmware/crates/e1003-ui/STYLE_PRESETS.md). Use
`PUT /api/frame` when a design cannot be expressed by the bounded semantic
schema.

## Endpoints

### `GET /`

Returns the embedded HTML/JavaScript editor without authentication. The editor
cannot read or mutate dashboard state until the operator enters the setup token.
The response is no-store/nosniff and denies framing with both CSP
`frame-ancestors 'none'` and `X-Frame-Options: DENY`.

All remaining endpoints are under `/api` and require the bearer header. The
examples below assume `E1003_DASHBOARD_TOKEN` was populated by a secret prompt
or password manager rather than typed literally into shell history. The four
Rust dashboard commands accept `--token TOKEN` and automatically read the safer
`E1003_DASHBOARD_TOKEN` alternative.

### Live WebSocket protocol

Dashboard Studio normally uses a versioned WebSocket for immediate interaction
events and small data changes. It reconnects with exponential backoff after a
Wi-Fi interruption or device restart, then resubscribes. The ordinary HTTP
endpoints remain the compatibility and full-frame fallback.

Before every connection or reconnect, authenticate and fetch a fresh
capability:

```http
GET /api/ws-token HTTP/1.1
Host: DEVICE_IP
Authorization: Bearer SETUP_TOKEN_SHOWN_ON_DEVICE
```

The no-store JSON response is:

```json
{"v":1,"path":"/api/ws/23456789ABCD","protocol":"e1003-dashboard.v1"}
```

The path suffix is a cryptorandom per-boot 12-character value. Connect only to
the returned relative path and request the exact `e1003-dashboard.v1`
subprotocol. Never log or persist the returned path. The browser WebSocket API
cannot add an arbitrary Authorization header to its upgrade, so successful
authenticated capability retrieval delegates access to that unpredictable
path for the remainder of the boot. An unrelated browser origin cannot read the
authenticated token response, and firmware Origin validation provides a second
cross-site check. Native clients follow the same capability bootstrap and also
attach the bearer token to the WebSocket upgrade. Neither mechanism makes
plaintext traffic confidential.

Application messages are UTF-8 JSON text, limited to 20,480 bytes including
the envelope. Binary application messages are rejected. Every message contains
`v: 1` and a `type`. ESP-IDF handles RFC 6455 ping, pong, and close control
frames at the transport layer. Each complete incoming frame, from the first
header byte through the masked payload, has one absolute five-second receive
deadline; byte-drip progress cannot reset it. Expired sessions are shut down
directly with a generation check, so cleanup is not queued behind a blocked
HTTP server receive and cannot affect a replacement descriptor.

After connecting, subscribe to any combination of the six event classes. The
status cadence is bounded to 250-60,000 ms:

```json
{
  "v": 1,
  "type": "subscribe",
  "events": ["touch", "button", "page", "modal", "render", "status"],
  "status_interval_ms": 1000
}
```

The server first sends `hello` with a monotonic connection event sequence and
the complete status object. Subsequent outbound messages include:

```json
{"v":1,"type":"touch","seq":2,"phase":"down","x":1272,"y":339}
{"v":1,"type":"button","seq":3,"index":1,"pressed":true}
{"v":1,"type":"page","seq":4,"page":"detail","previous_page":"overview","source":"touch"}
{"v":1,"type":"modal","seq":5,"open":true,"source":"touch","metric_index":0}
{"v":1,"type":"render","seq":6,"phase":"completed","revision":12,"status":{}}
{"v":1,"type":"status","seq":7,"status":{}}
```

`source` is `touch`, `button`, `websocket`, or `model`. Render phase is
`accepted`, `started`, `completed`, `failed`, `coalesced`, or `no_op`. Real
render/status events contain the same complete status object documented under
`GET /api/status`; the empty objects above only keep the examples compact.
Sequence values order events within one connection and restart after reconnect;
revision remains the authoritative display ordering key.

Two bounded writes are supported. A full model replacement carries the same
model and 16 KiB limit as the HTTP PUT:

```json
{"v":1,"type":"replace_model","request_id":"layout_42","model":{"title":"Workshop","metrics":[]}}
```

A targeted metric patch changes only supplied fields and avoids retransmitting
the layout. `index` is 0-7, tone is 0-15, and normal metric string limits apply:

```json
{"v":1,"type":"update_metric","request_id":"temperature_43","index":0,"patch":{"value":"23.5 C","detail":"Updated now"}}
```

Request IDs are 1-64 ASCII letters, digits, underscores, or hyphens. Successful
writes return `{"v":1,"type":"ack","request_id":"temperature_43","revision":13}`.
Rejected writes return `error` with the request ID when available plus bounded
`code` and `message` fields. Acceptance still precedes the e-paper update; wait
for the matching completed/no-op render event or a status whose
`rendered_revision` reached the acknowledged revision.

The Rust CLI can print the typed event stream as newline-delimited JSON and
will refetch the capability and resubscribe after disconnects. These examples
read the setup token from `E1003_DASHBOARD_TOKEN`:

```sh
cargo run --release -- dashboard-watch --host DEVICE_IP
```

Patch a live metric without replacing the model:

```sh
cargo run --release -- dashboard-metric \
  --host DEVICE_IP --index 0 --value '23.5 C' --wait
```

Library users can start with
[`examples/dashboard_live.rs`](../examples/dashboard_live.rs), which performs a
typed metric update and then consumes the event stream.

### `GET /api/dashboard`

Returns the current in-memory model as `application/json`.

```sh
curl --fail \
  -H "Authorization: Bearer ${E1003_DASHBOARD_TOKEN}" \
  http://DEVICE_IP/api/dashboard
```

### `PUT /api/dashboard`

Replaces the complete model. A non-zero `Content-Length` is required and the
encoded body must be no larger than 16,384 bytes.

```sh
curl --fail-with-body \
  -X PUT \
  -H "Authorization: Bearer ${E1003_DASHBOARD_TOKEN}" \
  -H 'content-type: application/json' \
  --data-binary @dashboard.json \
  http://DEVICE_IP/api/dashboard
```

Responses:

| Status | Body | Meaning |
| --- | --- | --- |
| 202 | `{"queued":true,"revision":N}` | Model accepted as revision N; a display refresh is queued |
| 401 | Plain text plus a Bearer challenge | Setup token is missing or incorrect |
| 403 | Plain text | Host or browser Origin is not allowed |
| 400 | Plain-text serde error | JSON or schema is invalid |
| 408 | Plain text | The bounded body-receive deadline expired or a socket receive failed |
| 413 | `dashboard JSON must be 1-16384 bytes` | Missing/zero or oversized `Content-Length` |
| 415 | Plain text | Content or transfer encoding was supplied |
| 422 | Plain-text validation error | A field or the metric list exceeds its render limit |
| 503 | Plain text | No memory was available for the bounded receive buffer |

A 202 response does not mean the slow e-paper refresh has completed. The
WebSocket render stream or `GET /api/status` can confirm the returned revision.
A later accepted update can supersede an earlier in-memory model; clients that
need every visible intermediate state should wait for completion before the
next write.

### `PUT /api/frame`

Queues one complete display-native image. This is the unrestricted layout path:
render any typography, chart, icon, bitmap, or dashboard arrangement into an
1872 x 1404 canvas and upload it as packed 4-bit grayscale. The body contract is
exactly:

- 1,314,144 bytes, with a required `Content-Length`;
- media type `application/vnd.e1003.gray4`;
- row-major, 936 bytes per row;
- left/even pixel in the high nibble and right/odd pixel in the low nibble; and
- nibble value 0 for black through 15 for white.

The endpoint rejects transfer/content encoding and does not accept partial,
scaled, compressed, or multipart bodies. It receives into a bounded buffer and
publishes the frame only after every byte arrives. An interrupted or invalid
upload therefore cannot replace the queued display state.

The Rust CLI converts ordinary PNG, JPEG, WebP, BMP, TIFF, or GIF input using
the same fitting and dithering pipeline as the OpenDisplay client:

```sh
cargo run --release -- dashboard-upload \
  --host DEVICE_IP \
  --fit contain \
  --dither burkes \
  --preview /tmp/dashboard-preview.png \
  ./dashboard.png
```

Use `--fit cover`, `--fit stretch`, or `--fit crop` for other canvas mapping,
and `--rotate 90`, `180`, or `270` when the source orientation requires it. A
native grayscale validation frame is also available:

```sh
cargo run --release -- dashboard-upload --host DEVICE_IP --test-pattern
```

Add `--wait` to either command when the script must not return until
`GET /api/status` confirms that the accepted revision completed its panel
refresh:

```sh
cargo run --release -- dashboard-upload \
  --host DEVICE_IP --wait ./dashboard.png
```

Dashboard model files also have a first-class bounded CLI path. The CLI passes
the complete document through and leaves schema validation authoritative on the
device:

```sh
cargo run --release -- dashboard-layout \
  --host DEVICE_IP --wait ./dashboard.json
```

For an already packed native frame, `curl` can send the exact bytes directly:

```sh
curl --fail-with-body \
  -X PUT \
  -H "Authorization: Bearer ${E1003_DASHBOARD_TOKEN}" \
  -H 'content-type: application/vnd.e1003.gray4' \
  -H 'content-length: 1314144' \
  --data-binary @dashboard.gray4 \
  http://DEVICE_IP/api/frame
```

Responses:

| Status | Meaning |
| --- | --- |
| 202 | Complete frame accepted with a revision and a GC16 refresh queued |
| 401 | Setup token is missing or incorrect; response includes a Bearer challenge |
| 403 | Host or browser Origin is not allowed |
| 400 | Request body ended before the declared exact length |
| 408 | The bounded frame-receive deadline expired or a socket receive failed |
| 413 | Missing or non-exact `Content-Length` |
| 415 | Wrong media type or unsupported encoding |
| 503 | No memory was available for the bounded receive buffer |

Model and frame writes share one latest-write-wins queue. A later dashboard
model PUT replaces an unrendered raw frame; a later raw frame replaces an
unrendered model update. While a raw frame is visible its old model touch zones
are disabled. A later model update or front-button action returns to the model
renderer.

### `GET /api/touch`

Returns read-only GT911 acceptance telemetry as JSON. This separates a real
touch event from the several-second e-paper refresh that follows it:

```json
{
  "enabled": true,
  "address": 93,
  "max_x": 1872,
  "max_y": 1404,
  "event_count": 1,
  "last_x": 1272,
  "last_y": 339,
  "last_phase": "down",
  "last_error": null,
  "recovery_count": 0
}
```

`address` is the numeric I2C address (`93` is `0x5d`), maxima are raw
controller coordinates, and the last coordinates are transformed display
coordinates. The counter records accepted Down, Move, and Up edges. A Down that
starts an immediate panel refresh is authoritative even if the controller
is reset before a later Up edge can be observed. The response uses
`Cache-Control: no-store`.

After each completed panel refresh, input remains briefly disarmed until the touch
surface has been continuously idle for about 100 ms. Lift fully before the next
tap. This prevents touches made during the several-second refresh from falling
through onto controls on the newly rendered screen. `enabled` reports controller
health; it does not expose this short rearm interval.

`recovery_count` advances only when touch is reinitialized after startup: either
the fast post-refresh resume failed and required a reset/address scan, or the
polling error recovery loop restored a disabled controller. Routine fast
post-refresh resumes do not increment it.

### `GET /api/status`

Returns the authoritative queue and render state, plus the same nested touch
telemetry. A representative response while revision 12 is refreshing is:

```json
{
  "accepted_revision": 12,
  "rendered_revision": 11,
  "mode": "frame",
  "page": "overview",
  "modal_open": false,
  "refresh_in_progress": true,
  "refresh_count": 4,
  "last_refresh_ms": 2100,
  "last_render_ms": 136,
  "last_upload_ms": 1330,
  "last_waveform_ms": 719,
  "last_standby_ms": 0,
  "last_touch_resume_ms": 6,
  "last_total_ms": 2242,
  "last_region": {"x": 0, "y": 0, "width": 1872, "height": 1404, "full": true},
  "full_refresh_count": 2,
  "partial_refresh_count": 2,
  "no_op_count": 1,
  "coalesced_count": 0,
  "ws_dropped_event_count": 0,
  "last_error": null,
  "touch": {
    "enabled": true,
    "address": 93,
    "max_x": 1872,
    "max_y": 1404,
    "event_count": 1,
    "last_x": 1272,
    "last_y": 339,
    "last_phase": "down",
    "last_error": null,
    "recovery_count": 0
  }
}
```

`accepted_revision` advances only after a complete, valid PUT has been queued.
`rendered_revision` advances after the display driver reports a completed
refresh, or after exact comparison proves that a byte-identical revision needs
no panel refresh. `page` is `overview`, `detail`, or `settings`, and `modal_open` reports
transient interaction state without exposing modal content. Together they let
an acceptance client distinguish card-open, modal-dismiss, and tab-navigation
events without interpreting panel pixels. This distinction is what the CLI's
`--wait` option polls. The response uses `Cache-Control: no-store`.

The timing fields describe the most recent completed update.
`last_refresh_ms` covers the IT8951 operation plus standby; `last_total_ms`
additionally covers Rust rendering and GT911 resume. `last_region` is the
actual aligned logical area sent to the controller. The firmware renders into a
staging framebuffer and compares it with the last successfully displayed
frame, so any model or raw-frame update can be localized to its exact changed
pixel bounds. A byte-identical update advances `rendered_revision` without a
panel refresh and increments `no_op_count`. If a newer revision arrives while
an older model is still rendering, the stale render is discarded before SPI
I/O and `coalesced_count` increments. A full GC16 cleanup is forced after 20
localized updates. `ws_dropped_event_count` reports notifications discarded by
the bounded broadcaster under backpressure; status and revision fields remain
authoritative if it is non-zero. Missing timing, region, or counter fields
should be treated as unknown/zero when reading status from older firmware.

On the qualified 10 MHz physical E1003, localized metric interactions completed
in about 0.94–1.20 seconds, including roughly 0.66–0.91 seconds of GC16 waveform
time and 8–12 ms of SPI upload for the steady 224×68 region. After 20 localized
updates, the following cleanup update completed as a full 1872×1404 GC16 refresh
in about 2.20 seconds. These are measured examples, not protocol deadlines;
temperature, waveform state, and changed area affect panel time.

## Persistence and recovery

The model and uploaded frame exist only in RAM. Resetting or powering off
returns to the compiled default model and generates a new setup token,
WebSocket capability, and fallback-AP password. The API cannot update firmware,
read flash, restore OpenDisplay, or alter the panel VCOM. Firmware rollback is a
separate USB process described in [RECOVERY.md](RECOVERY.md).

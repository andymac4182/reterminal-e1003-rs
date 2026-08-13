# E1003 dashboard styles

`e1003-ui` renders directly into the panel-native packed Gray4 framebuffer:
1872 by 1404 pixels, two four-bit pixels per byte, and only levels 0 (black)
through 15 (white). Styles do not introduce RGB conversion, dithering, fonts,
network access, or image decoding on the device.

## Backwards-compatible model

The `style` property is optional. Omitting it, sending `{}`, or explicitly
selecting `classic` preserves the original dashboard layout and JSON shape;
the only interaction addition is the visible content touch affordance:

```json
{
  "title": "Operations",
  "metrics": [
    {
      "label": "UPTIME",
      "value": "99.98%",
      "detail": "30 days",
      "tone": 14,
      "modal": {
        "body": "All regions remain inside the monthly SLO.",
        "dismiss_label": "Back"
      }
    }
  ],
  "status": "Tap content for detail"
}
```

The complete optional style object is:

```json
{
  "style": {
    "preset": "blueprint",
    "density": "comfortable",
    "metric_layout": "cards",
    "accent_gray": 2,
    "card_gray": 14,
    "show_grid": true,
    "show_ramp": true,
    "widgets": []
  }
}
```

`density` accepts `auto`, `spacious`, `comfortable`, or `compact`.
`metric_layout` accepts `auto`, `cards`, `rows`, `featured`, `columns`, or
`custom`. Optional grayscale overrides must be integers from 0 through 15.
`auto` selects the preset's designed default.

## Interactive metric details

Every metric panel opens a bounded modal when touched. Without extra JSON, its
label, value, detail, and tone become the modal content. Add an optional
`modal` object to a metric when the detail view needs more context:

```json
{
  "label": "NET REVENUE",
  "value": "$2.84M",
  "detail": "+12.4% versus plan",
  "tone": 14,
  "modal": {
    "title": "Net revenue",
    "body": "Enterprise expansion and APAC renewals are ahead of plan.",
    "detail": "Run-rate confidence: high",
    "dismiss_label": "Return to pulse",
    "tone": 14
  }
}
```

All modal fields are optional and empty fields inherit useful source content.
The UTF-8 byte limits are title 64, body 256, detail 128, and dismiss label 32;
tone is optional Gray4 level 0 through 15. The modal is dismissed by its close
control or backdrop. Tabs and front buttons close it while navigating.

## Presets

- `classic`: the original rounded four-card dashboard and full gray ramp.
- `executive`: one large lead KPI, quiet chrome, and a concise supporting rail.
- `industrial`: dense squared telemetry rows over a technical grid.
- `newspaper`: high-contrast masthead, editorial columns, and strong rules.
- `terminal`: dark console treatment with compact live telemetry.
- `minimal`: generous white space and unboxed two-column information.
- `blueprint`: drafting grid, drawing frame, and technical module cards.
- `accessibility`: black-and-white, thick borders, and the largest KPI type.

Each can be altered with the bounded overrides above. The files in
[`presets/`](presets/) are complete API-ready examples, including a custom
command center.

Push any complete example with the root host CLI. `--wait` returns only after
the accepted revision has finished its e-paper refresh:

```sh
cargo run --release -- dashboard-layout \
  --host DEVICE_IP --wait \
  firmware/crates/e1003-ui/presets/executive.json
```

Change the final filename to try `classic`, `industrial`, `newspaper`,
`terminal`, `minimal`, `blueprint`, `accessibility`, or
`custom-command-center`.

## Custom widgets

Set `metric_layout` to `custom` and provide one to sixteen widgets. Every widget
requires `kind`, `x`, `y`, `width`, and `height`. Coordinates are ordinary
display coordinates. Width and height must be nonzero and the complete widget
must fit inside 1872 by 1404.

Supported kinds are:

- `text`: draws `text` at the widget origin.
- `metric`: draws `metrics[metric_index]` as a panel.
- `card`: draws a filled, outlined text card.
- `rule`: draws a solid rectangle, useful as a horizontal or vertical rule.
- `image_placeholder`: draws an outlined crossed region and label. It reserves
  image space without adding a decoder or unbounded payload to firmware.

Optional fields are `text`, `metric_index`, `fill_gray`, `stroke_gray`,
`text_gray`, `text_scale` (1 through 6), `action`, and `modal`. `action` accepts
`overview`, `detail`, or `settings` and turns the widget bounds into a page
navigation zone. `modal` has the same shape and limits as a metric modal. When
both are present, `action` wins. A metric widget with neither opens the modal
for `metrics[metric_index]`. Text is limited to 128 UTF-8 bytes. A metric widget
must select a metric that exists. The model validator rejects every count,
coordinate, scale, grayscale, string, modal, or metric-index violation before
rendering.

Modal controls and tabs have priority over underlying widgets. Tapping a tab
closes the modal and selects that page, including the currently active tab.
Custom action widgets take priority over widget modal content. The
`custom-command-center.json` example demonstrates a referenced metric modal, an
inline widget modal, Detail navigation, and Settings navigation in one layout.

For layouts that cannot be expressed as bounded widgets, the firmware's raw
`PUT /api/frame` Gray4 endpoint remains the pixel-perfect escape hatch.

## Host previews

From `firmware/crates/e1003-ui`:

```sh
cargo run --example render_dashboard -- --all /tmp/e1003-style-previews
cargo run --example render_dashboard -- \
  --preset executive /tmp/executive.png
cargo run --example render_dashboard -- \
  --model presets/custom-command-center.json /tmp/custom-command-center.png
```

`--all` writes full-resolution PGM and PNG files for all eight presets plus a
four-by-two contact sheet. The generator uses the same renderer and packed
framebuffer as firmware.

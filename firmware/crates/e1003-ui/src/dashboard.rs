use alloc::{string::String, vec, vec::Vec};
use core::convert::Infallible;

use embedded_graphics::{
    Pixel,
    draw_target::DrawTargetExt,
    geometry::{Dimensions, Point, Size},
    mono_font::{MonoTextStyleBuilder, ascii::FONT_10X20},
    pixelcolor::{Gray4, GrayColor},
    prelude::{DrawTarget, Drawable, PointsIter, Primitive},
    primitives::{Line, PrimitiveStyle, PrimitiveStyleBuilder, Rectangle, RoundedRectangle},
    text::{Alignment, Baseline, Text, TextStyleBuilder},
};
use serde::{Deserialize, Serialize};

use crate::framebuffer::{E1003_HEIGHT, E1003_WIDTH, Gray4FrameBuffer};

pub const MAX_METRICS: usize = 8;
pub const MAX_TITLE_BYTES: usize = 64;
pub const MAX_SUBTITLE_BYTES: usize = 128;
pub const MAX_STATUS_BYTES: usize = 192;
pub const MAX_METRIC_LABEL_BYTES: usize = 48;
pub const MAX_METRIC_VALUE_BYTES: usize = 64;
pub const MAX_METRIC_DETAIL_BYTES: usize = 128;
pub const MAX_WIDGETS: usize = 16;
pub const MAX_WIDGET_TEXT_BYTES: usize = 128;
pub const MAX_WIDGET_TEXT_SCALE: u8 = 6;
pub const MAX_MODAL_TITLE_BYTES: usize = 64;
pub const MAX_MODAL_BODY_BYTES: usize = 256;
pub const MAX_MODAL_DETAIL_BYTES: usize = 128;
pub const MAX_MODAL_DISMISS_LABEL_BYTES: usize = 32;

/// Conservative logical-pixel damage bounds for a dashboard transition.
///
/// Coordinates use the renderer's ordinary, unmirrored display space. The
/// IT8951 transport can call [`Self::align_gray4`] before transferring a
/// packed 4-bpp region so both pixels in every byte are included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DamageRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl DamageRect {
    pub const FULL_SCREEN: Self = Self::new(0, 0, E1003_WIDTH, E1003_HEIGHT);

    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Clip this rectangle to the physical display, returning `None` when no
    /// pixels remain.
    pub fn clip_to_display(self) -> Option<Self> {
        let left = self.x.min(E1003_WIDTH);
        let top = self.y.min(E1003_HEIGHT);
        let right = self.x.saturating_add(self.width).min(E1003_WIDTH);
        let bottom = self.y.saturating_add(self.height).min(E1003_HEIGHT);
        (right > left && bottom > top).then(|| Self::new(left, top, right - left, bottom - top))
    }

    /// Return the smallest rectangle containing both inputs.
    ///
    /// Empty rectangles are identities. Call [`Self::clip_to_display`] when
    /// inputs may extend beyond the panel.
    pub fn union(self, other: Self) -> Self {
        if self.width == 0 || self.height == 0 {
            return other;
        }
        if other.width == 0 || other.height == 0 {
            return self;
        }
        let left = self.x.min(other.x);
        let top = self.y.min(other.y);
        let right = self
            .x
            .saturating_add(self.width)
            .max(other.x.saturating_add(other.width));
        let bottom = self
            .y
            .saturating_add(self.height)
            .max(other.y.saturating_add(other.height));
        Self::new(
            left,
            top,
            right.saturating_sub(left),
            bottom.saturating_sub(top),
        )
    }

    /// Clip to the display and expand horizontally to whole Gray4 bytes.
    ///
    /// The returned `x` and `width` are always even, so each transfer contains
    /// complete high/low-nibble pixel pairs.
    pub fn align_gray4(self) -> Option<Self> {
        let clipped = self.clip_to_display()?;
        let left = clipped.x & !1;
        let right = clipped.x.saturating_add(clipped.width).saturating_add(1) & !1;
        Some(Self::new(
            left,
            clipped.y,
            right.min(E1003_WIDTH) - left,
            clipped.height,
        ))
    }

    pub const fn is_full_screen(self) -> bool {
        self.x == 0 && self.y == 0 && self.width == E1003_WIDTH && self.height == E1003_HEIGHT
    }

    pub fn contains(self, x: u32, y: u32) -> bool {
        x >= self.x
            && y >= self.y
            && x < self.x.saturating_add(self.width)
            && y < self.y.saturating_add(self.height)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DashboardValidationError {
    TooManyMetrics {
        actual: usize,
        maximum: usize,
    },
    FieldTooLong {
        field: &'static str,
        actual: usize,
        maximum: usize,
    },
    GrayLevelOutOfRange {
        field: &'static str,
        actual: u8,
    },
    TooManyWidgets {
        actual: usize,
        maximum: usize,
    },
    WidgetOutOfBounds {
        index: usize,
    },
    WidgetMetricOutOfRange {
        widget: usize,
        metric: usize,
        metrics: usize,
    },
    WidgetTextScaleOutOfRange {
        index: usize,
        actual: u8,
    },
    CustomLayoutHasNoWidgets,
}

impl core::fmt::Display for DashboardValidationError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooManyMetrics { actual, maximum } => {
                write!(
                    formatter,
                    "metrics has {actual} entries; maximum is {maximum}"
                )
            }
            Self::FieldTooLong {
                field,
                actual,
                maximum,
            } => write!(
                formatter,
                "{field} is {actual} UTF-8 bytes; maximum is {maximum}"
            ),
            Self::GrayLevelOutOfRange { field, actual } => {
                write!(formatter, "{field} is {actual}; grayscale maximum is 15")
            }
            Self::TooManyWidgets { actual, maximum } => {
                write!(
                    formatter,
                    "style.widgets has {actual} entries; maximum is {maximum}"
                )
            }
            Self::WidgetOutOfBounds { index } => {
                write!(formatter, "style.widgets[{index}] is outside the display")
            }
            Self::WidgetMetricOutOfRange {
                widget,
                metric,
                metrics,
            } => write!(
                formatter,
                "style.widgets[{widget}] selects metric {metric}; metrics has {metrics} entries"
            ),
            Self::WidgetTextScaleOutOfRange { index, actual } => write!(
                formatter,
                "style.widgets[{index}].text_scale is {actual}; expected 1..={MAX_WIDGET_TEXT_SCALE}"
            ),
            Self::CustomLayoutHasNoWidgets => {
                formatter.write_str("custom metric_layout requires at least one widget")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metric {
    pub label: String,
    pub value: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default = "default_tone")]
    pub tone: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modal: Option<DashboardModal>,
}

const fn default_tone() -> u8 {
    13
}

/// Optional bounded content for a metric or custom-widget detail overlay.
///
/// Empty fields inherit useful source content: metric title/value/detail or a
/// widget's text. The prominent metric value is always supplied by the metric
/// itself, so it isn't duplicated in dashboard JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DashboardModal {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub dismiss_label: String,
    #[serde(default)]
    pub tone: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DashboardPage {
    #[default]
    Overview,
    Detail,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DashboardPreset {
    #[default]
    Classic,
    Executive,
    Industrial,
    Newspaper,
    Terminal,
    Minimal,
    Blueprint,
    Accessibility,
}

impl DashboardPreset {
    pub const ALL: [Self; 8] = [
        Self::Classic,
        Self::Executive,
        Self::Industrial,
        Self::Newspaper,
        Self::Terminal,
        Self::Minimal,
        Self::Blueprint,
        Self::Accessibility,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Executive => "executive",
            Self::Industrial => "industrial",
            Self::Newspaper => "newspaper",
            Self::Terminal => "terminal",
            Self::Minimal => "minimal",
            Self::Blueprint => "blueprint",
            Self::Accessibility => "accessibility",
        }
    }

    pub fn from_slug(value: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|preset| preset.slug() == value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DashboardDensity {
    #[default]
    Auto,
    Spacious,
    Comfortable,
    Compact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MetricLayout {
    #[default]
    Auto,
    Cards,
    Rows,
    Featured,
    Columns,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DashboardWidgetKind {
    Text,
    Metric,
    Card,
    Rule,
    ImagePlaceholder,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardWidget {
    pub kind: DashboardWidgetKind,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub metric_index: Option<u8>,
    #[serde(default)]
    pub fill_gray: Option<u8>,
    #[serde(default)]
    pub stroke_gray: Option<u8>,
    #[serde(default)]
    pub text_gray: Option<u8>,
    #[serde(default = "default_widget_text_scale")]
    pub text_scale: u8,
    #[serde(default)]
    pub action: Option<DashboardPage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modal: Option<DashboardModal>,
}

const fn default_widget_text_scale() -> u8 {
    2
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DashboardStyle {
    #[serde(default)]
    pub preset: DashboardPreset,
    #[serde(default)]
    pub density: DashboardDensity,
    #[serde(default)]
    pub metric_layout: MetricLayout,
    #[serde(default)]
    pub accent_gray: Option<u8>,
    #[serde(default)]
    pub card_gray: Option<u8>,
    #[serde(default)]
    pub show_grid: Option<bool>,
    #[serde(default)]
    pub show_ramp: Option<bool>,
    #[serde(default)]
    pub widgets: Vec<DashboardWidget>,
}

impl DashboardStyle {
    pub fn preset(preset: DashboardPreset) -> Self {
        Self {
            preset,
            ..Self::default()
        }
    }

    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardModel {
    pub title: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub metrics: Vec<Metric>,
    #[serde(default)]
    pub page: DashboardPage,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "DashboardStyle::is_default")]
    pub style: DashboardStyle,
    /// Transient UI state. It is intentionally absent from dashboard JSON.
    #[serde(skip)]
    pub active_modal: Option<DashboardModalState>,
}

impl Default for DashboardModel {
    fn default() -> Self {
        Self {
            title: "reTerminal E1003".into(),
            subtitle: "Native Rust dashboard firmware".into(),
            metrics: vec![
                Metric {
                    label: "DISPLAY".into(),
                    value: "16 gray".into(),
                    detail: "1872 x 1404".into(),
                    tone: 14,
                    modal: None,
                },
                Metric {
                    label: "TOUCH".into(),
                    value: "Ready".into(),
                    detail: "GT911".into(),
                    tone: 11,
                    modal: None,
                },
                Metric {
                    label: "NETWORK".into(),
                    value: "Starting".into(),
                    detail: "Wi-Fi".into(),
                    tone: 9,
                    modal: None,
                },
                Metric {
                    label: "RUNTIME".into(),
                    value: "Rust".into(),
                    detail: "ESP32-S3".into(),
                    tone: 7,
                    modal: None,
                },
            ],
            page: DashboardPage::Overview,
            status: "Tap a tab or use the three front buttons".into(),
            style: DashboardStyle::default(),
            active_modal: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashboardEvent {
    Touch { x: u16, y: u16 },
    Button(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashboardAction {
    None,
    Redraw,
}

/// Result of applying an input event, including conservative pixel damage.
///
/// `damage == None` means the rendered pixels are unchanged. Existing callers
/// can continue using [`DashboardModel::handle`] when they do not schedule
/// partial updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashboardUpdate {
    pub action: DashboardAction,
    pub damage: Option<DamageRect>,
}

/// Semantic result attached to a rendered touch region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchAction {
    Navigate(DashboardPage),
    OpenMetric(u8),
    OpenWidget(u8),
    CloseModal,
}

/// Runtime source for the currently displayed modal.
///
/// This is stored in [`DashboardModel::active_modal`] but never serialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashboardModalState {
    Metric(u8),
    Widget(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchZone {
    pub bounds: Rectangle,
    pub action: TouchAction,
}

impl DashboardModel {
    /// Bound render work so an authenticated dashboard client cannot starve
    /// ESP-IDF's idle tasks while drawing arbitrarily large strings.
    pub fn validate(&self) -> Result<(), DashboardValidationError> {
        validate_field("title", &self.title, MAX_TITLE_BYTES)?;
        validate_field("subtitle", &self.subtitle, MAX_SUBTITLE_BYTES)?;
        validate_field("status", &self.status, MAX_STATUS_BYTES)?;
        if self.metrics.len() > MAX_METRICS {
            return Err(DashboardValidationError::TooManyMetrics {
                actual: self.metrics.len(),
                maximum: MAX_METRICS,
            });
        }
        for metric in &self.metrics {
            validate_field("metrics[].label", &metric.label, MAX_METRIC_LABEL_BYTES)?;
            validate_field("metrics[].value", &metric.value, MAX_METRIC_VALUE_BYTES)?;
            validate_field("metrics[].detail", &metric.detail, MAX_METRIC_DETAIL_BYTES)?;
            if let Some(modal) = &metric.modal {
                validate_modal("metrics[].modal", modal)?;
            }
        }
        validate_gray_override("style.accent_gray", self.style.accent_gray)?;
        validate_gray_override("style.card_gray", self.style.card_gray)?;
        if self.style.widgets.len() > MAX_WIDGETS {
            return Err(DashboardValidationError::TooManyWidgets {
                actual: self.style.widgets.len(),
                maximum: MAX_WIDGETS,
            });
        }
        if self.style.metric_layout == MetricLayout::Custom && self.style.widgets.is_empty() {
            return Err(DashboardValidationError::CustomLayoutHasNoWidgets);
        }
        for (index, widget) in self.style.widgets.iter().enumerate() {
            validate_field("style.widgets[].text", &widget.text, MAX_WIDGET_TEXT_BYTES)?;
            validate_gray_override("style.widgets[].fill_gray", widget.fill_gray)?;
            validate_gray_override("style.widgets[].stroke_gray", widget.stroke_gray)?;
            validate_gray_override("style.widgets[].text_gray", widget.text_gray)?;
            let right = u32::from(widget.x) + u32::from(widget.width);
            let bottom = u32::from(widget.y) + u32::from(widget.height);
            if widget.width == 0
                || widget.height == 0
                || right > E1003_WIDTH
                || bottom > E1003_HEIGHT
            {
                return Err(DashboardValidationError::WidgetOutOfBounds { index });
            }
            if !(1..=MAX_WIDGET_TEXT_SCALE).contains(&widget.text_scale) {
                return Err(DashboardValidationError::WidgetTextScaleOutOfRange {
                    index,
                    actual: widget.text_scale,
                });
            }
            if widget.kind == DashboardWidgetKind::Metric {
                let metric = widget.metric_index.map_or(usize::MAX, usize::from);
                if metric >= self.metrics.len() {
                    return Err(DashboardValidationError::WidgetMetricOutOfRange {
                        widget: index,
                        metric,
                        metrics: self.metrics.len(),
                    });
                }
            }
            if let Some(modal) = &widget.modal {
                validate_modal("style.widgets[].modal", modal)?;
            }
        }
        Ok(())
    }

    pub fn handle(&mut self, event: DashboardEvent, zones: &[TouchZone]) -> DashboardAction {
        self.handle_with_damage(event, zones).action
    }

    /// Apply an event and describe every logical pixel that may have changed.
    ///
    /// Page changes conservatively damage the full panel. Opening or closing
    /// the clipped modal card damages only that card. Unknown or rejected
    /// events report no damage.
    pub fn handle_with_damage(
        &mut self,
        event: DashboardEvent,
        zones: &[TouchZone],
    ) -> DashboardUpdate {
        let previous_page = self.page;
        let previous_modal = self.active_modal;
        let previous_modal_visible = resolve_modal(self).is_some();
        let requested = match event {
            DashboardEvent::Button(0) => Some(TouchAction::Navigate(DashboardPage::Overview)),
            DashboardEvent::Button(1) => Some(TouchAction::Navigate(DashboardPage::Detail)),
            DashboardEvent::Button(2) => Some(TouchAction::Navigate(DashboardPage::Settings)),
            DashboardEvent::Button(_) => None,
            DashboardEvent::Touch { x, y } => {
                let point = Point::new(i32::from(x), i32::from(y));
                zones
                    .iter()
                    .find(|zone| zone.bounds.contains(point))
                    .map(|zone| zone.action)
            }
        };

        let action = match requested {
            Some(TouchAction::Navigate(page)) => {
                let dismissed_modal = self.active_modal.take().is_some();
                if page != self.page {
                    self.page = page;
                    DashboardAction::Redraw
                } else if dismissed_modal {
                    // The selected tab remains useful while a modal is open.
                    DashboardAction::Redraw
                } else {
                    DashboardAction::None
                }
            }
            Some(TouchAction::OpenMetric(index)) if usize::from(index) < self.metrics.len() => {
                self.active_modal = Some(DashboardModalState::Metric(index));
                DashboardAction::Redraw
            }
            Some(TouchAction::OpenWidget(index))
                if self
                    .style
                    .widgets
                    .get(usize::from(index))
                    .is_some_and(|widget| {
                        widget.modal.is_some()
                            || matches!(
                                widget.kind,
                                DashboardWidgetKind::Card | DashboardWidgetKind::ImagePlaceholder
                            )
                    }) =>
            {
                self.active_modal = Some(DashboardModalState::Widget(index));
                DashboardAction::Redraw
            }
            Some(TouchAction::CloseModal) if self.active_modal.take().is_some() => {
                DashboardAction::Redraw
            }
            _ => DashboardAction::None,
        };

        let damage = match action {
            DashboardAction::None => None,
            DashboardAction::Redraw if self.page != previous_page => Some(DamageRect::FULL_SCREEN),
            DashboardAction::Redraw if self.active_modal != previous_modal => {
                if previous_modal_visible || resolve_modal(self).is_some() {
                    Some(MODAL_CARD_DAMAGE)
                } else {
                    Some(DamageRect::FULL_SCREEN)
                }
            }
            // Future event kinds must never accidentally under-report damage.
            DashboardAction::Redraw => Some(DamageRect::FULL_SCREEN),
        };
        DashboardUpdate { action, damage }
    }
}

fn validate_modal(
    field: &'static str,
    modal: &DashboardModal,
) -> Result<(), DashboardValidationError> {
    validate_field(
        match field {
            "metrics[].modal" => "metrics[].modal.title",
            _ => "style.widgets[].modal.title",
        },
        &modal.title,
        MAX_MODAL_TITLE_BYTES,
    )?;
    validate_field(
        match field {
            "metrics[].modal" => "metrics[].modal.body",
            _ => "style.widgets[].modal.body",
        },
        &modal.body,
        MAX_MODAL_BODY_BYTES,
    )?;
    validate_field(
        match field {
            "metrics[].modal" => "metrics[].modal.detail",
            _ => "style.widgets[].modal.detail",
        },
        &modal.detail,
        MAX_MODAL_DETAIL_BYTES,
    )?;
    validate_field(
        match field {
            "metrics[].modal" => "metrics[].modal.dismiss_label",
            _ => "style.widgets[].modal.dismiss_label",
        },
        &modal.dismiss_label,
        MAX_MODAL_DISMISS_LABEL_BYTES,
    )?;
    validate_gray_override(
        match field {
            "metrics[].modal" => "metrics[].modal.tone",
            _ => "style.widgets[].modal.tone",
        },
        modal.tone,
    )
}

fn validate_field(
    field: &'static str,
    value: &str,
    maximum: usize,
) -> Result<(), DashboardValidationError> {
    if value.len() > maximum {
        return Err(DashboardValidationError::FieldTooLong {
            field,
            actual: value.len(),
            maximum,
        });
    }
    Ok(())
}

fn validate_gray_override(
    field: &'static str,
    value: Option<u8>,
) -> Result<(), DashboardValidationError> {
    if let Some(actual) = value
        && actual > 15
    {
        return Err(DashboardValidationError::GrayLevelOutOfRange { field, actual });
    }
    Ok(())
}

// Keep the detail card deliberately compact. GC16 waveform time is mostly
// fixed, but the 4-bpp upload scales directly with area; this rectangle maps
// to an 800x480 controller-aligned transfer on the mirrored E1003 panel.
const MODAL_CARD_DAMAGE: DamageRect = DamageRect::new(552, 462, 768, 480);

pub struct DashboardRenderer;

impl DashboardRenderer {
    pub fn render(
        frame: &mut Gray4FrameBuffer,
        model: &DashboardModel,
    ) -> Result<Vec<TouchZone>, Infallible> {
        let mut zones = if model.style.is_default() {
            render_classic(frame, model)?
        } else {
            render_styled(frame, model)?
        };
        if model.active_modal.is_some() {
            render_modal(frame, model, &mut zones)?;
        }
        Ok(zones)
    }

    /// Conservatively classify the damage between two dashboard models.
    ///
    /// This is intended for model replacement paths, including HTTP updates.
    /// Only a transition whose non-modal content is byte-for-byte equivalent
    /// can use the modal-card region; any other change safely falls back to the
    /// full panel. Raw framebuffer updates remain outside this semantic API and
    /// must be treated as full-screen unless their producer supplies verified
    /// damage independently.
    pub fn damage_for_transition(
        previous: &DashboardModel,
        next: &DashboardModel,
    ) -> Option<DamageRect> {
        if previous == next {
            return None;
        }
        if !same_non_modal_content(previous, next) {
            return Some(DamageRect::FULL_SCREEN);
        }

        let previous_visible = resolve_modal(previous).is_some();
        let next_visible = resolve_modal(next).is_some();
        if previous_visible || next_visible {
            Some(MODAL_CARD_DAMAGE)
        } else {
            // Different but unresolvable transient states currently draw no
            // overlay. Treat them as uncertain so future renderer behavior
            // cannot make this metadata under-report damage.
            Some(DamageRect::FULL_SCREEN)
        }
    }
}

fn same_non_modal_content(previous: &DashboardModel, next: &DashboardModel) -> bool {
    previous.title == next.title
        && previous.subtitle == next.subtitle
        && previous.metrics == next.metrics
        && previous.page == next.page
        && previous.status == next.status
        && previous.style == next.style
}

fn render_classic(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
) -> Result<Vec<TouchZone>, Infallible> {
    frame.clear(Gray4::WHITE)?;

    Rectangle::new(Point::zero(), Size::new(E1003_WIDTH, 184))
        .into_styled(PrimitiveStyle::with_fill(Gray4::new(1)))
        .draw(frame)?;
    draw_scaled_text(frame, &model.title, Point::new(72, 46), 4, Gray4::WHITE)?;
    draw_scaled_text(
        frame,
        &model.subtitle,
        Point::new(76, 132),
        2,
        Gray4::new(11),
    )?;

    let mut content_zones = Vec::new();
    match model.page {
        DashboardPage::Overview => render_metrics(frame, model, &mut content_zones)?,
        DashboardPage::Detail => render_detail(frame, model, &mut content_zones)?,
        DashboardPage::Settings => render_settings(frame)?,
    }

    render_gray_ramp(frame)?;
    draw_scaled_text(frame, &model.status, Point::new(64, 1197), 2, Gray4::new(4))?;
    draw_scaled_text(
        frame,
        touch_affordance(model.page),
        Point::new(1550, 154),
        1,
        Gray4::new(11),
    )?;
    let mut zones = render_tabs(frame, model.page)?;
    zones.extend(content_zones);
    zones.push(touch_affordance_zone(model.page, false));
    zones.push(content_touch_zone(model.page));
    Ok(zones)
}

const STYLED_BODY_TOP: i32 = 226;
const STYLED_BODY_BOTTOM: i32 = 1122;
const STYLED_BODY_HEIGHT: u32 = (STYLED_BODY_BOTTOM - STYLED_BODY_TOP) as u32;
const STYLED_TABS_TOP: i32 = 1260;

#[derive(Clone, Copy)]
struct ResolvedStyle {
    preset: DashboardPreset,
    density: DashboardDensity,
    metric_layout: MetricLayout,
    background: u8,
    ink: u8,
    muted: u8,
    header_fill: u8,
    header_ink: u8,
    header_muted: u8,
    card_fill: u8,
    stroke: u8,
    accent: u8,
    grid: u8,
    tab_idle: u8,
    tab_active: u8,
    tab_idle_ink: u8,
    tab_active_ink: u8,
    show_grid: bool,
    show_ramp: bool,
    rounded: bool,
    fixed_card_gray: bool,
}

impl ResolvedStyle {
    fn from_style(style: &DashboardStyle) -> Self {
        let mut resolved = match style.preset {
            DashboardPreset::Classic => Self {
                preset: style.preset,
                density: DashboardDensity::Comfortable,
                metric_layout: MetricLayout::Cards,
                background: 15,
                ink: 0,
                muted: 4,
                header_fill: 1,
                header_ink: 15,
                header_muted: 11,
                card_fill: 13,
                stroke: 3,
                accent: 2,
                grid: 12,
                tab_idle: 12,
                tab_active: 1,
                tab_idle_ink: 0,
                tab_active_ink: 15,
                show_grid: false,
                show_ramp: true,
                rounded: true,
                fixed_card_gray: false,
            },
            DashboardPreset::Executive => Self {
                preset: style.preset,
                density: DashboardDensity::Spacious,
                metric_layout: MetricLayout::Featured,
                background: 15,
                ink: 1,
                muted: 7,
                header_fill: 15,
                header_ink: 1,
                header_muted: 6,
                card_fill: 14,
                stroke: 9,
                accent: 1,
                grid: 13,
                tab_idle: 14,
                tab_active: 1,
                tab_idle_ink: 2,
                tab_active_ink: 15,
                show_grid: false,
                show_ramp: false,
                rounded: true,
                fixed_card_gray: true,
            },
            DashboardPreset::Industrial => Self {
                preset: style.preset,
                density: DashboardDensity::Compact,
                metric_layout: MetricLayout::Rows,
                background: 13,
                ink: 0,
                muted: 4,
                header_fill: 0,
                header_ink: 15,
                header_muted: 10,
                card_fill: 11,
                stroke: 2,
                accent: 3,
                grid: 10,
                tab_idle: 9,
                tab_active: 0,
                tab_idle_ink: 0,
                tab_active_ink: 15,
                show_grid: true,
                show_ramp: true,
                rounded: false,
                fixed_card_gray: false,
            },
            DashboardPreset::Newspaper => Self {
                preset: style.preset,
                density: DashboardDensity::Comfortable,
                metric_layout: MetricLayout::Columns,
                background: 15,
                ink: 0,
                muted: 5,
                header_fill: 15,
                header_ink: 0,
                header_muted: 4,
                card_fill: 15,
                stroke: 0,
                accent: 0,
                grid: 12,
                tab_idle: 15,
                tab_active: 0,
                tab_idle_ink: 0,
                tab_active_ink: 15,
                show_grid: false,
                show_ramp: false,
                rounded: false,
                fixed_card_gray: true,
            },
            DashboardPreset::Terminal => Self {
                preset: style.preset,
                density: DashboardDensity::Compact,
                metric_layout: MetricLayout::Rows,
                background: 0,
                ink: 15,
                muted: 10,
                header_fill: 0,
                header_ink: 15,
                header_muted: 9,
                card_fill: 2,
                stroke: 8,
                accent: 15,
                grid: 4,
                tab_idle: 2,
                tab_active: 12,
                tab_idle_ink: 12,
                tab_active_ink: 0,
                show_grid: true,
                show_ramp: true,
                rounded: false,
                fixed_card_gray: true,
            },
            DashboardPreset::Minimal => Self {
                preset: style.preset,
                density: DashboardDensity::Spacious,
                metric_layout: MetricLayout::Columns,
                background: 15,
                ink: 1,
                muted: 8,
                header_fill: 15,
                header_ink: 1,
                header_muted: 7,
                card_fill: 15,
                stroke: 11,
                accent: 3,
                grid: 13,
                tab_idle: 15,
                tab_active: 2,
                tab_idle_ink: 3,
                tab_active_ink: 15,
                show_grid: false,
                show_ramp: false,
                rounded: false,
                fixed_card_gray: true,
            },
            DashboardPreset::Blueprint => Self {
                preset: style.preset,
                density: DashboardDensity::Comfortable,
                metric_layout: MetricLayout::Cards,
                background: 13,
                ink: 1,
                muted: 5,
                header_fill: 13,
                header_ink: 1,
                header_muted: 5,
                card_fill: 14,
                stroke: 4,
                accent: 2,
                grid: 10,
                tab_idle: 11,
                tab_active: 2,
                tab_idle_ink: 1,
                tab_active_ink: 15,
                show_grid: true,
                show_ramp: true,
                rounded: false,
                fixed_card_gray: true,
            },
            DashboardPreset::Accessibility => Self {
                preset: style.preset,
                density: DashboardDensity::Spacious,
                metric_layout: MetricLayout::Cards,
                background: 15,
                ink: 0,
                muted: 0,
                header_fill: 0,
                header_ink: 15,
                header_muted: 15,
                card_fill: 15,
                stroke: 0,
                accent: 0,
                grid: 10,
                tab_idle: 15,
                tab_active: 0,
                tab_idle_ink: 0,
                tab_active_ink: 15,
                show_grid: false,
                show_ramp: false,
                rounded: false,
                fixed_card_gray: true,
            },
        };
        if style.density != DashboardDensity::Auto {
            resolved.density = style.density;
        }
        if style.metric_layout != MetricLayout::Auto {
            resolved.metric_layout = style.metric_layout;
        }
        if let Some(level) = style.accent_gray {
            resolved.accent = level.min(15);
        }
        if let Some(level) = style.card_gray {
            resolved.card_fill = level.min(15);
            resolved.fixed_card_gray = true;
        }
        if let Some(show) = style.show_grid {
            resolved.show_grid = show;
        }
        if let Some(show) = style.show_ramp {
            resolved.show_ramp = show;
        }
        resolved
    }

    const fn color(level: u8) -> Gray4 {
        Gray4::new(if level > 15 { 15 } else { level })
    }

    fn metric_fill(self, tone: u8) -> u8 {
        if self.fixed_card_gray {
            return self.card_fill;
        }
        match self.preset {
            DashboardPreset::Classic => tone.min(15),
            DashboardPreset::Industrial => tone.clamp(6, 13),
            _ => self.card_fill,
        }
    }
}

fn render_styled(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
) -> Result<Vec<TouchZone>, Infallible> {
    let style = ResolvedStyle::from_style(&model.style);
    let mut content_zones = Vec::new();
    frame.clear(ResolvedStyle::color(style.background))?;
    if style.show_grid {
        render_grid(frame, style)?;
    }
    render_styled_header(frame, model, style)?;
    match model.page {
        DashboardPage::Overview if style.metric_layout == MetricLayout::Custom => {
            render_custom_widgets(frame, model, style, &mut content_zones)?;
        }
        DashboardPage::Overview => render_styled_metrics(frame, model, style, &mut content_zones)?,
        DashboardPage::Detail => render_styled_detail(frame, model, style, &mut content_zones)?,
        DashboardPage::Settings => render_styled_settings(frame, style)?,
    }
    if style.show_ramp {
        render_styled_ramp(frame, style)?;
    }
    Rectangle::new(Point::new(0, 1182), Size::new(E1003_WIDTH, 2))
        .into_styled(PrimitiveStyle::with_fill(ResolvedStyle::color(
            style.stroke,
        )))
        .draw(frame)?;
    draw_scaled_text(
        frame,
        &model.status,
        Point::new(64, 1200),
        2,
        ResolvedStyle::color(style.muted),
    )?;
    draw_scaled_text(
        frame,
        touch_affordance(model.page),
        Point::new(1560, 207),
        1,
        ResolvedStyle::color(style.header_muted),
    )?;
    let mut zones = render_styled_tabs(frame, model.page, style)?;
    zones.extend(content_zones);
    zones.push(touch_affordance_zone(model.page, true));
    zones.push(content_touch_zone(model.page));
    Ok(zones)
}

fn touch_affordance(page: DashboardPage) -> &'static str {
    match page {
        DashboardPage::Overview => "TAP A CARD",
        DashboardPage::Detail => "TAP A ROW",
        DashboardPage::Settings => "TAP A TAB",
    }
}

fn content_touch_zone(page: DashboardPage) -> TouchZone {
    TouchZone {
        bounds: Rectangle::new(
            Point::new(0, STYLED_BODY_TOP),
            Size::new(E1003_WIDTH, (1182 - STYLED_BODY_TOP) as u32),
        ),
        action: TouchAction::Navigate(match page {
            DashboardPage::Overview => DashboardPage::Detail,
            DashboardPage::Detail | DashboardPage::Settings => DashboardPage::Overview,
        }),
    }
}

fn touch_affordance_zone(page: DashboardPage, styled: bool) -> TouchZone {
    TouchZone {
        bounds: Rectangle::new(
            Point::new(1500, if styled { 188 } else { 132 }),
            Size::new(360, 72),
        ),
        action: TouchAction::Navigate(match page {
            DashboardPage::Overview => DashboardPage::Detail,
            DashboardPage::Detail | DashboardPage::Settings => DashboardPage::Overview,
        }),
    }
}

fn metric_touch_zone(bounds: Rectangle, index: usize) -> TouchZone {
    TouchZone {
        bounds,
        action: TouchAction::OpenMetric(index as u8),
    }
}

fn render_grid(frame: &mut Gray4FrameBuffer, style: ResolvedStyle) -> Result<(), Infallible> {
    let grid_style = PrimitiveStyle::with_fill(ResolvedStyle::color(style.grid));
    for x in (24..E1003_WIDTH as i32).step_by(96) {
        Rectangle::new(
            Point::new(x, STYLED_BODY_TOP),
            Size::new(1, STYLED_BODY_HEIGHT),
        )
        .into_styled(grid_style)
        .draw(frame)?;
    }
    for y in (STYLED_BODY_TOP..STYLED_BODY_BOTTOM).step_by(96) {
        Rectangle::new(Point::new(0, y), Size::new(E1003_WIDTH, 1))
            .into_styled(grid_style)
            .draw(frame)?;
    }
    Ok(())
}

fn centered_x(text: &str, scale: u32) -> i32 {
    let width = text.chars().count() as i32 * 10 * scale as i32;
    ((E1003_WIDTH as i32 - width) / 2).max(24)
}

fn render_styled_header(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    style: ResolvedStyle,
) -> Result<(), Infallible> {
    let header_color = ResolvedStyle::color(style.header_fill);
    let ink = ResolvedStyle::color(style.header_ink);
    let muted = ResolvedStyle::color(style.header_muted);
    match style.preset {
        DashboardPreset::Executive => {
            Rectangle::new(Point::new(0, 0), Size::new(28, 202))
                .into_styled(PrimitiveStyle::with_fill(ResolvedStyle::color(
                    style.accent,
                )))
                .draw(frame)?;
            draw_scaled_text(frame, &model.title, Point::new(72, 38), 4, ink)?;
            draw_scaled_text(frame, &model.subtitle, Point::new(76, 132), 2, muted)?;
            draw_scaled_text(frame, "EXECUTIVE BRIEF", Point::new(1480, 52), 1, muted)?;
            Rectangle::new(Point::new(72, 198), Size::new(1724, 3))
                .into_styled(PrimitiveStyle::with_fill(ResolvedStyle::color(
                    style.accent,
                )))
                .draw(frame)?;
        }
        DashboardPreset::Newspaper => {
            Rectangle::new(Point::new(48, 20), Size::new(1776, 4))
                .into_styled(PrimitiveStyle::with_fill(ink))
                .draw(frame)?;
            draw_scaled_text(frame, "THE E1003 REPORT", Point::new(760, 42), 1, muted)?;
            draw_scaled_text(
                frame,
                &model.title,
                Point::new(centered_x(&model.title, 4), 70),
                4,
                ink,
            )?;
            draw_scaled_text(
                frame,
                &model.subtitle,
                Point::new(centered_x(&model.subtitle, 1), 164),
                1,
                muted,
            )?;
            Rectangle::new(Point::new(48, 198), Size::new(1776, 5))
                .into_styled(PrimitiveStyle::with_fill(ink))
                .draw(frame)?;
        }
        DashboardPreset::Terminal => {
            Rectangle::new(Point::zero(), Size::new(E1003_WIDTH, 202))
                .into_styled(PrimitiveStyle::with_fill(header_color))
                .draw(frame)?;
            draw_scaled_text(frame, ">", Point::new(52, 42), 4, muted)?;
            draw_scaled_text(frame, &model.title, Point::new(112, 42), 4, ink)?;
            draw_scaled_text(frame, &model.subtitle, Point::new(116, 132), 2, muted)?;
            draw_scaled_text(frame, "TTY0 // RUST", Point::new(1570, 150), 1, muted)?;
        }
        DashboardPreset::Minimal => {
            draw_scaled_text(frame, &model.title, Point::new(72, 54), 3, ink)?;
            draw_scaled_text(frame, &model.subtitle, Point::new(76, 132), 1, muted)?;
            Rectangle::new(Point::new(72, 193), Size::new(1724, 1))
                .into_styled(PrimitiveStyle::with_fill(muted))
                .draw(frame)?;
        }
        DashboardPreset::Blueprint => {
            Rectangle::new(Point::new(24, 20), Size::new(1824, 180))
                .into_styled(
                    PrimitiveStyleBuilder::new()
                        .stroke_color(ink)
                        .stroke_width(2)
                        .build(),
                )
                .draw(frame)?;
            draw_scaled_text(frame, "DWG E1003-UI", Point::new(48, 38), 1, muted)?;
            draw_scaled_text(frame, &model.title, Point::new(48, 78), 3, ink)?;
            draw_scaled_text(frame, &model.subtitle, Point::new(52, 152), 1, muted)?;
            draw_scaled_text(frame, "SCALE 1:1", Point::new(1660, 152), 1, muted)?;
        }
        _ => {
            Rectangle::new(Point::zero(), Size::new(E1003_WIDTH, 202))
                .into_styled(PrimitiveStyle::with_fill(header_color))
                .draw(frame)?;
            let (title_scale, subtitle_scale) = if style.preset == DashboardPreset::Accessibility {
                (5, 2)
            } else {
                (4, 2)
            };
            draw_scaled_text(frame, &model.title, Point::new(72, 44), title_scale, ink)?;
            draw_scaled_text(
                frame,
                &model.subtitle,
                Point::new(76, 134),
                subtitle_scale,
                muted,
            )?;
            if style.preset == DashboardPreset::Industrial {
                draw_scaled_text(frame, "SYSTEM // LIVE", Point::new(1550, 54), 1, muted)?;
                Rectangle::new(Point::new(0, 198), Size::new(E1003_WIDTH, 4))
                    .into_styled(PrimitiveStyle::with_fill(ResolvedStyle::color(
                        style.accent,
                    )))
                    .draw(frame)?;
            }
        }
    }
    Ok(())
}

fn render_styled_metrics(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    style: ResolvedStyle,
    zones: &mut Vec<TouchZone>,
) -> Result<(), Infallible> {
    if model.metrics.is_empty() {
        draw_scaled_text(
            frame,
            "NO METRICS",
            Point::new(76, 320),
            3,
            ResolvedStyle::color(style.muted),
        )?;
        return Ok(());
    }
    match style.metric_layout {
        MetricLayout::Cards | MetricLayout::Auto => render_metric_cards(frame, model, style, zones),
        MetricLayout::Rows => render_metric_rows(frame, model, style, zones),
        MetricLayout::Featured => render_metric_featured(frame, model, style, zones),
        MetricLayout::Columns => render_metric_columns(frame, model, style, zones),
        MetricLayout::Custom => Ok(()),
    }
}

fn metric_text_colors(fill: u8, style: ResolvedStyle) -> (Gray4, Gray4) {
    if fill <= 6 {
        (Gray4::WHITE, ResolvedStyle::color(11))
    } else {
        (
            ResolvedStyle::color(style.ink),
            ResolvedStyle::color(style.muted),
        )
    }
}

fn render_custom_widgets(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    style: ResolvedStyle,
    zones: &mut Vec<TouchZone>,
) -> Result<(), Infallible> {
    for (index, widget) in model.style.widgets.iter().take(MAX_WIDGETS).enumerate() {
        let top_left = Point::new(i32::from(widget.x), i32::from(widget.y));
        let bounds = Rectangle::new(
            top_left,
            Size::new(u32::from(widget.width), u32::from(widget.height)),
        );
        let fill = widget.fill_gray.unwrap_or(style.card_fill).min(15);
        let stroke = widget.stroke_gray.unwrap_or(style.stroke).min(15);
        let text = widget.text_gray.unwrap_or(style.ink).min(15);
        // Widget coordinates are a real clipping contract, not only placement
        // hints. This keeps long text and small metric cards from painting into
        // neighboring widgets while preserving display-relative coordinates.
        let mut clipped = frame.clipped(&bounds);
        match widget.kind {
            DashboardWidgetKind::Text => {
                draw_scaled_text(
                    &mut clipped,
                    &widget.text,
                    top_left,
                    u32::from(widget.text_scale.clamp(1, MAX_WIDGET_TEXT_SCALE)),
                    ResolvedStyle::color(text),
                )?;
            }
            DashboardWidgetKind::Metric => {
                if let Some(metric) = widget
                    .metric_index
                    .and_then(|index| model.metrics.get(usize::from(index)))
                {
                    let mut widget_style = style;
                    widget_style.card_fill = fill;
                    widget_style.fixed_card_gray = widget.fill_gray.is_some();
                    widget_style.stroke = stroke;
                    widget_style.ink = text;
                    widget_style.muted = text;
                    draw_metric_panel(
                        &mut clipped,
                        metric,
                        bounds,
                        widget_style,
                        u32::from(widget.text_scale.clamp(1, MAX_WIDGET_TEXT_SCALE)),
                    )?;
                }
            }
            DashboardWidgetKind::Card => {
                bounds
                    .into_styled(
                        PrimitiveStyleBuilder::new()
                            .fill_color(ResolvedStyle::color(fill))
                            .stroke_color(ResolvedStyle::color(stroke))
                            .stroke_width(2)
                            .build(),
                    )
                    .draw(&mut clipped)?;
                draw_scaled_text(
                    &mut clipped,
                    &widget.text,
                    top_left + Point::new(16, 16),
                    u32::from(widget.text_scale.clamp(1, MAX_WIDGET_TEXT_SCALE)),
                    ResolvedStyle::color(text),
                )?;
            }
            DashboardWidgetKind::Rule => {
                bounds
                    .into_styled(PrimitiveStyle::with_fill(ResolvedStyle::color(fill)))
                    .draw(&mut clipped)?;
            }
            DashboardWidgetKind::ImagePlaceholder => {
                bounds
                    .into_styled(
                        PrimitiveStyleBuilder::new()
                            .fill_color(ResolvedStyle::color(fill))
                            .stroke_color(ResolvedStyle::color(stroke))
                            .stroke_width(2)
                            .build(),
                    )
                    .draw(&mut clipped)?;
                let bottom_right = Point::new(
                    top_left.x + i32::from(widget.width) - 1,
                    top_left.y + i32::from(widget.height) - 1,
                );
                let bottom_left = Point::new(top_left.x, bottom_right.y);
                let top_right = Point::new(bottom_right.x, top_left.y);
                let line_style = PrimitiveStyle::with_stroke(ResolvedStyle::color(stroke), 2);
                Line::new(top_left, bottom_right)
                    .into_styled(line_style)
                    .draw(&mut clipped)?;
                Line::new(bottom_left, top_right)
                    .into_styled(line_style)
                    .draw(&mut clipped)?;
                let label = if widget.text.is_empty() {
                    "IMAGE"
                } else {
                    &widget.text
                };
                draw_scaled_text(
                    &mut clipped,
                    label,
                    top_left + Point::new(16, 16),
                    u32::from(widget.text_scale.clamp(1, MAX_WIDGET_TEXT_SCALE)),
                    ResolvedStyle::color(text),
                )?;
            }
        }
        let action = widget.action.map(TouchAction::Navigate).or_else(|| {
            if widget.modal.is_some()
                || matches!(
                    widget.kind,
                    DashboardWidgetKind::Card | DashboardWidgetKind::ImagePlaceholder
                )
            {
                Some(TouchAction::OpenWidget(index as u8))
            } else if widget.kind == DashboardWidgetKind::Metric {
                widget.metric_index.map(TouchAction::OpenMetric)
            } else {
                None
            }
        });
        if let Some(action) = action {
            zones.push(TouchZone { bounds, action });
        }
    }
    Ok(())
}

fn draw_metric_panel<D>(
    frame: &mut D,
    metric: &Metric,
    bounds: Rectangle,
    style: ResolvedStyle,
    value_scale: u32,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Gray4>,
{
    let fill = style.metric_fill(metric.tone);
    let primitive_style = PrimitiveStyleBuilder::new()
        .fill_color(ResolvedStyle::color(fill))
        .stroke_color(ResolvedStyle::color(style.stroke))
        .stroke_width(if style.preset == DashboardPreset::Accessibility {
            6
        } else {
            2
        })
        .build();
    if style.rounded {
        RoundedRectangle::with_equal_corners(bounds, Size::new(24, 24))
            .into_styled(primitive_style)
            .draw(frame)?;
    } else {
        bounds.into_styled(primitive_style).draw(frame)?;
    }
    Rectangle::new(bounds.top_left, Size::new(12, bounds.size.height))
        .into_styled(PrimitiveStyle::with_fill(ResolvedStyle::color(
            style.accent,
        )))
        .draw(frame)?;
    let (primary, secondary) = metric_text_colors(fill, style);
    let padding = match style.density {
        DashboardDensity::Compact => 24,
        _ => 34,
    };
    draw_scaled_text(
        frame,
        &metric.label,
        bounds.top_left + Point::new(padding, 24),
        if style.density == DashboardDensity::Compact {
            1
        } else {
            2
        },
        secondary,
    )?;
    draw_scaled_text(
        frame,
        &metric.value,
        bounds.top_left + Point::new(padding, 82),
        value_scale,
        primary,
    )?;
    let detail_y = bounds.top_left.y + bounds.size.height as i32 - 48;
    draw_scaled_text(
        frame,
        &metric.detail,
        Point::new(bounds.top_left.x + padding, detail_y),
        if style.density == DashboardDensity::Compact {
            1
        } else {
            2
        },
        secondary,
    )?;
    Ok(())
}

fn render_metric_cards(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    style: ResolvedStyle,
    zones: &mut Vec<TouchZone>,
) -> Result<(), Infallible> {
    let count = model.metrics.len().min(8);
    let columns = if style.density == DashboardDensity::Compact {
        4
    } else {
        2
    };
    let rows = count.div_ceil(columns).max(1);
    let gap: i32 = if style.density == DashboardDensity::Spacious {
        48
    } else {
        24
    };
    let left = 64;
    let available_width = E1003_WIDTH as i32 - left * 2;
    let card_width = (available_width - gap * (columns as i32 - 1)) / columns as i32;
    let card_height = (STYLED_BODY_HEIGHT as i32 - gap * (rows as i32 - 1)) / rows as i32;
    for (index, metric) in model.metrics.iter().take(count).enumerate() {
        let column = index % columns;
        let row = index / columns;
        let bounds = Rectangle::new(
            Point::new(
                left + column as i32 * (card_width + gap),
                STYLED_BODY_TOP + row as i32 * (card_height + gap),
            ),
            Size::new(card_width as u32, card_height as u32),
        );
        let value_scale = if style.preset == DashboardPreset::Accessibility {
            5
        } else if columns == 4 {
            2
        } else {
            3
        };
        draw_metric_panel(frame, metric, bounds, style, value_scale)?;
        zones.push(metric_touch_zone(bounds, index));
    }
    Ok(())
}

fn render_metric_rows(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    style: ResolvedStyle,
    zones: &mut Vec<TouchZone>,
) -> Result<(), Infallible> {
    render_metric_rows_region(
        frame,
        model,
        style,
        STYLED_BODY_TOP,
        STYLED_BODY_HEIGHT,
        zones,
    )
}

fn render_metric_rows_region(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    style: ResolvedStyle,
    top: i32,
    height: u32,
    zones: &mut Vec<TouchZone>,
) -> Result<(), Infallible> {
    let count = model.metrics.len().min(8);
    if count == 0 {
        return Ok(());
    }
    let gap = if style.density == DashboardDensity::Compact {
        10
    } else {
        20
    };
    let row_height = (height as i32 - gap * (count as i32 - 1)) / count as i32;
    for (index, metric) in model.metrics.iter().take(count).enumerate() {
        let y = top + index as i32 * (row_height + gap);
        let fill = style.metric_fill(metric.tone);
        let bounds = Rectangle::new(Point::new(64, y), Size::new(1744, row_height as u32));
        bounds
            .into_styled(
                PrimitiveStyleBuilder::new()
                    .fill_color(ResolvedStyle::color(fill))
                    .stroke_color(ResolvedStyle::color(style.stroke))
                    .stroke_width(2)
                    .build(),
            )
            .draw(frame)?;
        Rectangle::new(Point::new(64, y), Size::new(18, row_height as u32))
            .into_styled(PrimitiveStyle::with_fill(ResolvedStyle::color(
                metric.tone.min(15),
            )))
            .draw(frame)?;
        let (primary, secondary) = metric_text_colors(fill, style);
        let text_y = y + ((row_height - 40) / 2).max(10);
        draw_scaled_text(frame, &metric.label, Point::new(112, text_y), 2, secondary)?;
        draw_scaled_text(
            frame,
            &metric.value,
            Point::new(650, text_y - 10),
            3,
            primary,
        )?;
        zones.push(metric_touch_zone(bounds, index));
        draw_scaled_text(
            frame,
            &metric.detail,
            Point::new(1330, text_y),
            1,
            secondary,
        )?;
    }
    Ok(())
}

fn render_metric_featured(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    style: ResolvedStyle,
    zones: &mut Vec<TouchZone>,
) -> Result<(), Infallible> {
    let first = &model.metrics[0];
    let hero = Rectangle::new(
        Point::new(64, STYLED_BODY_TOP),
        Size::new(1050, STYLED_BODY_HEIGHT),
    );
    draw_metric_panel(frame, first, hero, style, 6)?;
    zones.push(metric_touch_zone(hero, 0));
    let remaining = model.metrics.len().saturating_sub(1).min(7);
    if remaining == 0 {
        return Ok(());
    }
    let gap = 16;
    let row_height = (STYLED_BODY_HEIGHT as i32 - gap * (remaining as i32 - 1)) / remaining as i32;
    for (index, metric) in model.metrics.iter().skip(1).take(remaining).enumerate() {
        let y = STYLED_BODY_TOP + index as i32 * (row_height + gap);
        let bounds = Rectangle::new(Point::new(1140, y), Size::new(668, row_height as u32));
        draw_metric_panel(frame, metric, bounds, style, 2)?;
        zones.push(metric_touch_zone(bounds, index + 1));
    }
    Ok(())
}

fn render_metric_columns(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    style: ResolvedStyle,
    zones: &mut Vec<TouchZone>,
) -> Result<(), Infallible> {
    let count = model.metrics.len().min(8);
    let columns = if style.density == DashboardDensity::Spacious {
        2
    } else {
        4
    };
    let rows = count.div_ceil(columns).max(1);
    let width = 1744 / columns as i32;
    let height = STYLED_BODY_HEIGHT as i32 / rows as i32;
    for (index, metric) in model.metrics.iter().take(count).enumerate() {
        let column = index % columns;
        let row = index / columns;
        let x = 64 + column as i32 * width;
        let y = STYLED_BODY_TOP + row as i32 * height;
        if column > 0 {
            Rectangle::new(Point::new(x, y + 12), Size::new(2, (height - 24) as u32))
                .into_styled(PrimitiveStyle::with_fill(ResolvedStyle::color(
                    style.stroke,
                )))
                .draw(frame)?;
        }
        Rectangle::new(Point::new(x + 24, y + 18), Size::new(86, 8))
            .into_styled(PrimitiveStyle::with_fill(ResolvedStyle::color(
                style.accent,
            )))
            .draw(frame)?;
        draw_scaled_text(
            frame,
            &metric.label,
            Point::new(x + 24, y + 54),
            1,
            ResolvedStyle::color(style.muted),
        )?;
        draw_scaled_text(
            frame,
            &metric.value,
            Point::new(x + 24, y + 122),
            if columns == 2 { 4 } else { 3 },
            ResolvedStyle::color(style.ink),
        )?;
        draw_scaled_text(
            frame,
            &metric.detail,
            Point::new(x + 24, y + height - 68),
            1,
            ResolvedStyle::color(style.muted),
        )?;
        Rectangle::new(
            Point::new(x + 24, y + height - 28),
            Size::new((width - 48) as u32, 2),
        )
        .into_styled(PrimitiveStyle::with_fill(ResolvedStyle::color(
            style.stroke,
        )))
        .draw(frame)?;
        zones.push(metric_touch_zone(
            Rectangle::new(Point::new(x, y), Size::new(width as u32, height as u32)),
            index,
        ));
    }
    Ok(())
}

fn render_styled_detail(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    style: ResolvedStyle,
    zones: &mut Vec<TouchZone>,
) -> Result<(), Infallible> {
    draw_scaled_text(
        frame,
        "DASHBOARD DATA",
        Point::new(64, 238),
        2,
        ResolvedStyle::color(style.ink),
    )?;
    render_metric_rows_region(frame, model, style, 306, 816, zones)
}

fn render_styled_settings(
    frame: &mut Gray4FrameBuffer,
    style: ResolvedStyle,
) -> Result<(), Infallible> {
    draw_scaled_text(
        frame,
        "DEVICE SETTINGS",
        Point::new(64, 238),
        2,
        ResolvedStyle::color(style.ink),
    )?;
    let rows = [
        ("Dashboard API", "HTTP dashboard endpoint"),
        ("Touch", "GT911 multi-touch enabled"),
        ("Display", "Native 16-level grayscale"),
        ("Recovery", "OpenDisplay rollback slot preserved"),
    ];
    for (index, (label, value)) in rows.iter().enumerate() {
        let y = 358 + index as i32 * 180;
        Rectangle::new(Point::new(64, y - 22), Size::new(1744, 132))
            .into_styled(
                PrimitiveStyleBuilder::new()
                    .fill_color(ResolvedStyle::color(style.card_fill))
                    .stroke_color(ResolvedStyle::color(style.stroke))
                    .stroke_width(2)
                    .build(),
            )
            .draw(frame)?;
        draw_scaled_text(
            frame,
            label,
            Point::new(104, y + 12),
            2,
            ResolvedStyle::color(style.muted),
        )?;
        draw_scaled_text(
            frame,
            value,
            Point::new(650, y),
            3,
            ResolvedStyle::color(style.ink),
        )?;
    }
    Ok(())
}

fn render_styled_ramp(
    frame: &mut Gray4FrameBuffer,
    style: ResolvedStyle,
) -> Result<(), Infallible> {
    const BAND_WIDTH: u32 = E1003_WIDTH / 16;
    for level in 0..16_u8 {
        Rectangle::new(
            Point::new(i32::from(level) * BAND_WIDTH as i32, 1148),
            Size::new(BAND_WIDTH, 22),
        )
        .into_styled(PrimitiveStyle::with_fill(Gray4::new(level)))
        .draw(frame)?;
    }
    Rectangle::new(Point::new(0, 1146), Size::new(E1003_WIDTH, 2))
        .into_styled(PrimitiveStyle::with_fill(ResolvedStyle::color(
            style.stroke,
        )))
        .draw(frame)?;
    Ok(())
}

struct ModalView<'a> {
    title: &'a str,
    value: &'a str,
    body: &'a str,
    detail: &'a str,
    dismiss_label: &'a str,
    tone: u8,
}

fn resolve_modal(model: &DashboardModel) -> Option<ModalView<'_>> {
    match model.active_modal? {
        DashboardModalState::Metric(index) => {
            let metric = model.metrics.get(usize::from(index))?;
            let modal = metric.modal.as_ref();
            Some(ModalView {
                title: nonempty_or(modal.map(|value| value.title.as_str()), &metric.label),
                value: &metric.value,
                body: nonempty_or(modal.map(|value| value.body.as_str()), &metric.detail),
                detail: modal.map_or("", |value| value.detail.as_str()),
                dismiss_label: nonempty_or(
                    modal.map(|value| value.dismiss_label.as_str()),
                    "CLOSE",
                ),
                tone: modal.and_then(|value| value.tone).unwrap_or(metric.tone),
            })
        }
        DashboardModalState::Widget(index) => {
            let widget = model.style.widgets.get(usize::from(index))?;
            let modal = widget.modal.as_ref();
            Some(ModalView {
                title: nonempty_or(modal.map(|value| value.title.as_str()), "WIDGET DETAIL"),
                value: "",
                body: nonempty_or(modal.map(|value| value.body.as_str()), &widget.text),
                detail: modal.map_or("", |value| value.detail.as_str()),
                dismiss_label: nonempty_or(
                    modal.map(|value| value.dismiss_label.as_str()),
                    "CLOSE",
                ),
                tone: modal
                    .and_then(|value| value.tone)
                    .or(widget.fill_gray)
                    .unwrap_or(12),
            })
        }
    }
}

fn nonempty_or<'a>(value: Option<&'a str>, fallback: &'a str) -> &'a str {
    value.filter(|value| !value.is_empty()).unwrap_or(fallback)
}

fn render_modal(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    zones: &mut Vec<TouchZone>,
) -> Result<(), Infallible> {
    let Some(modal) = resolve_modal(model) else {
        return Ok(());
    };

    const TAB_TOP: i32 = 1260;
    const CARD_LEFT: i32 = MODAL_CARD_DAMAGE.x as i32;
    const CARD_TOP: i32 = MODAL_CARD_DAMAGE.y as i32;
    const CARD_WIDTH: u32 = MODAL_CARD_DAMAGE.width;
    const CARD_HEIGHT: u32 = MODAL_CARD_DAMAGE.height;
    const CARD_RIGHT: i32 = CARD_LEFT + CARD_WIDTH as i32;
    const CARD_BOTTOM: i32 = CARD_TOP + CARD_HEIGHT as i32;
    let card = Rectangle::new(
        Point::new(CARD_LEFT, CARD_TOP),
        Size::new(CARD_WIDTH, CARD_HEIGHT),
    );
    let close = Rectangle::new(Point::new(920, 858), Size::new(352, 56));
    // The dashboard remains visible around the modal. Every modal primitive is
    // clipped to `card`, making MODAL_CARD_DAMAGE an exact conservative bound
    // even for maximum-length valid titles and metric values.
    let mut clipped_card = frame.clipped(&card);
    card.into_styled(
        PrimitiveStyleBuilder::new()
            .fill_color(Gray4::WHITE)
            .stroke_color(Gray4::BLACK)
            .stroke_width(8)
            .build(),
    )
    .draw(&mut clipped_card)?;
    Rectangle::new(Point::new(CARD_LEFT, CARD_TOP), Size::new(16, CARD_HEIGHT))
        .into_styled(PrimitiveStyle::with_fill(Gray4::new(modal.tone.min(15))))
        .draw(&mut clipped_card)?;

    draw_scaled_text(
        &mut clipped_card,
        "DETAIL",
        Point::new(596, 490),
        1,
        Gray4::new(5),
    )?;
    let title_scale = if modal.title.chars().count() <= 33 {
        2
    } else {
        1
    };
    draw_scaled_text(
        &mut clipped_card,
        modal.title,
        Point::new(596, 526),
        title_scale,
        Gray4::BLACK,
    )?;
    let mut body_top = 614;
    if !modal.value.is_empty() {
        let value_scale = match modal.value.chars().count() {
            0..=21 => 3,
            22..=33 => 2,
            _ => 1,
        };
        draw_scaled_text(
            &mut clipped_card,
            modal.value,
            Point::new(596, 578),
            value_scale,
            Gray4::BLACK,
        )?;
        body_top = 674;
    }
    for (line, text) in wrap_text(modal.body, 66, 4).iter().enumerate() {
        draw_scaled_text(
            &mut clipped_card,
            text,
            Point::new(596, body_top + line as i32 * 25),
            1,
            Gray4::new(2),
        )?;
    }
    for (line, text) in wrap_text(modal.detail, 66, 2).iter().enumerate() {
        draw_scaled_text(
            &mut clipped_card,
            text,
            Point::new(596, 788 + line as i32 * 25),
            1,
            Gray4::new(5),
        )?;
    }
    draw_scaled_text(
        &mut clipped_card,
        "Tap outside to dismiss",
        Point::new(596, 830),
        1,
        Gray4::new(6),
    )?;

    close
        .into_styled(
            PrimitiveStyleBuilder::new()
                .fill_color(Gray4::new(1))
                .stroke_color(Gray4::BLACK)
                .stroke_width(3)
                .build(),
        )
        .draw(&mut clipped_card)?;
    let dismiss_scale = if modal.dismiss_label.chars().count() <= 16 {
        2
    } else {
        1
    };
    let dismiss_width = modal.dismiss_label.chars().count() as i32 * 10 * dismiss_scale as i32;
    let mut clipped_close = clipped_card.clipped(&close);
    draw_scaled_text(
        &mut clipped_close,
        modal.dismiss_label,
        Point::new(
            close.center().x - dismiss_width / 2,
            close.center().y - 10 * dismiss_scale as i32,
        ),
        dismiss_scale,
        Gray4::WHITE,
    )?;

    // A modal is exclusive: only the persistent bottom tabs, explicit close,
    // and backdrop dismissal survive. Keeping close before backdrop preserves
    // deterministic first-match hit-test priority.
    zones.retain(|zone| {
        zone.bounds.top_left.y >= TAB_TOP && matches!(zone.action, TouchAction::Navigate(_))
    });
    zones.push(TouchZone {
        bounds: close,
        action: TouchAction::CloseModal,
    });
    // Backdrop means outside the card. Four non-overlapping strips keep taps
    // on modal content inert while making the still-visible dashboard around it
    // easy to dismiss.
    for bounds in [
        Rectangle::new(Point::zero(), Size::new(E1003_WIDTH, CARD_TOP as u32)),
        Rectangle::new(
            Point::new(0, CARD_BOTTOM),
            Size::new(E1003_WIDTH, (TAB_TOP - CARD_BOTTOM) as u32),
        ),
        Rectangle::new(
            Point::new(0, CARD_TOP),
            Size::new(CARD_LEFT as u32, CARD_HEIGHT),
        ),
        Rectangle::new(
            Point::new(CARD_RIGHT, CARD_TOP),
            Size::new((E1003_WIDTH as i32 - CARD_RIGHT) as u32, CARD_HEIGHT),
        ),
    ] {
        zones.push(TouchZone {
            bounds,
            action: TouchAction::CloseModal,
        });
    }
    Ok(())
}

fn wrap_text(text: &str, maximum_chars: usize, maximum_lines: usize) -> Vec<String> {
    if maximum_chars == 0 || maximum_lines == 0 || text.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        if lines.len() >= maximum_lines {
            break;
        }
        if paragraph.is_empty() {
            lines.push(String::new());
            continue;
        }
        let mut current = String::new();
        for word in paragraph.split_whitespace() {
            let word_chars = word.chars().count();
            let current_chars = current.chars().count();
            if !current.is_empty() && current_chars + 1 + word_chars > maximum_chars {
                lines.push(core::mem::take(&mut current));
                if lines.len() >= maximum_lines {
                    break;
                }
            }
            if word_chars <= maximum_chars {
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(word);
                continue;
            }
            if !current.is_empty() {
                lines.push(core::mem::take(&mut current));
            }
            let mut chunk = String::new();
            for character in word.chars() {
                chunk.push(character);
                if chunk.chars().count() == maximum_chars {
                    lines.push(core::mem::take(&mut chunk));
                    if lines.len() >= maximum_lines {
                        break;
                    }
                }
            }
            current = chunk;
            if lines.len() >= maximum_lines {
                break;
            }
        }
        if !current.is_empty() && lines.len() < maximum_lines {
            lines.push(current);
        }
    }
    lines
}

fn render_styled_tabs(
    frame: &mut Gray4FrameBuffer,
    active: DashboardPage,
    style: ResolvedStyle,
) -> Result<Vec<TouchZone>, Infallible> {
    let tabs = [
        (DashboardPage::Overview, "OVERVIEW"),
        (DashboardPage::Detail, "DETAIL"),
        (DashboardPage::Settings, "SETTINGS"),
    ];
    let mut zones = Vec::with_capacity(tabs.len());
    for (index, (page, label)) in tabs.iter().copied().enumerate() {
        let bounds = Rectangle::new(
            Point::new(index as i32 * 624, STYLED_TABS_TOP),
            Size::new(624, E1003_HEIGHT - STYLED_TABS_TOP as u32),
        );
        let selected = page == active;
        bounds
            .into_styled(
                PrimitiveStyleBuilder::new()
                    .fill_color(ResolvedStyle::color(if selected {
                        style.tab_active
                    } else {
                        style.tab_idle
                    }))
                    .stroke_color(ResolvedStyle::color(style.stroke))
                    .stroke_width(2)
                    .build(),
            )
            .draw(frame)?;
        draw_scaled_text(
            frame,
            label,
            Point::new(bounds.center().x - label.len() as i32 * 20, 1304),
            2,
            ResolvedStyle::color(if selected {
                style.tab_active_ink
            } else {
                style.tab_idle_ink
            }),
        )?;
        zones.push(TouchZone {
            bounds,
            action: TouchAction::Navigate(page),
        });
    }
    Ok(zones)
}

fn render_gray_ramp(frame: &mut Gray4FrameBuffer) -> Result<(), Infallible> {
    const BAND_WIDTH: u32 = E1003_WIDTH / 16;
    for level in 0..16_u8 {
        Rectangle::new(
            Point::new(i32::from(level) * BAND_WIDTH as i32, 1152),
            Size::new(BAND_WIDTH, 24),
        )
        .into_styled(PrimitiveStyle::with_fill(Gray4::new(level)))
        .draw(frame)?;
    }
    Ok(())
}

fn render_metrics(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    zones: &mut Vec<TouchZone>,
) -> Result<(), Infallible> {
    const CARD_W: u32 = 822;
    const CARD_H: u32 = 388;
    const LEFT: i32 = 76;
    const TOP: i32 = 238;
    const GAP_X: i32 = 76;
    const GAP_Y: i32 = 58;

    for (index, metric) in model.metrics.iter().take(4).enumerate() {
        let column = index % 2;
        let row = index / 2;
        let top_left = Point::new(
            LEFT + column as i32 * (CARD_W as i32 + GAP_X),
            TOP + row as i32 * (CARD_H as i32 + GAP_Y),
        );
        let bounds = Rectangle::new(top_left, Size::new(CARD_W, CARD_H));
        let style = PrimitiveStyleBuilder::new()
            .fill_color(Gray4::new(metric.tone.min(15)))
            .stroke_color(Gray4::new(3))
            .stroke_width(3)
            .build();
        RoundedRectangle::with_equal_corners(bounds, Size::new(30, 30))
            .into_styled(style)
            .draw(frame)?;
        draw_scaled_text(
            frame,
            &metric.label,
            top_left + Point::new(44, 42),
            2,
            Gray4::new(2),
        )?;
        draw_scaled_text(
            frame,
            &metric.value,
            top_left + Point::new(44, 126),
            4,
            Gray4::BLACK,
        )?;
        draw_scaled_text(
            frame,
            &metric.detail,
            top_left + Point::new(48, 309),
            2,
            Gray4::new(4),
        )?;
        zones.push(metric_touch_zone(bounds, index));
    }
    Ok(())
}

fn render_detail(
    frame: &mut Gray4FrameBuffer,
    model: &DashboardModel,
    zones: &mut Vec<TouchZone>,
) -> Result<(), Infallible> {
    draw_scaled_text(
        frame,
        "DASHBOARD DATA",
        Point::new(76, 252),
        3,
        Gray4::BLACK,
    )?;
    let mut y = 370;
    for (index, metric) in model.metrics.iter().take(8).enumerate() {
        let bounds = Rectangle::new(Point::new(76, y - 28), Size::new(1720, 126));
        bounds
            .into_styled(PrimitiveStyle::with_fill(Gray4::new(metric.tone.min(15))))
            .draw(frame)?;
        draw_scaled_text(frame, &metric.label, Point::new(112, y), 2, Gray4::new(2))?;
        draw_scaled_text(
            frame,
            &metric.value,
            Point::new(690, y - 8),
            3,
            Gray4::BLACK,
        )?;
        zones.push(metric_touch_zone(bounds, index));
        draw_scaled_text(frame, &metric.detail, Point::new(1320, y), 2, Gray4::new(3))?;
        y += 142;
        if y > 1100 {
            break;
        }
    }
    Ok(())
}

fn render_settings(frame: &mut Gray4FrameBuffer) -> Result<(), Infallible> {
    draw_scaled_text(
        frame,
        "DEVICE SETTINGS",
        Point::new(76, 252),
        3,
        Gray4::BLACK,
    )?;
    let rows = [
        ("Dashboard API", "http://192.168.71.1/"),
        ("Touch", "GT911 multi-touch enabled"),
        ("Display", "Native 16-level grayscale"),
        ("Recovery", "OpenDisplay rollback slot preserved"),
    ];
    for (index, (label, value)) in rows.iter().enumerate() {
        let y = 390 + index as i32 * 178;
        draw_scaled_text(frame, label, Point::new(104, y), 2, Gray4::new(4))?;
        draw_scaled_text(frame, value, Point::new(650, y - 10), 3, Gray4::BLACK)?;
        Rectangle::new(Point::new(76, y + 70), Size::new(1720, 3))
            .into_styled(PrimitiveStyle::with_fill(Gray4::new(9)))
            .draw(frame)?;
    }
    Ok(())
}

fn render_tabs(
    frame: &mut Gray4FrameBuffer,
    active: DashboardPage,
) -> Result<Vec<TouchZone>, Infallible> {
    let tabs = [
        (DashboardPage::Overview, "OVERVIEW"),
        (DashboardPage::Detail, "DETAIL"),
        (DashboardPage::Settings, "SETTINGS"),
    ];
    let mut zones = Vec::with_capacity(tabs.len());
    for (index, (page, label)) in tabs.iter().copied().enumerate() {
        let bounds = Rectangle::new(
            Point::new(index as i32 * 624, 1260),
            Size::new(624, E1003_HEIGHT - 1260),
        );
        let fill = if page == active {
            Gray4::new(1)
        } else {
            Gray4::new(12)
        };
        bounds
            .into_styled(PrimitiveStyle::with_fill(fill))
            .draw(frame)?;
        draw_scaled_text(
            frame,
            label,
            Point::new(bounds.center().x - label.len() as i32 * 20, 1304),
            2,
            if page == active {
                Gray4::WHITE
            } else {
                Gray4::BLACK
            },
        )?;
        zones.push(TouchZone {
            bounds,
            action: TouchAction::Navigate(page),
        });
    }
    Ok(zones)
}

fn draw_scaled_text<D>(
    target: &mut D,
    text: &str,
    position: Point,
    scale: u32,
    color: Gray4,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Gray4>,
{
    let mut scaled = ScaledTarget { target, scale };
    let character_style = MonoTextStyleBuilder::new()
        .font(&FONT_10X20)
        .text_color(color)
        .build();
    let text_style = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Left)
        .build();
    Text::with_text_style(
        text,
        Point::new(position.x / scale as i32, position.y / scale as i32),
        character_style,
        text_style,
    )
    .draw(&mut scaled)
    .map(|_| ())
}

struct ScaledTarget<'a, D> {
    target: &'a mut D,
    scale: u32,
}

impl<D> Dimensions for ScaledTarget<'_, D>
where
    D: DrawTarget,
{
    fn bounding_box(&self) -> Rectangle {
        let bounds = self.target.bounding_box();
        let scale = self.scale as i32;
        Rectangle::new(
            Point::new(bounds.top_left.x / scale, bounds.top_left.y / scale),
            Size::new(
                bounds.size.width.div_ceil(self.scale),
                bounds.size.height.div_ceil(self.scale),
            ),
        )
    }
}

impl<D> DrawTarget for ScaledTarget<'_, D>
where
    D: DrawTarget,
{
    type Color = D::Color;
    type Error = D::Error;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        let scale = self.scale as i32;
        for Pixel(point, color) in pixels {
            let origin = Point::new(point.x * scale, point.y * scale);
            let area = Rectangle::new(origin, Size::new(self.scale, self.scale));
            self.target
                .draw_iter(area.points().map(|point| Pixel(point, color)))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_pixel_diff_within(
        before: &Gray4FrameBuffer,
        after: &Gray4FrameBuffer,
        damage: Option<DamageRect>,
    ) -> usize {
        let mut changed_pixels = 0;
        for (index, (&before_byte, &after_byte)) in
            before.as_bytes().iter().zip(after.as_bytes()).enumerate()
        {
            let y = (index / (E1003_WIDTH as usize / 2)) as u32;
            let x = ((index % (E1003_WIDTH as usize / 2)) * 2) as u32;
            for (offset, mask) in [(0, 0xf0), (1, 0x0f)] {
                if before_byte & mask == after_byte & mask {
                    continue;
                }
                changed_pixels += 1;
                assert!(
                    damage.is_some_and(|bounds| bounds.contains(x + offset, y)),
                    "pixel ({},{y}) changed outside damage {damage:?}",
                    x + offset,
                );
            }
        }
        if damage.is_none() {
            assert_eq!(changed_pixels, 0);
        }
        changed_pixels
    }

    #[test]
    fn damage_rect_clips_unions_and_aligns_packed_gray4_safely() {
        assert_eq!(
            DamageRect::new(1, 7, 2, 3).align_gray4(),
            Some(DamageRect::new(0, 7, 4, 3))
        );
        assert_eq!(
            DamageRect::new(E1003_WIDTH - 1, E1003_HEIGHT - 1, 99, 99).align_gray4(),
            Some(DamageRect::new(E1003_WIDTH - 2, E1003_HEIGHT - 1, 2, 1,))
        );
        assert_eq!(
            DamageRect::new(E1003_WIDTH, 0, 10, 10).clip_to_display(),
            None
        );
        assert_eq!(DamageRect::new(0, 0, 0, 10).align_gray4(), None);
        assert_eq!(
            DamageRect::new(u32::MAX - 4, u32::MAX - 4, 20, 20).clip_to_display(),
            None
        );

        let left = DamageRect::new(10, 20, 30, 40);
        let right = DamageRect::new(38, 8, 20, 20);
        assert_eq!(left.union(right), DamageRect::new(10, 8, 48, 52));
        assert_eq!(left.union(DamageRect::new(99, 99, 0, 2)), left);
        assert!(DamageRect::FULL_SCREEN.is_full_screen());
        assert_eq!(
            DamageRect::FULL_SCREEN.align_gray4(),
            Some(DamageRect::FULL_SCREEN)
        );

        // Keep the modal small enough that its requested native Gray4 payload
        // is only 184,320 bytes before the driver's 32-pixel X alignment.
        assert_eq!(MODAL_CARD_DAMAGE, DamageRect::new(552, 462, 768, 480));
        assert_eq!(MODAL_CARD_DAMAGE.align_gray4(), Some(MODAL_CARD_DAMAGE));
        assert_eq!(
            MODAL_CARD_DAMAGE.width / 2 * MODAL_CARD_DAMAGE.height,
            184_320
        );
    }

    #[test]
    fn default_dashboard_renders_all_sixteen_gray_levels() {
        let mut frame = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        let zones = DashboardRenderer::render(&mut frame, &DashboardModel::default()).unwrap();
        assert_eq!(zones.len(), 9);
        assert_eq!(zones[3].action, TouchAction::OpenMetric(0));
        assert_eq!(
            zones[7].action,
            TouchAction::Navigate(DashboardPage::Detail)
        );
        assert_eq!(
            zones[8].action,
            TouchAction::Navigate(DashboardPage::Detail)
        );
        assert!(zones[7].bounds.contains(Point::new(1600, 160)));
        for level in 0..16_u8 {
            let x = i32::from(level) * (E1003_WIDTH / 16) as i32 + (E1003_WIDTH / 16 / 2) as i32;
            assert_eq!(frame.pixel(Point::new(x, 1164)), Some(Gray4::new(level)));
        }
    }

    #[test]
    fn page_affordances_name_the_interactive_element() {
        assert_eq!(touch_affordance(DashboardPage::Overview), "TAP A CARD");
        assert_eq!(touch_affordance(DashboardPage::Detail), "TAP A ROW");
        assert_eq!(touch_affordance(DashboardPage::Settings), "TAP A TAB");
    }

    #[test]
    fn touch_and_hardware_buttons_change_pages_only_when_needed() {
        let mut model = DashboardModel::default();
        let zones = [TouchZone {
            bounds: Rectangle::new(Point::new(624, 1260), Size::new(624, 144)),
            action: TouchAction::Navigate(DashboardPage::Detail),
        }];
        assert_eq!(
            model.handle(DashboardEvent::Touch { x: 700, y: 1300 }, &zones),
            DashboardAction::Redraw
        );
        assert_eq!(model.page, DashboardPage::Detail);
        assert_eq!(
            model.handle(DashboardEvent::Button(1), &zones),
            DashboardAction::None
        );
        assert_eq!(
            model.handle(DashboardEvent::Button(2), &zones),
            DashboardAction::Redraw
        );
        assert_eq!(model.page, DashboardPage::Settings);
    }

    #[test]
    fn event_damage_preserves_legacy_actions_and_classifies_modal_and_tabs() {
        let mut model = DashboardModel::default();
        let mut frame = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        let zones = DashboardRenderer::render(&mut frame, &model).unwrap();
        let metric_zone = *zones
            .iter()
            .find(|zone| zone.action == TouchAction::OpenMetric(0))
            .unwrap();
        let metric_touch = DashboardEvent::Touch {
            x: metric_zone.bounds.center().x as u16,
            y: metric_zone.bounds.center().y as u16,
        };

        let mut legacy = model.clone();
        let mut damage_aware = model.clone();
        let legacy_action = legacy.handle(metric_touch, &zones);
        let update = damage_aware.handle_with_damage(metric_touch, &zones);
        assert_eq!(update.action, legacy_action);
        assert_eq!(damage_aware, legacy);
        assert_eq!(update.damage, Some(MODAL_CARD_DAMAGE));

        let previous = model.clone();
        let update = model.handle_with_damage(metric_touch, &zones);
        assert_eq!(
            update.damage,
            DashboardRenderer::damage_for_transition(&previous, &model)
        );

        // Explicit close/backdrop actions damage the same clipped card.
        let modal_zones = DashboardRenderer::render(&mut frame, &model).unwrap();
        let close = *modal_zones
            .iter()
            .find(|zone| zone.action == TouchAction::CloseModal)
            .unwrap();
        let mut explicitly_closed = model.clone();
        let update = explicitly_closed.handle_with_damage(
            DashboardEvent::Touch {
                x: close.bounds.center().x as u16,
                y: close.bounds.center().y as u16,
            },
            &modal_zones,
        );
        assert_eq!(update.action, DashboardAction::Redraw);
        assert_eq!(update.damage, Some(MODAL_CARD_DAMAGE));
        assert_eq!(explicitly_closed.active_modal, None);

        // The already-active tab dismisses a modal without repainting tabs.
        let overview = *modal_zones
            .iter()
            .find(|zone| zone.action == TouchAction::Navigate(DashboardPage::Overview))
            .unwrap();
        let update = model.handle_with_damage(
            DashboardEvent::Touch {
                x: overview.bounds.center().x as u16,
                y: overview.bounds.center().y as u16,
            },
            &modal_zones,
        );
        assert_eq!(update.action, DashboardAction::Redraw);
        assert_eq!(update.damage, Some(MODAL_CARD_DAMAGE));

        let mut modal_to_other_page = previous.clone();
        modal_to_other_page.active_modal = Some(DashboardModalState::Metric(0));
        let update = modal_to_other_page.handle_with_damage(DashboardEvent::Button(2), &[]);
        assert_eq!(update.action, DashboardAction::Redraw);
        assert_eq!(update.damage, Some(DamageRect::FULL_SCREEN));
        assert_eq!(modal_to_other_page.active_modal, None);

        // Selecting the active tab without a modal changes no pixels.
        let update = model.handle_with_damage(DashboardEvent::Button(0), &[]);
        assert_eq!(
            update,
            DashboardUpdate {
                action: DashboardAction::None,
                damage: None,
            }
        );

        let update = model.handle_with_damage(DashboardEvent::Button(2), &[]);
        assert_eq!(update.action, DashboardAction::Redraw);
        assert_eq!(update.damage, Some(DamageRect::FULL_SCREEN));
        assert_eq!(model.page, DashboardPage::Settings);

        let update = model.handle_with_damage(DashboardEvent::Button(99), &[]);
        assert_eq!(update.action, DashboardAction::None);
        assert_eq!(update.damage, None);
    }

    #[test]
    fn dashboard_model_round_trips_json() {
        let model = DashboardModel::default();
        let json = serde_json::to_string(&model).unwrap();
        assert_eq!(
            serde_json::from_str::<DashboardModel>(&json).unwrap(),
            model
        );
    }

    #[test]
    fn legacy_json_defaults_to_classic_and_keeps_wire_shape() {
        let json = r#"{
            "title":"Legacy",
            "subtitle":"No style field",
            "metrics":[],
            "page":"overview",
            "status":"Ready"
        }"#;
        let model: DashboardModel = serde_json::from_str(json).unwrap();
        assert!(model.style.is_default());
        let encoded = serde_json::to_string(&model).unwrap();
        assert!(!encoded.contains("\"style\""));

        let mut first = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        let mut second = Gray4FrameBuffer::try_new(Gray4::BLACK).unwrap();
        DashboardRenderer::render(&mut first, &model).unwrap();
        DashboardRenderer::render(&mut second, &model).unwrap();
        assert_eq!(first.as_bytes(), second.as_bytes());
    }

    #[test]
    fn every_preset_is_deterministic_distinct_and_gray4_bounded() {
        let mut fingerprints = Vec::new();
        for preset in DashboardPreset::ALL {
            let model = DashboardModel {
                style: DashboardStyle::preset(preset),
                ..DashboardModel::default()
            };
            let mut first = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
            let mut second = Gray4FrameBuffer::try_new(Gray4::BLACK).unwrap();
            let first_zones = DashboardRenderer::render(&mut first, &model).unwrap();
            let second_zones = DashboardRenderer::render(&mut second, &model).unwrap();
            assert_eq!(
                first.as_bytes(),
                second.as_bytes(),
                "{} is not deterministic",
                preset.slug()
            );
            assert_eq!(first_zones, second_zones);
            assert!(first_zones.len() >= 4);
            assert_eq!(
                first_zones[0].action,
                TouchAction::Navigate(DashboardPage::Overview)
            );
            assert_eq!(
                first_zones[1].action,
                TouchAction::Navigate(DashboardPage::Detail)
            );
            assert_eq!(
                first_zones[2].action,
                TouchAction::Navigate(DashboardPage::Settings)
            );

            let mut used = [false; 16];
            let mut fingerprint = 0xcbf29ce484222325_u64;
            for byte in first.as_bytes() {
                let high = byte >> 4;
                let low = byte & 0x0f;
                assert!(high <= 15 && low <= 15);
                used[usize::from(high)] = true;
                used[usize::from(low)] = true;
                fingerprint ^= u64::from(*byte);
                fingerprint = fingerprint.wrapping_mul(0x100000001b3);
            }
            assert!(used.into_iter().filter(|used| *used).count() >= 2);
            assert!(
                !fingerprints.contains(&fingerprint),
                "{} rendered the same pixels as another preset",
                preset.slug()
            );
            fingerprints.push(fingerprint);
        }
        assert_eq!(fingerprints.len(), DashboardPreset::ALL.len());
    }

    #[test]
    fn modal_damage_contains_every_changed_pixel_for_every_preset_and_page() {
        let pages = [
            DashboardPage::Overview,
            DashboardPage::Detail,
            DashboardPage::Settings,
        ];
        for preset in DashboardPreset::ALL {
            for page in pages {
                let mut closed = DashboardModel {
                    page,
                    style: DashboardStyle::preset(preset),
                    ..DashboardModel::default()
                };
                // Exercise the clipping contract with every bounded field at
                // its maximum valid ASCII byte length.
                closed.metrics[0].value = "V".repeat(MAX_METRIC_VALUE_BYTES);
                closed.metrics[0].modal = Some(DashboardModal {
                    title: "T".repeat(MAX_MODAL_TITLE_BYTES),
                    body: "B".repeat(MAX_MODAL_BODY_BYTES),
                    detail: "D".repeat(MAX_MODAL_DETAIL_BYTES),
                    dismiss_label: "C".repeat(MAX_MODAL_DISMISS_LABEL_BYTES),
                    tone: Some(15),
                });
                closed.validate().unwrap();
                let mut open = closed.clone();
                open.active_modal = Some(DashboardModalState::Metric(0));

                let damage = DashboardRenderer::damage_for_transition(&closed, &open);
                assert_eq!(damage, Some(MODAL_CARD_DAMAGE));
                assert_eq!(damage.and_then(DamageRect::align_gray4), damage);

                let mut closed_frame =
                    Gray4FrameBuffer::try_new(Gray4::new((page as u8 + 3) & 0x0f)).unwrap();
                let mut open_frame = Gray4FrameBuffer::try_new(Gray4::new(7)).unwrap();
                DashboardRenderer::render(&mut closed_frame, &closed).unwrap();
                DashboardRenderer::render(&mut open_frame, &open).unwrap();
                assert!(
                    assert_pixel_diff_within(&closed_frame, &open_frame, damage) > 0,
                    "{} {page:?} modal rendered no pixels",
                    preset.slug()
                );
                assert!(
                    assert_pixel_diff_within(
                        &open_frame,
                        &closed_frame,
                        DashboardRenderer::damage_for_transition(&open, &closed),
                    ) > 0
                );

                for next_page in pages {
                    if next_page == page {
                        continue;
                    }
                    let mut next = closed.clone();
                    next.page = next_page;
                    assert_eq!(
                        DashboardRenderer::damage_for_transition(&closed, &next),
                        Some(DamageRect::FULL_SCREEN)
                    );
                }
            }
        }
    }

    #[test]
    fn custom_widget_damage_is_exact_for_modal_and_full_for_content_changes() {
        let closed: DashboardModel =
            serde_json::from_str(include_str!("../presets/custom-command-center.json")).unwrap();
        let widget_index = closed
            .style
            .widgets
            .iter()
            .position(|widget| widget.modal.is_some())
            .unwrap();
        let mut open = closed.clone();
        open.active_modal = Some(DashboardModalState::Widget(widget_index as u8));

        let mut closed_frame = Gray4FrameBuffer::try_new(Gray4::BLACK).unwrap();
        let mut open_frame = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        DashboardRenderer::render(&mut closed_frame, &closed).unwrap();
        DashboardRenderer::render(&mut open_frame, &open).unwrap();
        let damage = DashboardRenderer::damage_for_transition(&closed, &open);
        assert_eq!(damage, Some(MODAL_CARD_DAMAGE));
        assert!(assert_pixel_diff_within(&closed_frame, &open_frame, damage) > 0);

        let mut changed_widget = closed.clone();
        changed_widget.style.widgets[widget_index].text.push('!');
        assert_eq!(
            DashboardRenderer::damage_for_transition(&closed, &changed_widget),
            Some(DamageRect::FULL_SCREEN)
        );

        // Unresolvable transient state currently draws nothing, but remains on
        // the conservative full-screen path so future behavior stays safe.
        let mut invalid = closed.clone();
        invalid.active_modal = Some(DashboardModalState::Widget(u8::MAX));
        assert_eq!(
            DashboardRenderer::damage_for_transition(&closed, &invalid),
            Some(DamageRect::FULL_SCREEN)
        );
        let mut invalid_frame = Gray4FrameBuffer::try_new(Gray4::new(5)).unwrap();
        DashboardRenderer::render(&mut invalid_frame, &invalid).unwrap();
        assert_eq!(
            assert_pixel_diff_within(&closed_frame, &invalid_frame, Some(DamageRect::FULL_SCREEN),),
            0
        );
    }

    #[test]
    fn all_example_json_models_validate_and_render() {
        let examples = [
            include_str!("../presets/classic.json"),
            include_str!("../presets/executive.json"),
            include_str!("../presets/industrial.json"),
            include_str!("../presets/newspaper.json"),
            include_str!("../presets/terminal.json"),
            include_str!("../presets/minimal.json"),
            include_str!("../presets/blueprint.json"),
            include_str!("../presets/accessibility.json"),
            include_str!("../presets/custom-command-center.json"),
        ];
        for json in examples {
            let model: DashboardModel = serde_json::from_str(json).unwrap();
            model.validate().unwrap();
            let mut frame = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
            let zones = DashboardRenderer::render(&mut frame, &model).unwrap();
            assert!(zones.len() >= 4);
            for zone in zones {
                assert!(zone.bounds.top_left.x >= 0);
                assert!(zone.bounds.top_left.y >= 0);
                assert!(
                    zone.bounds.top_left.x + zone.bounds.size.width as i32 <= E1003_WIDTH as i32
                );
                assert!(
                    zone.bounds.top_left.y + zone.bounds.size.height as i32 <= E1003_HEIGHT as i32
                );
            }
        }
    }

    #[test]
    fn custom_widget_modal_navigation_and_content_fallback_use_existing_events() {
        let mut model: DashboardModel =
            serde_json::from_str(include_str!("../presets/custom-command-center.json")).unwrap();
        let mut frame = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        let zones = DashboardRenderer::render(&mut frame, &model).unwrap();
        assert_eq!(
            zones[0].action,
            TouchAction::Navigate(DashboardPage::Overview)
        );
        assert_eq!(
            model.handle(DashboardEvent::Touch { x: 200, y: 500 }, &zones),
            DashboardAction::Redraw
        );
        assert_eq!(model.active_modal, Some(DashboardModalState::Metric(0)));
        let zones = DashboardRenderer::render(&mut frame, &model).unwrap();
        assert_eq!(
            model.handle(DashboardEvent::Touch { x: 10, y: 10 }, &zones),
            DashboardAction::Redraw
        );
        assert_eq!(model.active_modal, None);

        let zones = DashboardRenderer::render(&mut frame, &model).unwrap();
        assert_eq!(
            model.handle(DashboardEvent::Touch { x: 1200, y: 700 }, &zones),
            DashboardAction::Redraw
        );
        assert_eq!(model.page, DashboardPage::Detail);
        let zones = DashboardRenderer::render(&mut frame, &model).unwrap();
        assert_eq!(
            model.handle(DashboardEvent::Touch { x: 10, y: 700 }, &zones),
            DashboardAction::Redraw
        );
        assert_eq!(model.page, DashboardPage::Overview);
    }

    #[test]
    fn metric_modal_is_exclusive_dismissible_and_keeps_tabs_live() {
        let mut model = DashboardModel::default();
        let mut frame = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        let zones = DashboardRenderer::render(&mut frame, &model).unwrap();
        let outside_pixel = frame.pixel(Point::new(10, 10));
        let metric = zones
            .iter()
            .find(|zone| zone.action == TouchAction::OpenMetric(0))
            .unwrap();
        let center = metric.bounds.center();
        assert_eq!(
            model.handle(
                DashboardEvent::Touch {
                    x: center.x as u16,
                    y: center.y as u16,
                },
                &zones,
            ),
            DashboardAction::Redraw
        );
        assert_eq!(model.active_modal, Some(DashboardModalState::Metric(0)));

        let zones = DashboardRenderer::render(&mut frame, &model).unwrap();
        assert_eq!(zones.len(), 8);
        assert!(matches!(zones[0].action, TouchAction::Navigate(_)));
        assert!(matches!(zones[1].action, TouchAction::Navigate(_)));
        assert!(matches!(zones[2].action, TouchAction::Navigate(_)));
        assert_eq!(zones[3].action, TouchAction::CloseModal);
        assert_eq!(zones[4].action, TouchAction::CloseModal);
        assert_eq!(zones[5].action, TouchAction::CloseModal);
        assert_eq!(zones[6].action, TouchAction::CloseModal);
        assert_eq!(zones[7].action, TouchAction::CloseModal);
        assert_eq!(frame.pixel(Point::new(10, 10)), outside_pixel);

        // The content inside the card is deliberately inert; only the explicit
        // close control and four outside strips dismiss it.
        assert_eq!(
            model.handle(DashboardEvent::Touch { x: 900, y: 700 }, &zones),
            DashboardAction::None
        );
        assert_eq!(model.active_modal, Some(DashboardModalState::Metric(0)));

        // The already-active Overview tab closes the overlay without changing
        // pages or triggering an underlying metric/content action.
        assert_eq!(
            model.handle(DashboardEvent::Touch { x: 100, y: 1300 }, &zones),
            DashboardAction::Redraw
        );
        assert_eq!(model.page, DashboardPage::Overview);
        assert_eq!(model.active_modal, None);
        assert_eq!(
            model.handle(DashboardEvent::Touch { x: 100, y: 1300 }, &zones),
            DashboardAction::None
        );
    }

    #[test]
    fn explicit_modal_content_wraps_and_runtime_state_never_drifts_json() {
        let mut model = DashboardModel::default();
        model.metrics[0].modal = Some(DashboardModal {
            title: "Display health".into(),
            body: "First paragraph wraps across words.\nSecond paragraph stays explicit.".into(),
            detail: "GC16 / 1872 x 1404".into(),
            dismiss_label: "Back to overview".into(),
            tone: Some(7),
        });
        model.validate().unwrap();
        let baseline_json = serde_json::to_string(&model).unwrap();
        model.active_modal = Some(DashboardModalState::Metric(0));
        let active_json = serde_json::to_string(&model).unwrap();
        assert_eq!(active_json, baseline_json);
        assert!(!active_json.contains("active_modal"));
        let decoded: DashboardModel = serde_json::from_str(&active_json).unwrap();
        assert_eq!(decoded.active_modal, None);
        assert_eq!(decoded.metrics[0].modal, model.metrics[0].modal);

        assert_eq!(
            wrap_text("alpha beta gamma\ndelta epsilon", 10, 8),
            vec![
                String::from("alpha beta"),
                String::from("gamma"),
                String::from("delta"),
                String::from("epsilon"),
            ]
        );
        assert_eq!(
            wrap_text("abcdefghijkl", 5, 8),
            vec![
                String::from("abcde"),
                String::from("fghij"),
                String::from("kl"),
            ]
        );

        let view = resolve_modal(&model).unwrap();
        assert_eq!(view.title, "Display health");
        assert_eq!(view.value, "16 gray");
        assert_eq!(view.dismiss_label, "Back to overview");
        assert_eq!(view.tone, 7);
    }

    #[test]
    fn long_dismiss_label_fits_close_button_and_derived_widget_modal_opens() {
        let mut model: DashboardModel =
            serde_json::from_str(include_str!("../presets/custom-command-center.json")).unwrap();
        let card_index = model
            .style
            .widgets
            .iter()
            .position(|widget| widget.kind == DashboardWidgetKind::Card)
            .unwrap();
        model.style.widgets[card_index].action = None;
        model.style.widgets[card_index].modal = None;
        let mut frame = Gray4FrameBuffer::try_new(Gray4::new(7)).unwrap();
        let zones = DashboardRenderer::render(&mut frame, &model).unwrap();
        let zone = zones
            .iter()
            .find(|zone| zone.action == TouchAction::OpenWidget(card_index as u8))
            .unwrap();
        let center = zone.bounds.center();
        assert_eq!(
            model.handle(
                DashboardEvent::Touch {
                    x: center.x as u16,
                    y: center.y as u16,
                },
                &zones,
            ),
            DashboardAction::Redraw
        );
        assert_eq!(
            model.active_modal,
            Some(DashboardModalState::Widget(card_index as u8))
        );
        DashboardRenderer::render(&mut frame, &model).unwrap();
        let baseline = frame.clone();

        model.style.widgets[card_index].modal = Some(DashboardModal {
            dismiss_label: "12345678901234567890123456789012".into(),
            ..DashboardModal::default()
        });
        frame.clear(Gray4::new(7)).unwrap();
        let zones = DashboardRenderer::render(&mut frame, &model).unwrap();
        let close = zones
            .iter()
            .find(|zone| {
                zone.action == TouchAction::CloseModal
                    && zone.bounds == Rectangle::new(Point::new(920, 858), Size::new(352, 56))
            })
            .unwrap();
        let mut changed = 0;
        for (index, (before, after)) in baseline.as_bytes().iter().zip(frame.as_bytes()).enumerate()
        {
            if before == after {
                continue;
            }
            changed += 1;
            let y = index / (E1003_WIDTH as usize / 2);
            let x = (index % (E1003_WIDTH as usize / 2)) * 2;
            assert!(
                y >= close.bounds.top_left.y as usize
                    && y <= close.bounds.bottom_right().unwrap().y as usize
                    && x + 1 >= close.bounds.top_left.x as usize
                    && x <= close.bounds.bottom_right().unwrap().x as usize,
                "dismiss-label pixel changed outside close bounds at {x},{y}"
            );
        }
        assert!(changed > 0);
    }

    #[test]
    fn custom_widget_text_is_clipped_to_its_declared_bounds() {
        let mut model: DashboardModel =
            serde_json::from_str(include_str!("../presets/custom-command-center.json")).unwrap();
        model.style.show_grid = Some(false);
        model.style.widgets = vec![DashboardWidget {
            kind: DashboardWidgetKind::Text,
            x: 100,
            y: 300,
            width: 10,
            height: 40,
            text: "MMMM".into(),
            metric_index: None,
            fill_gray: None,
            stroke_gray: None,
            text_gray: Some(0),
            text_scale: 2,
            action: None,
            modal: None,
        }];
        let mut frame = Gray4FrameBuffer::try_new(Gray4::WHITE).unwrap();
        DashboardRenderer::render(&mut frame, &model).unwrap();

        assert!(
            (100..110)
                .flat_map(|x| (300..340).map(move |y| Point::new(x, y)))
                .any(|point| frame.pixel(point) == Some(Gray4::BLACK))
        );
        assert!(
            (110..180)
                .flat_map(|x| (300..340).map(move |y| Point::new(x, y)))
                .all(|point| frame.pixel(point) == Some(Gray4::new(13)))
        );
    }

    #[test]
    fn widget_and_style_validation_is_strictly_bounded() {
        let mut model: DashboardModel =
            serde_json::from_str(include_str!("../presets/custom-command-center.json")).unwrap();
        assert_eq!(model.validate(), Ok(()));

        model.style.accent_gray = Some(16);
        assert!(matches!(
            model.validate(),
            Err(DashboardValidationError::GrayLevelOutOfRange {
                field: "style.accent_gray",
                actual: 16
            })
        ));

        model.style.accent_gray = Some(2);
        model.style.widgets[0].x = E1003_WIDTH as u16;
        assert_eq!(
            model.validate(),
            Err(DashboardValidationError::WidgetOutOfBounds { index: 0 })
        );

        model.style.widgets[0].x = 72;
        model.style.widgets[0].text_scale = 0;
        assert_eq!(
            model.validate(),
            Err(DashboardValidationError::WidgetTextScaleOutOfRange {
                index: 0,
                actual: 0
            })
        );

        model.style.widgets[0].text_scale = 2;
        model.style.widgets[2].metric_index = Some(8);
        assert!(matches!(
            model.validate(),
            Err(DashboardValidationError::WidgetMetricOutOfRange {
                widget: 2,
                metric: 8,
                ..
            })
        ));

        let widget = model.style.widgets[0].clone();
        model.style.widgets.resize(MAX_WIDGETS + 1, widget);
        assert_eq!(
            model.validate(),
            Err(DashboardValidationError::TooManyWidgets {
                actual: MAX_WIDGETS + 1,
                maximum: MAX_WIDGETS,
            })
        );

        model.style.widgets.clear();
        assert_eq!(
            model.validate(),
            Err(DashboardValidationError::CustomLayoutHasNoWidgets)
        );
    }

    #[test]
    fn dashboard_validation_bounds_render_work() {
        let mut model = DashboardModel::default();
        assert_eq!(model.validate(), Ok(()));

        model.title = "x".repeat(MAX_TITLE_BYTES + 1);
        assert!(matches!(
            model.validate(),
            Err(DashboardValidationError::FieldTooLong { field: "title", .. })
        ));

        model = DashboardModel::default();
        model
            .metrics
            .resize(MAX_METRICS + 1, model.metrics[0].clone());
        assert_eq!(
            model.validate(),
            Err(DashboardValidationError::TooManyMetrics {
                actual: MAX_METRICS + 1,
                maximum: MAX_METRICS,
            })
        );

        let field_cases = [
            ("subtitle", MAX_SUBTITLE_BYTES),
            ("status", MAX_STATUS_BYTES),
            ("metrics[].label", MAX_METRIC_LABEL_BYTES),
            ("metrics[].value", MAX_METRIC_VALUE_BYTES),
            ("metrics[].detail", MAX_METRIC_DETAIL_BYTES),
        ];
        for (field, maximum) in field_cases {
            model = DashboardModel::default();
            match field {
                "subtitle" => model.subtitle = "x".repeat(maximum + 1),
                "status" => model.status = "x".repeat(maximum + 1),
                "metrics[].label" => model.metrics[0].label = "x".repeat(maximum + 1),
                "metrics[].value" => model.metrics[0].value = "x".repeat(maximum + 1),
                "metrics[].detail" => model.metrics[0].detail = "x".repeat(maximum + 1),
                _ => unreachable!(),
            }
            assert!(matches!(
                model.validate(),
                Err(DashboardValidationError::FieldTooLong {
                    field: actual_field,
                    maximum: actual_maximum,
                    ..
                }) if actual_field == field && actual_maximum == maximum
            ));
        }
    }
}

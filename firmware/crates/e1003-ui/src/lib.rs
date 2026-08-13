#![no_std]

extern crate alloc;

pub mod dashboard;
pub mod framebuffer;

pub use dashboard::{
    DamageRect, DashboardAction, DashboardDensity, DashboardEvent, DashboardModal,
    DashboardModalState, DashboardModel, DashboardPage, DashboardPreset, DashboardRenderer,
    DashboardStyle, DashboardUpdate, DashboardWidget, DashboardWidgetKind, Metric, MetricLayout,
    TouchAction, TouchZone,
};
pub use framebuffer::{
    E1003_FRAME_BYTES, E1003_HEIGHT, E1003_ROW_BYTES, E1003_WIDTH, Gray4FrameBuffer,
};

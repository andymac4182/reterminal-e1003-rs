//! Native Rust support for OpenDisplay e-paper devices.

pub mod ble;
pub mod config;
pub mod crypto;
pub mod dashboard;
pub mod dashboard_ws;
pub mod device;
pub mod discovery;
pub mod image;
pub mod protocol;
pub mod secure_transport;
pub mod transport;

pub use ble::BleTransport;
pub use dashboard::{
    DashboardAccepted, DashboardPage, DashboardRefreshRegion, DashboardStatus,
    DashboardUploadReport, dashboard_status, upload_dashboard_frame, upload_dashboard_model,
    wait_dashboard_revision,
};
pub use dashboard_ws::{
    DashboardEventKind, DashboardEventSource, DashboardMetricPatch, DashboardRenderPhase,
    DashboardServerMessage, DashboardSubscription, DashboardTouchPhase, DashboardWebSocketClient,
    DashboardWebSocketError,
};
pub use device::{Device, DeviceInfo, UploadOptions, UploadReport};
pub use discovery::{DiscoveredDevice, discover_lan};
pub use image::{ImageOptions, PreparedImage, prepare_e1003};

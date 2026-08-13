//! Bluetooth Low Energy transport for OpenDisplay devices.
//!
//! OpenDisplay exposes one vendor service and one characteristic, both using
//! UUID `00002446-0000-1000-8000-00805f9b34fb`.  Commands are written to that
//! characteristic and responses arrive as notifications on the same one.

use std::fmt;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use btleplug::api::{
    Central, CharPropFlags, Characteristic, Manager as _, Peripheral as _, ScanFilter, WriteType,
};
use btleplug::platform::{Adapter, Manager, Peripheral};
use futures::StreamExt;
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};
use uuid::Uuid;

use crate::transport::{Transport, TransportError};

/// OpenDisplay GATT service UUID.
pub const OPENDISPLAY_SERVICE_UUID: Uuid = Uuid::from_u128(0x00002446_0000_1000_8000_00805f9b34fb);

/// OpenDisplay command/notification characteristic UUID.
pub const OPENDISPLAY_CHARACTERISTIC_UUID: Uuid = OPENDISPLAY_SERVICE_UUID;

/// Conservative complete GATT-value ceiling used by OpenDisplay PIPE_WRITE.
///
/// Current firmware advertises an ATT MTU of 256 (253 value bytes), but its
/// cross-platform PIPE protocol deliberately caps a complete frame at 244.
pub const OD_BLE_MAX_FRAME: usize = 244;

const DEFAULT_SCAN_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_NOTIFICATION_QUEUE_CAPACITY: usize = 64;
const DISCOVERY_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// How to identify the desired BLE peripheral during discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BleDeviceSelector {
    /// Exact GAP local name or advertisement name, for example `ODABC123`.
    Name(String),
    /// Bluetooth address. Separators and ASCII case are ignored.
    Address(String),
    /// Platform peripheral identifier (a CoreBluetooth UUID on Apple systems).
    PlatformIdentifier(String),
}

impl BleDeviceSelector {
    pub fn name(name: impl Into<String>) -> Self {
        Self::Name(name.into())
    }

    pub fn address(address: impl Into<String>) -> Self {
        Self::Address(address.into())
    }

    pub fn platform_identifier(identifier: impl Into<String>) -> Self {
        Self::PlatformIdentifier(identifier.into())
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Name(value) | Self::Address(value) | Self::PlatformIdentifier(value) => {
                value.trim().is_empty()
            }
        }
    }
}

impl fmt::Display for BleDeviceSelector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => write!(formatter, "name {name:?}"),
            Self::Address(address) => write!(formatter, "address {address}"),
            Self::PlatformIdentifier(identifier) => {
                write!(formatter, "platform identifier {identifier}")
            }
        }
    }
}

/// BLE-specific failures. The [`Transport`] implementation converts these to
/// the crate-wide [`TransportError`]; inherent methods retain this richer type.
#[derive(Debug, Error)]
pub enum BleError {
    #[error("BLE device selector is empty")]
    EmptySelector,

    #[error("no Bluetooth adapter is available")]
    NoAdapter,

    #[error("OpenDisplay device with {selector} was not found within {duration:?}")]
    DeviceNotFound {
        selector: BleDeviceSelector,
        duration: Duration,
    },

    #[error("{operation} timed out after {duration:?}")]
    Timeout {
        operation: &'static str,
        duration: Duration,
    },

    #[error("{operation} failed: {source}")]
    Backend {
        operation: &'static str,
        #[source]
        source: btleplug::Error,
    },

    #[error("peripheral does not expose OpenDisplay service {0}")]
    ServiceNotFound(Uuid),

    #[error("OpenDisplay service does not expose characteristic {0}")]
    CharacteristicNotFound(Uuid),

    #[error(
        "OpenDisplay characteristic has incompatible properties {properties:?}; notify/indicate and write are required"
    )]
    IncompatibleCharacteristic { properties: CharPropFlags },

    #[error("BLE transport is not connected")]
    NotConnected,

    #[error("invalid BLE frame length {length}; expected 1..={max}")]
    InvalidFrameLength { length: usize, max: usize },

    #[error("OpenDisplay characteristic does not support write-without-response")]
    WriteWithoutResponseUnsupported,

    #[error("OpenDisplay notification stream closed")]
    NotificationStreamClosed,

    #[error("OpenDisplay notification consumer fell behind; {dropped} frame(s) were dropped")]
    NotificationLagged { dropped: usize },
}

impl From<BleError> for TransportError {
    fn from(error: BleError) -> Self {
        match error {
            BleError::NotConnected => Self::NotConnected,
            BleError::InvalidFrameLength { length, max } => {
                Self::InvalidFrameLength { length, max }
            }
            BleError::Timeout {
                operation,
                duration,
            } => Self::Timeout {
                operation,
                duration,
            },
            BleError::Backend { operation, source } => Self::Io {
                operation,
                source: io::Error::other(source),
            },
            other => Self::Io {
                operation: "BLE transport",
                source: io::Error::other(other),
            },
        }
    }
}

/// A connected OpenDisplay peripheral and its notification queue.
pub struct BleTransport {
    selector: BleDeviceSelector,
    scan_timeout: Duration,
    operation_timeout: Duration,
    notification_queue_capacity: usize,
    adapter: Option<Adapter>,
    peripheral: Option<Peripheral>,
    characteristic: Option<Characteristic>,
    notifications: Option<mpsc::Receiver<Vec<u8>>>,
    notification_task: Option<JoinHandle<()>>,
    dropped_notifications: Arc<AtomicUsize>,
}

impl fmt::Debug for BleTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BleTransport")
            .field("selector", &self.selector)
            .field("scan_timeout", &self.scan_timeout)
            .field("operation_timeout", &self.operation_timeout)
            .field(
                "notification_queue_capacity",
                &self.notification_queue_capacity,
            )
            .field("connected", &self.peripheral.is_some())
            .field(
                "write_without_response",
                &self.supports_write_without_response(),
            )
            .finish()
    }
}

impl BleTransport {
    pub fn new(selector: BleDeviceSelector) -> Self {
        Self {
            selector,
            scan_timeout: DEFAULT_SCAN_TIMEOUT,
            operation_timeout: DEFAULT_OPERATION_TIMEOUT,
            notification_queue_capacity: DEFAULT_NOTIFICATION_QUEUE_CAPACITY,
            adapter: None,
            peripheral: None,
            characteristic: None,
            notifications: None,
            notification_task: None,
            dropped_notifications: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn by_name(name: impl Into<String>) -> Self {
        Self::new(BleDeviceSelector::name(name))
    }

    pub fn by_address(address: impl Into<String>) -> Self {
        Self::new(BleDeviceSelector::address(address))
    }

    /// Select by btleplug's platform identifier. On macOS/iOS this is the
    /// CoreBluetooth UUID, which is the only stable address-like identifier the
    /// operating system exposes to applications.
    pub fn by_platform_identifier(identifier: impl Into<String>) -> Self {
        Self::new(BleDeviceSelector::platform_identifier(identifier))
    }

    pub fn with_scan_timeout(mut self, scan_timeout: Duration) -> Self {
        self.scan_timeout = scan_timeout;
        self
    }

    pub fn with_operation_timeout(mut self, operation_timeout: Duration) -> Self {
        self.operation_timeout = operation_timeout;
        self
    }

    pub fn with_notification_queue_capacity(mut self, capacity: usize) -> Self {
        self.notification_queue_capacity = capacity.max(1);
        self
    }

    pub fn selector(&self) -> &BleDeviceSelector {
        &self.selector
    }

    pub fn max_frame(&self) -> usize {
        OD_BLE_MAX_FRAME
    }

    pub fn is_connected(&self) -> bool {
        self.peripheral.is_some()
    }

    /// Query the backend rather than the transport's locally tracked state.
    pub async fn is_connected_live(&self) -> Result<bool, BleError> {
        let Some(peripheral) = &self.peripheral else {
            return Ok(false);
        };
        bounded(
            self.operation_timeout,
            "query BLE connection state",
            peripheral.is_connected(),
        )
        .await
    }

    pub fn supports_write_without_response(&self) -> bool {
        self.characteristic.as_ref().is_some_and(|characteristic| {
            characteristic
                .properties
                .contains(CharPropFlags::WRITE_WITHOUT_RESPONSE)
        })
    }

    /// Scan, connect, discover the OpenDisplay service, and subscribe to its
    /// notification characteristic. Calling this while connected is a no-op.
    pub async fn connect(&mut self) -> Result<(), BleError> {
        if self.selector.is_empty() {
            return Err(BleError::EmptySelector);
        }

        if self.peripheral.is_some() {
            if self.is_connected_live().await? {
                return Ok(());
            }
            self.clear_local_state();
        }

        let (adapter, peripheral) = self.discover().await?;
        if let Err(error) = self.prepare_peripheral(&peripheral).await {
            let _ = bounded(
                self.operation_timeout,
                "disconnect BLE peripheral after setup failure",
                peripheral.disconnect(),
            )
            .await;
            return Err(error);
        }

        let setup = async {
            let characteristic = find_opendisplay_characteristic(&peripheral)?;
            validate_characteristic(&characteristic)?;

            // Register the stream before subscribing so an immediate notification
            // cannot race ahead of the local consumer.
            let notification_stream = bounded(
                self.operation_timeout,
                "open BLE notification stream",
                peripheral.notifications(),
            )
            .await?;

            bounded(
                self.operation_timeout,
                "subscribe to OpenDisplay notifications",
                peripheral.subscribe(&characteristic),
            )
            .await?;
            Ok::<_, BleError>((characteristic, notification_stream))
        }
        .await;
        let (characteristic, notification_stream) = match setup {
            Ok(setup) => setup,
            Err(error) => {
                let _ = bounded(
                    self.operation_timeout,
                    "disconnect BLE peripheral after setup failure",
                    peripheral.disconnect(),
                )
                .await;
                return Err(error);
            }
        };

        let (notification_tx, notification_rx) = mpsc::channel(self.notification_queue_capacity);
        self.dropped_notifications.store(0, Ordering::Release);
        let dropped = Arc::clone(&self.dropped_notifications);
        let task = spawn_notification_forwarder(notification_stream, notification_tx, dropped);

        self.adapter = Some(adapter);
        self.peripheral = Some(peripheral);
        self.characteristic = Some(characteristic);
        self.notifications = Some(notification_rx);
        self.notification_task = Some(task);
        Ok(())
    }

    async fn prepare_peripheral(&self, peripheral: &Peripheral) -> Result<(), BleError> {
        let connected = bounded(
            self.operation_timeout,
            "query BLE connection state",
            peripheral.is_connected(),
        )
        .await?;
        if !connected {
            bounded(
                self.operation_timeout,
                "connect BLE peripheral",
                peripheral.connect(),
            )
            .await?;
        }
        bounded(
            self.operation_timeout,
            "discover BLE services",
            peripheral.discover_services(),
        )
        .await
    }

    async fn discover(&self) -> Result<(Adapter, Peripheral), BleError> {
        let manager = bounded(
            self.operation_timeout,
            "create Bluetooth manager",
            Manager::new(),
        )
        .await?;
        let adapters = bounded(
            self.operation_timeout,
            "enumerate Bluetooth adapters",
            manager.adapters(),
        )
        .await?;
        if adapters.is_empty() {
            return Err(BleError::NoAdapter);
        }

        // The E1003 advertisement carries its ODxxxxxx name and MSD, but no
        // service UUID. An OpenDisplay-only service filter therefore hides the
        // real device on CoreBluetooth. Start unfiltered and validate 0x2446
        // after connecting; platforms that reject an unfiltered scan get a
        // service-filtered fallback.
        let service_filter = ScanFilter {
            services: vec![OPENDISPLAY_SERVICE_UUID],
        };
        let mut scanning = Vec::new();
        let mut first_scan_error = None;
        for adapter in adapters {
            let unfiltered = bounded(
                self.operation_timeout,
                "start unfiltered Bluetooth scan",
                adapter.start_scan(ScanFilter::default()),
            )
            .await;
            match unfiltered {
                Ok(()) => scanning.push(adapter),
                Err(unfiltered_error) => match bounded(
                    self.operation_timeout,
                    "start service-filtered Bluetooth scan",
                    adapter.start_scan(service_filter.clone()),
                )
                .await
                {
                    Ok(()) => scanning.push(adapter),
                    Err(_) if first_scan_error.is_none() => {
                        first_scan_error = Some(unfiltered_error)
                    }
                    Err(_) => {}
                },
            }
        }
        if scanning.is_empty() {
            return Err(first_scan_error.unwrap_or(BleError::NoAdapter));
        }

        let deadline = Instant::now() + self.scan_timeout;
        let mut found = None;
        loop {
            for adapter in &scanning {
                let peripherals = match bounded(
                    self.operation_timeout
                        .min(deadline.saturating_duration_since(Instant::now())),
                    "enumerate scanned peripherals",
                    adapter.peripherals(),
                )
                .await
                {
                    Ok(peripherals) => peripherals,
                    Err(BleError::Timeout { .. }) if Instant::now() >= deadline => break,
                    Err(_) => continue, // a stale peripheral/adapter must not end the whole scan
                };

                for peripheral in peripherals {
                    let properties = match bounded(
                        self.operation_timeout
                            .min(deadline.saturating_duration_since(Instant::now())),
                        "read BLE advertisement properties",
                        peripheral.properties(),
                    )
                    .await
                    {
                        Ok(properties) => properties,
                        Err(_) => continue,
                    };
                    if selector_matches(
                        &self.selector,
                        &peripheral.address().to_string(),
                        &peripheral.id().to_string(),
                        properties
                            .as_ref()
                            .and_then(|properties| properties.local_name.as_deref()),
                        properties
                            .as_ref()
                            .and_then(|properties| properties.advertisement_name.as_deref()),
                    ) {
                        found = Some((adapter.clone(), peripheral));
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }

            if found.is_some() || Instant::now() >= deadline {
                break;
            }
            sleep(DISCOVERY_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())))
                .await;
        }

        // Scanning is no longer useful after selection and consumes substantial
        // radio/power resources on some platforms. Stop every adapter we started.
        for adapter in &scanning {
            let _ = bounded(
                self.operation_timeout,
                "stop Bluetooth scan",
                adapter.stop_scan(),
            )
            .await;
        }

        found.ok_or_else(|| BleError::DeviceNotFound {
            selector: self.selector.clone(),
            duration: self.scan_timeout,
        })
    }

    /// Unsubscribe and disconnect. Local state is cleared even if the backend
    /// reports an error, making a subsequent [`Self::connect`] a clean attempt.
    pub async fn disconnect(&mut self) -> Result<(), BleError> {
        if let Some(task) = self.notification_task.take() {
            task.abort();
        }
        self.notifications = None;
        self.dropped_notifications.store(0, Ordering::Release);

        let peripheral = self.peripheral.take();
        let characteristic = self.characteristic.take();
        self.adapter = None;
        let Some(peripheral) = peripheral else {
            return Ok(());
        };

        let mut first_error = None;
        if let Some(characteristic) = characteristic
            && let Err(error) = bounded(
                self.operation_timeout,
                "unsubscribe from OpenDisplay notifications",
                peripheral.unsubscribe(&characteristic),
            )
            .await
        {
            first_error = Some(error);
        }
        if let Err(error) = bounded(
            self.operation_timeout,
            "disconnect BLE peripheral",
            peripheral.disconnect(),
        )
        .await
            && first_error.is_none()
        {
            first_error = Some(error);
        }

        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Write using an acknowledged GATT request where supported. If a device
    /// exposes only write-without-response, that mode is used as a compatibility
    /// fallback; current OpenDisplay firmware exposes both properties.
    pub async fn write_command(&mut self, payload: &[u8]) -> Result<(), BleError> {
        let characteristic = self.characteristic.as_ref().ok_or(BleError::NotConnected)?;
        validate_frame(payload)?;
        let write_type = if characteristic.properties.contains(CharPropFlags::WRITE) {
            WriteType::WithResponse
        } else if characteristic
            .properties
            .contains(CharPropFlags::WRITE_WITHOUT_RESPONSE)
        {
            WriteType::WithoutResponse
        } else {
            return Err(BleError::IncompatibleCharacteristic {
                properties: characteristic.properties,
            });
        };
        self.write(payload, write_type, "write BLE command").await
    }

    /// Write a bulk-transfer frame as a GATT command (without response).
    /// OpenDisplay protocol acknowledgements, when applicable, still arrive via
    /// the notification queue; this only skips the link-layer write response.
    pub async fn write_command_without_response(&mut self, payload: &[u8]) -> Result<(), BleError> {
        let characteristic = self.characteristic.as_ref().ok_or(BleError::NotConnected)?;
        validate_frame(payload)?;
        if !characteristic
            .properties
            .contains(CharPropFlags::WRITE_WITHOUT_RESPONSE)
        {
            return Err(BleError::WriteWithoutResponseUnsupported);
        }
        self.write(
            payload,
            WriteType::WithoutResponse,
            "write BLE command without response",
        )
        .await
    }

    async fn write(
        &self,
        payload: &[u8],
        write_type: WriteType,
        operation: &'static str,
    ) -> Result<(), BleError> {
        let peripheral = self.peripheral.as_ref().ok_or(BleError::NotConnected)?;
        let characteristic = self.characteristic.as_ref().ok_or(BleError::NotConnected)?;
        bounded(
            self.operation_timeout,
            operation,
            peripheral.write(characteristic, payload, write_type),
        )
        .await
    }

    pub async fn read_response(&mut self, response_timeout: Duration) -> Result<Vec<u8>, BleError> {
        let dropped = self.dropped_notifications.swap(0, Ordering::AcqRel);
        if dropped != 0 {
            return Err(BleError::NotificationLagged { dropped });
        }

        let notifications = self.notifications.as_mut().ok_or(BleError::NotConnected)?;
        let response = timeout(response_timeout, notifications.recv())
            .await
            .map_err(|_| BleError::Timeout {
                operation: "read BLE response",
                duration: response_timeout,
            })?
            .ok_or(BleError::NotificationStreamClosed)?;

        let dropped = self.dropped_notifications.swap(0, Ordering::AcqRel);
        if dropped != 0 {
            return Err(BleError::NotificationLagged { dropped });
        }
        Ok(response)
    }

    fn clear_local_state(&mut self) {
        if let Some(task) = self.notification_task.take() {
            task.abort();
        }
        self.notifications = None;
        self.characteristic = None;
        self.peripheral = None;
        self.adapter = None;
        self.dropped_notifications.store(0, Ordering::Release);
    }
}

impl Drop for BleTransport {
    fn drop(&mut self) {
        // Drop cannot await a backend disconnect; aborting the forwarding task
        // prevents it from surviving the transport. Call `disconnect()` for a
        // deterministic unsubscribe and link teardown.
        if let Some(task) = self.notification_task.take() {
            task.abort();
        }
    }
}

#[async_trait]
impl Transport for BleTransport {
    async fn connect(&mut self) -> Result<(), TransportError> {
        BleTransport::connect(self).await.map_err(Into::into)
    }

    async fn disconnect(&mut self) -> Result<(), TransportError> {
        BleTransport::disconnect(self).await.map_err(Into::into)
    }

    fn is_connected(&self) -> bool {
        BleTransport::is_connected(self)
    }

    fn max_frame(&self) -> usize {
        OD_BLE_MAX_FRAME
    }

    fn supports_write_without_response(&self) -> bool {
        BleTransport::supports_write_without_response(self)
    }

    async fn write_command(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        BleTransport::write_command(self, payload)
            .await
            .map_err(Into::into)
    }

    async fn write_command_without_response(
        &mut self,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        BleTransport::write_command_without_response(self, payload)
            .await
            .map_err(Into::into)
    }

    async fn read_response(
        &mut self,
        response_timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        BleTransport::read_response(self, response_timeout)
            .await
            .map_err(Into::into)
    }
}

fn find_opendisplay_characteristic(peripheral: &Peripheral) -> Result<Characteristic, BleError> {
    let services = peripheral.services();
    let service = services
        .iter()
        .find(|service| service.uuid == OPENDISPLAY_SERVICE_UUID)
        .ok_or(BleError::ServiceNotFound(OPENDISPLAY_SERVICE_UUID))?;
    service
        .characteristics
        .iter()
        .find(|characteristic| characteristic.uuid == OPENDISPLAY_CHARACTERISTIC_UUID)
        .cloned()
        .ok_or(BleError::CharacteristicNotFound(
            OPENDISPLAY_CHARACTERISTIC_UUID,
        ))
}

fn validate_characteristic(characteristic: &Characteristic) -> Result<(), BleError> {
    let properties = characteristic.properties;
    let can_notify = properties.intersects(CharPropFlags::NOTIFY | CharPropFlags::INDICATE);
    let can_write =
        properties.intersects(CharPropFlags::WRITE | CharPropFlags::WRITE_WITHOUT_RESPONSE);
    if can_notify && can_write {
        Ok(())
    } else {
        Err(BleError::IncompatibleCharacteristic { properties })
    }
}

fn validate_frame(payload: &[u8]) -> Result<(), BleError> {
    if payload.is_empty() || payload.len() > OD_BLE_MAX_FRAME {
        return Err(BleError::InvalidFrameLength {
            length: payload.len(),
            max: OD_BLE_MAX_FRAME,
        });
    }
    Ok(())
}

fn spawn_notification_forwarder(
    mut stream: std::pin::Pin<
        Box<dyn futures::Stream<Item = btleplug::api::ValueNotification> + Send>,
    >,
    sender: mpsc::Sender<Vec<u8>>,
    dropped: Arc<AtomicUsize>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(notification) = stream.next().await {
            if notification.service_uuid != OPENDISPLAY_SERVICE_UUID
                || notification.uuid != OPENDISPLAY_CHARACTERISTIC_UUID
            {
                continue;
            }
            match sender.try_send(notification.value) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    dropped.fetch_add(1, Ordering::AcqRel);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }
        }
    })
}

async fn bounded<T, F>(
    duration: Duration,
    operation: &'static str,
    future: F,
) -> Result<T, BleError>
where
    F: Future<Output = btleplug::Result<T>>,
{
    timeout(duration, future)
        .await
        .map_err(|_| BleError::Timeout {
            operation,
            duration,
        })?
        .map_err(|source| BleError::Backend { operation, source })
}

fn selector_matches(
    selector: &BleDeviceSelector,
    address: &str,
    platform_identifier: &str,
    local_name: Option<&str>,
    advertisement_name: Option<&str>,
) -> bool {
    match selector {
        BleDeviceSelector::Name(expected) => {
            local_name == Some(expected.as_str()) || advertisement_name == Some(expected.as_str())
        }
        BleDeviceSelector::Address(expected) => {
            normalize_address(address) == normalize_address(expected)
        }
        BleDeviceSelector::PlatformIdentifier(expected) => {
            platform_identifier.eq_ignore_ascii_case(expected)
        }
    }
}

fn normalize_address(address: &str) -> String {
    address
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_uuid_is_exact() {
        assert_eq!(
            OPENDISPLAY_SERVICE_UUID.to_string(),
            "00002446-0000-1000-8000-00805f9b34fb"
        );
        assert_eq!(OPENDISPLAY_CHARACTERISTIC_UUID, OPENDISPLAY_SERVICE_UUID);
    }

    #[test]
    fn selector_matches_exact_names_addresses_and_platform_ids() {
        let name = BleDeviceSelector::name("ODABC123");
        assert!(selector_matches(
            &name,
            "00:00:00:00:00:00",
            "irrelevant",
            Some("ODABC123"),
            None
        ));
        assert!(!selector_matches(
            &name,
            "00:00:00:00:00:00",
            "irrelevant",
            Some("odabc123"),
            None
        ));

        let address = BleDeviceSelector::address("02-00-00-AB-C1-23");
        assert!(selector_matches(
            &address,
            "02:00:00:ab:c1:23",
            "irrelevant",
            None,
            None
        ));

        let identifier =
            BleDeviceSelector::platform_identifier("12345678-1234-4ABC-8DEF-123456789ABC");
        assert!(selector_matches(
            &identifier,
            "00:00:00:00:00:00",
            "12345678-1234-4abc-8def-123456789abc",
            None,
            None
        ));
    }

    #[test]
    fn frame_limit_is_complete_gatt_value_size() {
        assert!(validate_frame(&[0; OD_BLE_MAX_FRAME]).is_ok());
        assert!(matches!(
            validate_frame(&[]),
            Err(BleError::InvalidFrameLength { length: 0, .. })
        ));
        assert!(matches!(
            validate_frame(&[0; OD_BLE_MAX_FRAME + 1]),
            Err(BleError::InvalidFrameLength { .. })
        ));
    }

    #[test]
    fn characteristic_requires_notification_and_a_write_mode() {
        use std::collections::BTreeSet;

        let characteristic = |properties| Characteristic {
            uuid: OPENDISPLAY_CHARACTERISTIC_UUID,
            service_uuid: OPENDISPLAY_SERVICE_UUID,
            properties,
            descriptors: BTreeSet::new(),
        };
        assert!(
            validate_characteristic(&characteristic(
                CharPropFlags::NOTIFY
                    | CharPropFlags::WRITE
                    | CharPropFlags::WRITE_WITHOUT_RESPONSE
            ))
            .is_ok()
        );
        assert!(validate_characteristic(&characteristic(CharPropFlags::NOTIFY)).is_err());
        assert!(validate_characteristic(&characteristic(CharPropFlags::WRITE)).is_err());
    }

    #[test]
    fn builder_never_creates_a_zero_capacity_notification_queue() {
        let transport = BleTransport::by_name("ODABC123").with_notification_queue_capacity(0);
        assert_eq!(transport.notification_queue_capacity, 1);
        assert_eq!(transport.max_frame(), 244);
    }

    #[test]
    fn transport_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<BleTransport>();
    }
}

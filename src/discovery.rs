//! LAN discovery for OpenDisplay protocol 2.2 devices.

use std::{collections::BTreeMap, fmt, net::IpAddr, time::Duration};

use mdns_sd::{ResolvedService, ServiceDaemon, ServiceEvent, TxtProperties};
use serde::Serialize;

use crate::protocol::escape_terminal_text;

pub const MDNS_SERVICE: &str = "_opendisplay._tcp.local.";
pub const MAX_DISCOVERED_SERVICES: usize = 64;
pub const MAX_ADDRESSES_PER_SERVICE: usize = 16;
pub const MAX_TXT_PROPERTIES_PER_SERVICE: usize = 32;
pub const MAX_SERVICE_NAME_BYTES: usize = 255;
pub const MAX_HOSTNAME_BYTES: usize = 253;
pub const MAX_TXT_KEY_BYTES: usize = 64;
pub const MAX_TXT_VALUE_BYTES: usize = 255;
pub const MAX_TXT_BYTES_PER_SERVICE: usize = 4096;
pub const MAX_DISCOVERY_RETAINED_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub name: String,
    pub hostname: String,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    pub mac: Option<String>,
    pub tls: bool,
    pub firmware: Option<String>,
    pub protocol_version: Option<String>,
    pub communication_modes: Option<String>,
    pub device_id: Option<String>,
    pub manufacturer_data: Option<String>,
    pub txt: BTreeMap<String, String>,
}

pub enum DiscoveryError {
    Mdns(mdns_sd::Error),
    LimitExceeded {
        resource: &'static str,
        observed: usize,
        maximum: usize,
    },
}

impl fmt::Debug for DiscoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mdns(error) => write!(
                formatter,
                "mDNS error: {}",
                escape_terminal_text(&error.to_string())
            ),
            Self::LimitExceeded {
                resource,
                observed,
                maximum,
            } => write!(
                formatter,
                "mDNS discovery truncated: {resource} reached {observed}, maximum {maximum}; no partial result was selected"
            ),
        }
    }
}

impl std::error::Error for DiscoveryError {}

impl From<mdns_sd::Error> for DiscoveryError {
    fn from(value: mdns_sd::Error) -> Self {
        Self::Mdns(value)
    }
}

/// Browse `_opendisplay._tcp.local.` for `timeout`, deduplicating by service name.
pub async fn discover_lan(timeout: Duration) -> Result<Vec<DiscoveredDevice>, DiscoveryError> {
    let daemon = ServiceDaemon::new()?;
    let receiver = daemon.browse(MDNS_SERVICE)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut found = BTreeMap::new();
    let mut retained_bytes = 0_usize;
    let mut limit_error = None;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, receiver.recv_async()).await {
            Ok(Ok(ServiceEvent::ServiceResolved(info))) => {
                let value = match copy_resolved_service(&info) {
                    Ok(value) => value,
                    Err(error) => {
                        limit_error = Some(error);
                        break;
                    }
                };
                if let Err(error) = insert_bounded(&mut found, &mut retained_bytes, value) {
                    limit_error = Some(error);
                    break;
                }
            }
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => break,
        }
    }

    let _ = daemon.stop_browse(MDNS_SERVICE);
    let _ = daemon.shutdown();
    if let Some(error) = limit_error {
        return Err(error);
    }
    Ok(found.into_values().collect())
}

fn copy_resolved_service(info: &ResolvedService) -> Result<DiscoveredDevice, DiscoveryError> {
    let fullname = info.get_fullname();
    let suffix = format!(".{MDNS_SERVICE}");
    let name = fullname.strip_suffix(&suffix).unwrap_or(fullname);
    ensure_limit("service-name bytes", name.len(), MAX_SERVICE_NAME_BYTES)?;

    let hostname = info.get_hostname().trim_end_matches('.');
    ensure_limit("hostname bytes", hostname.len(), MAX_HOSTNAME_BYTES)?;
    ensure_limit(
        "addresses in one service",
        info.get_addresses().len(),
        MAX_ADDRESSES_PER_SERVICE,
    )?;
    let mut addresses: Vec<_> = info
        .get_addresses()
        .iter()
        .map(mdns_sd::ScopedIp::to_ip_addr)
        .collect();
    addresses.sort();

    let txt = copy_txt(info.get_properties())?;
    Ok(DiscoveredDevice {
        name: name.to_owned(),
        hostname: hostname.to_owned(),
        addresses,
        port: info.get_port(),
        mac: txt.get("mac").cloned(),
        tls: txt.get("tls").is_some_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        }),
        firmware: txt.get("fw").cloned(),
        protocol_version: txt.get("pv").cloned(),
        communication_modes: txt.get("cm").cloned(),
        device_id: txt.get("id").cloned(),
        manufacturer_data: txt.get("msd").cloned(),
        txt,
    })
}

fn copy_txt(properties: &TxtProperties) -> Result<BTreeMap<String, String>, DiscoveryError> {
    ensure_limit(
        "TXT properties in one service",
        properties.len(),
        MAX_TXT_PROPERTIES_PER_SERVICE,
    )?;
    let mut txt = BTreeMap::new();
    let mut txt_bytes = 0_usize;
    for property in properties.iter() {
        let key = property.key();
        let value = property.val_str();
        ensure_limit("TXT key bytes", key.len(), MAX_TXT_KEY_BYTES)?;
        ensure_limit("TXT value bytes", value.len(), MAX_TXT_VALUE_BYTES)?;
        txt_bytes = txt_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
        ensure_limit(
            "TXT bytes in one service",
            txt_bytes,
            MAX_TXT_BYTES_PER_SERVICE,
        )?;
        txt.insert(key.to_owned(), value.to_owned());
    }
    Ok(txt)
}

fn insert_bounded(
    found: &mut BTreeMap<String, DiscoveredDevice>,
    retained_bytes: &mut usize,
    value: DiscoveredDevice,
) -> Result<(), DiscoveryError> {
    let name = value.name.clone();
    if !found.contains_key(&name) {
        ensure_limit(
            "unique services",
            found.len().saturating_add(1),
            MAX_DISCOVERED_SERVICES,
        )?;
    }
    let previous_bytes = found.get(&name).map_or(0, retained_device_bytes);
    let new_bytes = retained_device_bytes(&value);
    let projected = retained_bytes
        .saturating_sub(previous_bytes)
        .saturating_add(new_bytes);
    ensure_limit(
        "retained discovery bytes",
        projected,
        MAX_DISCOVERY_RETAINED_BYTES,
    )?;
    found.insert(name, value);
    *retained_bytes = projected;
    Ok(())
}

fn retained_device_bytes(device: &DiscoveredDevice) -> usize {
    let optional_bytes = [
        device.mac.as_deref(),
        device.firmware.as_deref(),
        device.protocol_version.as_deref(),
        device.communication_modes.as_deref(),
        device.device_id.as_deref(),
        device.manufacturer_data.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(str::len)
    .sum::<usize>();
    let txt_bytes = device
        .txt
        .iter()
        .map(|(key, value)| key.len().saturating_add(value.len()))
        .sum::<usize>();
    device
        .name
        .len()
        .saturating_add(device.hostname.len())
        .saturating_add(device.addresses.len() * std::mem::size_of::<IpAddr>())
        .saturating_add(optional_bytes)
        .saturating_add(txt_bytes)
}

fn ensure_limit(
    resource: &'static str,
    observed: usize,
    maximum: usize,
) -> Result<(), DiscoveryError> {
    if observed > maximum {
        return Err(DiscoveryError::LimitExceeded {
            resource,
            observed,
            maximum,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_device(index: usize) -> DiscoveredDevice {
        DiscoveredDevice {
            name: format!("OD{index:06X}"),
            hostname: format!("od{index:06x}.local"),
            addresses: vec!["192.0.2.1".parse().unwrap()],
            port: 2447,
            mac: None,
            tls: true,
            firmware: None,
            protocol_version: None,
            communication_modes: None,
            device_id: None,
            manufacturer_data: None,
            txt: BTreeMap::new(),
        }
    }

    #[test]
    fn mdns_errors_are_terminal_safe() {
        let error = DiscoveryError::Mdns(mdns_sd::Error::Msg(
            "peer\n\x1b[2J\x1b]52;c;Zm9yZ2Vk\x07".into(),
        ));
        for rendered in [error.to_string(), format!("{error:?}")] {
            assert!(!rendered.contains('\n'));
            assert!(!rendered.contains('\x1b'));
            assert!(!rendered.contains('\x07'));
            assert!(rendered.contains(r"peer\n\u{1b}[2J"));
        }
    }

    #[test]
    fn unique_service_cardinality_is_bounded_and_reported_as_truncation() {
        let mut found = BTreeMap::new();
        let mut retained = 0;
        for index in 0..MAX_DISCOVERED_SERVICES {
            insert_bounded(&mut found, &mut retained, synthetic_device(index)).unwrap();
        }
        let error = insert_bounded(
            &mut found,
            &mut retained,
            synthetic_device(MAX_DISCOVERED_SERVICES),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            DiscoveryError::LimitExceeded {
                resource: "unique services",
                observed,
                maximum: MAX_DISCOVERED_SERVICES
            } if observed == MAX_DISCOVERED_SERVICES + 1
        ));
        assert!(error.to_string().contains("discovery truncated"));
        assert_eq!(found.len(), MAX_DISCOVERED_SERVICES);
    }

    #[test]
    fn txt_property_count_is_bounded_before_copying() {
        let properties: Vec<_> = (0..=MAX_TXT_PROPERTIES_PER_SERVICE)
            .map(|index| (format!("k{index}"), "v".to_owned()))
            .collect();
        let service = mdns_sd::ServiceInfo::new(
            MDNS_SERVICE,
            "ODABC123",
            "odabc123.local.",
            "192.0.2.1",
            2447,
            properties.as_slice(),
        )
        .unwrap();

        assert!(matches!(
            copy_txt(service.get_properties()),
            Err(DiscoveryError::LimitExceeded {
                resource: "TXT properties in one service",
                observed,
                maximum: MAX_TXT_PROPERTIES_PER_SERVICE
            }) if observed == MAX_TXT_PROPERTIES_PER_SERVICE + 1
        ));
    }

    #[test]
    fn aggregate_retained_bytes_are_bounded_before_insertion() {
        let mut found = BTreeMap::new();
        let mut retained = 0;
        let mut oversized = synthetic_device(1);
        oversized
            .txt
            .insert("padding".into(), "x".repeat(MAX_DISCOVERY_RETAINED_BYTES));

        assert!(matches!(
            insert_bounded(&mut found, &mut retained, oversized),
            Err(DiscoveryError::LimitExceeded {
                resource: "retained discovery bytes",
                maximum: MAX_DISCOVERY_RETAINED_BYTES,
                ..
            })
        ));
        assert!(found.is_empty());
        assert_eq!(retained, 0);
    }
}

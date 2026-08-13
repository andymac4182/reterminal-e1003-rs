//! Minimal typed WebSocket data update and event stream.
//!
//! Run with:
//! `E1003_DASHBOARD_TOKEN='<displayed token>' cargo run --example dashboard_live -- DEVICE_IP 0 "23.5 C"`

use std::{env, time::Duration};

use anyhow::{Context, Result};
use opendisplay::{
    DashboardMetricPatch, DashboardSubscription, DashboardWebSocketClient,
    protocol::terminal_safe_json,
};
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<()> {
    let mut arguments = env::args().skip(1);
    let host = arguments.next().context("DEVICE_IP is required")?;
    let index = arguments
        .next()
        .context("metric index is required")?
        .parse::<u8>()
        .context("metric index must be 0-7")?;
    let value = arguments.next().context("metric value is required")?;
    let token = Zeroizing::new(
        env::var("E1003_DASHBOARD_TOKEN")
            .context("E1003_DASHBOARD_TOKEN is required for dashboard access")?,
    );
    let timeout = Duration::from_secs(30);

    let patch = DashboardMetricPatch {
        value: Some(value),
        ..DashboardMetricPatch::default()
    };
    patch.validate(index)?;

    let mut client =
        DashboardWebSocketClient::connect_with_token(&host, 80, &token, timeout).await?;
    client.subscribe(&DashboardSubscription::default()).await?;
    client
        .update_metric("example_metric", index, &patch)
        .await?;
    let accepted = client.wait_for_ack("example_metric").await?;
    eprintln!("accepted revision {}", accepted.revision);

    while let Some(event) = client.next_event().await? {
        println!("{}", terminal_safe_json(&event, false)?);
    }
    Ok(())
}

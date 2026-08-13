use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

mod secret_file;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use epaper_dithering_core::DitherConfig;
use epaper_dithering_core::enums::DitherMode;
use image::DynamicImage;
use indicatif::{ProgressBar, ProgressStyle};
use opendisplay::ble::{BleDeviceSelector, BleTransport};
use opendisplay::config::ConfigContainer;
use opendisplay::dashboard::{
    MAX_DASHBOARD_MODEL_BYTES, upload_dashboard_frame, upload_dashboard_frame_with_token,
    upload_dashboard_model, upload_dashboard_model_with_token, wait_dashboard_revision,
    wait_dashboard_revision_with_token,
};
use opendisplay::dashboard_ws::{
    DashboardMetricPatch, DashboardSubscription, DashboardWebSocketClient,
};
use opendisplay::device::{Device, DeviceInfo, UploadOptions};
use opendisplay::discovery::{DiscoveredDevice, discover_lan};
use opendisplay::image::{
    FitMode, ImageOptions, Rotation, generate_e1003_test_pattern, prepare_e1003,
};
use opendisplay::protocol::{RefreshMode, escape_terminal_text, terminal_safe_json};
use opendisplay::secure_transport::SecureTransport;
use opendisplay::transport::{LanTransport, OD_LAN_TCP_PORT, OD_LAN_TLS_PORT, Transport};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use secret_file::write_new_secret;

#[derive(Parser)]
#[command(
    name = "opendisplay",
    version,
    about = "Rust client for OpenDisplay e-paper devices"
)]
struct Cli {
    /// Increase diagnostic logging (-v, -vv).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Args)]
struct DashboardAuthArgs {
    /// Dashboard setup token. Prefer E1003_DASHBOARD_TOKEN.
    #[arg(long, env = "E1003_DASHBOARD_TOKEN", hide_env_values = true)]
    token: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Find OpenDisplay devices advertised on the local network.
    Scan {
        #[arg(long, default_value_t = 4.0)]
        timeout: f64,
        #[arg(long)]
        json: bool,
    },
    /// Read firmware and hardware/display configuration.
    Info {
        #[command(flatten)]
        connection: ConnectionArgs,
        /// Use authenticated BLE instead of LAN.
        #[arg(long, value_name = "NAME_OR_ID")]
        ble_device: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Upload an image or a native 16-level E1003 validation pattern.
    Upload {
        #[command(flatten)]
        connection: ConnectionArgs,
        /// Image file to upload. Omit when using --test-pattern.
        #[arg(value_name = "IMAGE", required_unless_present = "test_pattern")]
        image: Option<PathBuf>,
        /// Generate and upload 16 exact grayscale bands.
        #[arg(long, conflicts_with = "image")]
        test_pattern: bool,
        #[arg(long, default_value = "contain")]
        fit: FitMode,
        #[arg(long, default_value = "0")]
        rotate: Rotation,
        #[arg(long, value_enum, default_value_t = DitherArg::Burkes)]
        dither: DitherArg,
        #[arg(long)]
        no_serpentine: bool,
        #[arg(long)]
        no_compress: bool,
        /// Save the exact dithered image sent to the panel.
        #[arg(long, value_name = "PNG")]
        preview: Option<PathBuf>,
    },
    /// Upload any image directly to the native Rust dashboard firmware.
    DashboardUpload {
        #[command(flatten)]
        auth: DashboardAuthArgs,
        /// Dashboard IP address or DNS hostname (without http://).
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
        /// Image file to fit, dither, and upload. Omit with --test-pattern.
        #[arg(value_name = "IMAGE", required_unless_present = "test_pattern")]
        image: Option<PathBuf>,
        /// Generate and upload 16 exact grayscale bands.
        #[arg(long, conflicts_with = "image")]
        test_pattern: bool,
        #[arg(long, default_value = "contain")]
        fit: FitMode,
        #[arg(long, default_value = "0")]
        rotate: Rotation,
        #[arg(long, value_enum, default_value_t = DitherArg::Burkes)]
        dither: DitherArg,
        #[arg(long)]
        no_serpentine: bool,
        /// Save the exact dithered image sent to the dashboard firmware.
        #[arg(long, value_name = "PNG")]
        preview: Option<PathBuf>,
        /// Total connect, upload, and HTTP-response timeout in seconds.
        #[arg(long, default_value_t = 90.0)]
        timeout: f64,
        /// Poll until the accepted revision has completed its panel refresh.
        #[arg(long)]
        wait: bool,
    },
    /// Push a dashboard JSON model to the native Rust firmware.
    DashboardLayout {
        #[command(flatten)]
        auth: DashboardAuthArgs,
        /// Dashboard IP address or DNS hostname (without http://).
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
        /// Complete dashboard JSON document (maximum 16 KiB).
        #[arg(value_name = "JSON")]
        json: PathBuf,
        /// Per-phase HTTP or panel-refresh timeout in seconds.
        #[arg(long, default_value_t = 90.0)]
        timeout: f64,
        /// Poll until the accepted revision has completed its panel refresh.
        #[arg(long)]
        wait: bool,
    },
    /// Stream live touch, button, navigation, modal, render, and status events.
    DashboardWatch {
        #[command(flatten)]
        auth: DashboardAuthArgs,
        /// Dashboard IP address or DNS hostname (without http://).
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
        /// Per-connect and idle receive timeout in seconds.
        #[arg(long, default_value_t = 30.0)]
        timeout: f64,
        /// Periodic status event cadence in milliseconds.
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u32).range(250..=60_000))]
        status_interval_ms: u32,
    },
    /// Patch one dashboard metric over the live WebSocket connection.
    DashboardMetric {
        #[command(flatten)]
        auth: DashboardAuthArgs,
        /// Dashboard IP address or DNS hostname (without http://).
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
        /// Zero-based metric index (0-7).
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=7))]
        index: u8,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        detail: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        tone: Option<u8>,
        #[arg(long, default_value_t = 30.0)]
        timeout: f64,
        /// Poll the HTTP status fallback until the panel renders the revision.
        #[arg(long)]
        wait: bool,
    },
    /// Back up the lossless binary configuration (contains credentials).
    ExportConfig {
        #[command(flatten)]
        connection: ConnectionArgs,
        output: PathBuf,
    },
    /// Safely switch a stock reTerminal E1003 from mono to native 16-gray mode.
    EnableE1003Grayscale {
        #[command(flatten)]
        connection: ConnectionArgs,
        /// Exact BLE name, address, or CoreBluetooth peripheral UUID.
        #[arg(long, value_name = "NAME_OR_ID")]
        ble_device: String,
        /// Required lossless backup path. The file is written mode 0600 on Unix.
        #[arg(long)]
        backup: PathBuf,
        /// Do not reboot after the configuration is acknowledged.
        #[arg(long)]
        no_reboot: bool,
    },
    /// Reboot the device (the connection will intentionally close without an ACK).
    Reboot {
        #[command(flatten)]
        connection: ConnectionArgs,
    },
}

#[derive(Clone, Args)]
struct ConnectionArgs {
    /// Device host/address. With no host, discovery must return exactly one device.
    #[arg(long)]
    host: Option<String>,
    /// TCP port. Defaults to 2447 for TLS and 2446 for plaintext.
    #[arg(long)]
    port: Option<u16>,
    /// Require TLS-PSK (also implied whenever a master key is supplied).
    #[arg(long, conflicts_with = "plaintext")]
    tls: bool,
    /// Explicitly authorize unencrypted TCP. Never inferred from mDNS.
    #[arg(long, conflicts_with = "key")]
    plaintext: bool,
    /// Device AES master key (32 hex chars). Prefer OPENDISPLAY_KEY.
    #[arg(long, env = "OPENDISPLAY_KEY", hide_env_values = true)]
    key: Option<String>,
    #[arg(long, default_value_t = 15.0)]
    timeout: f64,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DitherArg {
    None,
    Burkes,
    Ordered,
    FloydSteinberg,
    Atkinson,
    Stucki,
    Sierra,
    SierraLite,
    JarvisJudiceNinke,
    Dizzy,
}

impl From<DitherArg> for DitherMode {
    fn from(value: DitherArg) -> Self {
        match value {
            DitherArg::None => Self::None,
            DitherArg::Burkes => Self::Burkes,
            DitherArg::Ordered => Self::Ordered,
            DitherArg::FloydSteinberg => Self::FloydSteinberg,
            DitherArg::Atkinson => Self::Atkinson,
            DitherArg::Stucki => Self::Stucki,
            DitherArg::Sierra => Self::Sierra,
            DitherArg::SierraLite => Self::SierraLite,
            DitherArg::JarvisJudiceNinke => Self::JarvisJudiceNinke,
            DitherArg::Dizzy => Self::Dizzy,
        }
    }
}

#[derive(Clone)]
struct ResolvedConnection {
    host: String,
    port: u16,
    tls: bool,
    key: Option<[u8; 16]>,
    timeout: Duration,
}

impl ResolvedConnection {
    fn transport(&self) -> Result<LanTransport> {
        let transport = if self.tls {
            let key = self
                .key
                .as_ref()
                .context("TLS device requires --key or OPENDISPLAY_KEY")?;
            LanTransport::tls_master_key_at(&self.host, self.port, key)
        } else {
            LanTransport::plaintext_at(&self.host, self.port)
        };
        Ok(transport.with_operation_timeout(self.timeout))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(cli.verbose);

    match cli.command {
        Command::Scan { timeout, json } => scan(timeout, json).await,
        Command::Info {
            connection,
            ble_device,
            json,
        } => info(connection, ble_device.as_deref(), json).await,
        Command::Upload {
            connection,
            image,
            test_pattern,
            fit,
            rotate,
            dither,
            no_serpentine,
            no_compress,
            preview,
        } => {
            upload(
                connection,
                image,
                test_pattern,
                fit,
                rotate,
                dither,
                !no_serpentine,
                !no_compress,
                preview,
            )
            .await
        }
        Command::DashboardUpload {
            auth,
            host,
            port,
            image,
            test_pattern,
            fit,
            rotate,
            dither,
            no_serpentine,
            preview,
            timeout,
            wait,
        } => {
            let token = auth.token.map(Zeroizing::new);
            dashboard_upload(
                &host,
                port,
                token.as_ref().map(|value| value.as_str()),
                image,
                test_pattern,
                fit,
                rotate,
                dither,
                !no_serpentine,
                preview,
                seconds(timeout),
                wait,
            )
            .await
        }
        Command::DashboardLayout {
            auth,
            host,
            port,
            json,
            timeout,
            wait,
        } => {
            let token = auth.token.map(Zeroizing::new);
            dashboard_layout(
                &host,
                port,
                token.as_ref().map(|value| value.as_str()),
                &json,
                seconds(timeout),
                wait,
            )
            .await
        }
        Command::DashboardWatch {
            auth,
            host,
            port,
            timeout,
            status_interval_ms,
        } => {
            let token = auth.token.map(Zeroizing::new);
            dashboard_watch(
                &host,
                port,
                token.as_ref().map(|value| value.as_str()),
                seconds(timeout),
                status_interval_ms,
            )
            .await
        }
        Command::DashboardMetric {
            auth,
            host,
            port,
            index,
            value,
            label,
            detail,
            tone,
            timeout,
            wait,
        } => {
            let token = auth.token.map(Zeroizing::new);
            dashboard_metric(
                &host,
                port,
                token.as_ref().map(|value| value.as_str()),
                index,
                DashboardMetricPatch {
                    label,
                    value,
                    detail,
                    tone,
                },
                seconds(timeout),
                wait,
            )
            .await
        }
        Command::ExportConfig { connection, output } => export_config(connection, &output).await,
        Command::EnableE1003Grayscale {
            connection,
            ble_device,
            backup,
            no_reboot,
        } => enable_grayscale(connection, &ble_device, &backup, !no_reboot).await,
        Command::Reboot { connection } => reboot(connection).await,
    }
}

fn init_logging(verbose: u8) {
    let fallback = match verbose {
        0 => "warn",
        1 => "opendisplay=info",
        _ => "opendisplay=debug",
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(fallback)),
        )
        .with_target(false)
        .without_time()
        .init();
}

async fn scan(timeout_seconds: f64, json: bool) -> Result<()> {
    let devices = discover_lan(seconds(timeout_seconds)).await?;
    if json {
        println!("{}", terminal_safe_json(&devices, true)?);
    } else if devices.is_empty() {
        println!("No LAN OpenDisplay devices found.");
    } else {
        println!("NAME\tHOST\tPORT\tTLS\tFIRMWARE\tMAC");
        for device in devices {
            println!(
                "{}\t{}\t{}\t{}\t{}\t{}",
                escape_terminal_text(&device.name),
                escape_terminal_text(&device.hostname),
                device.port,
                if device.tls { "yes" } else { "no" },
                escape_terminal_text(device.firmware.as_deref().unwrap_or("-")),
                escape_terminal_text(device.mac.as_deref().unwrap_or("-"))
            );
        }
    }
    Ok(())
}

async fn info(args: ConnectionArgs, ble_device: Option<&str>, json: bool) -> Result<()> {
    if let Some(ble_device) = ble_device {
        let master_key = args
            .key
            .as_deref()
            .map(parse_master_key)
            .transpose()?
            .context("authenticated BLE info requires --key or OPENDISPLAY_KEY")?;
        let ble = BleTransport::new(parse_ble_selector(ble_device))
            .with_scan_timeout(seconds(args.timeout))
            .with_operation_timeout(seconds(args.timeout));
        return interrogate_and_print(SecureTransport::new(ble, master_key), json).await;
    }
    let resolved = resolve_connection(&args).await?;
    interrogate_and_print(resolved.transport()?, json).await
}

async fn interrogate_and_print<T: Transport>(transport: T, json: bool) -> Result<()> {
    let mut device = Device::new(transport);
    let info = device.interrogate().await?;
    print_device_info(&info, json)?;
    device.disconnect().await?;
    Ok(())
}

fn print_device_info(info: &DeviceInfo, json: bool) -> Result<()> {
    if json {
        println!("{}", terminal_safe_json(info, true)?);
    } else {
        println!(
            "Firmware: {} ({})",
            escape_terminal_text(&info.firmware),
            escape_terminal_text(&info.firmware_sha)
        );
        println!(
            "Display: {}x{}, panel {}, color scheme {}, rotation {}°",
            info.width,
            info.height,
            info.panel_ic_type,
            info.color_scheme,
            u16::from(info.rotation) * 90
        );
        println!(
            "Capabilities: partial={}, transmission=0x{:02x}",
            info.partial_update_support, info.transmission_modes
        );
        println!(
            "Board: manufacturer {:?}, type {:?}, revision {:?}",
            info.manufacturer_id, info.board_type, info.board_revision
        );
        if let Some(ssid) = &info.wifi_ssid {
            println!("Wi-Fi: {}", escape_terminal_text(ssid));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn upload(
    args: ConnectionArgs,
    image_path: Option<PathBuf>,
    test_pattern: bool,
    fit: FitMode,
    rotation: Rotation,
    dither: DitherArg,
    serpentine: bool,
    compress: bool,
    preview: Option<PathBuf>,
) -> Result<()> {
    let source = if test_pattern {
        DynamicImage::ImageRgb8(generate_e1003_test_pattern())
    } else {
        let path = image_path.context("IMAGE or --test-pattern is required")?;
        image::open(&path)
            .with_context(|| format!("failed to open {}", terminal_safe_path(&path)))?
    };
    let options = ImageOptions {
        fit,
        rotation,
        dither: DitherConfig {
            mode: dither.into(),
            serpentine,
            ..DitherConfig::default()
        },
    };
    eprintln!("Preparing native 1872x1404 16-level grayscale frame...");
    let prepared = prepare_e1003(&source, &options)?;
    if let Some(path) = preview {
        prepared
            .save_preview(&path)
            .with_context(|| format!("failed to save preview {}", terminal_safe_path(&path)))?;
        eprintln!("Preview saved to {}", terminal_safe_path(&path));
    }

    let resolved = resolve_connection(&args).await?;
    let mut device = Device::new(resolved.transport()?);
    let info = device.interrogate().await?;
    if info.panel_ic_type != 3001 || info.color_scheme != 6 {
        bail!(
            "device is configured as panel {} / scheme {}; run `opendisplay enable-e1003-grayscale --backup PATH` first",
            info.panel_ic_type,
            info.color_scheme
        );
    }

    let progress = ProgressBar::new(prepared.frame.len() as u64);
    progress.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta})",
        )?
        .progress_chars("=>-"),
    );
    let progress_clone = progress.clone();
    let mut update = move |sent: usize, total: usize| {
        progress_clone.set_length(total as u64);
        progress_clone.set_position(sent as u64);
    };
    let report = device
        .upload_prepared(
            &prepared,
            UploadOptions {
                compress,
                refresh_mode: RefreshMode::Full,
            },
            Some(&mut update),
        )
        .await?;
    progress.finish_with_message("refresh complete");
    println!(
        "Uploaded {} frame bytes as {} wire bytes in {} chunks (compressed={}, {} ms).",
        report.frame_bytes,
        report.wire_image_bytes,
        report.chunks,
        report.compressed,
        report.elapsed_ms
    );
    device.disconnect().await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn dashboard_upload(
    host: &str,
    port: u16,
    token: Option<&str>,
    image_path: Option<PathBuf>,
    test_pattern: bool,
    fit: FitMode,
    rotation: Rotation,
    dither: DitherArg,
    serpentine: bool,
    preview: Option<PathBuf>,
    timeout: Duration,
    wait: bool,
) -> Result<()> {
    let source = if test_pattern {
        DynamicImage::ImageRgb8(generate_e1003_test_pattern())
    } else {
        let path = image_path.context("IMAGE or --test-pattern is required")?;
        image::open(&path)
            .with_context(|| format!("failed to open {}", terminal_safe_path(&path)))?
    };
    let options = ImageOptions {
        fit,
        rotation,
        dither: DitherConfig {
            mode: dither.into(),
            serpentine,
            ..DitherConfig::default()
        },
    };
    eprintln!("Preparing native 1872x1404 16-level grayscale frame...");
    let prepared = prepare_e1003(&source, &options)?;
    if let Some(path) = preview {
        prepared
            .save_preview(&path)
            .with_context(|| format!("failed to save preview {}", terminal_safe_path(&path)))?;
        eprintln!("Preview saved to {}", terminal_safe_path(&path));
    }

    let progress = ProgressBar::new(prepared.frame.len() as u64);
    progress.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta})",
        )?
        .progress_chars("=>-"),
    );
    let progress_clone = progress.clone();
    let mut update = move |sent: usize, total: usize| {
        progress_clone.set_length(total as u64);
        progress_clone.set_position(sent as u64);
    };
    let report = if let Some(token) = token {
        upload_dashboard_frame_with_token(
            host,
            port,
            token,
            prepared.frame_bytes(),
            timeout,
            Some(&mut update),
        )
        .await?
    } else {
        upload_dashboard_frame(
            host,
            port,
            prepared.frame_bytes(),
            timeout,
            Some(&mut update),
        )
        .await?
    };
    progress.finish_with_message("frame queued");
    println!(
        "Queued {} native Gray4 bytes as revision {} at http://{}:{}/api/frame in {} ms.",
        report.frame_bytes,
        report.accepted_revision,
        escape_terminal_text(host),
        port,
        report.elapsed_ms
    );
    wait_for_dashboard_if_requested(host, port, token, report.accepted_revision, timeout, wait)
        .await?;
    Ok(())
}

async fn dashboard_layout(
    host: &str,
    port: u16,
    token: Option<&str>,
    path: &Path,
    timeout: Duration,
    wait: bool,
) -> Result<()> {
    let json = read_bounded_dashboard_json(path)?;
    let accepted = if let Some(token) = token {
        upload_dashboard_model_with_token(host, port, token, &json, timeout).await?
    } else {
        upload_dashboard_model(host, port, &json, timeout).await?
    };
    println!(
        "Queued {} dashboard JSON bytes as revision {} at http://{}:{}/api/dashboard.",
        json.len(),
        accepted.revision,
        escape_terminal_text(host),
        port
    );
    wait_for_dashboard_if_requested(host, port, token, accepted.revision, timeout, wait).await
}

async fn dashboard_watch(
    host: &str,
    port: u16,
    token: Option<&str>,
    timeout: Duration,
    status_interval_ms: u32,
) -> Result<()> {
    let subscription = DashboardSubscription {
        status_interval_ms,
        ..DashboardSubscription::default()
    };
    let mut reconnect_delay = Duration::from_millis(250);
    loop {
        let connected = if let Some(token) = token {
            DashboardWebSocketClient::connect_with_token(host, port, token, timeout).await
        } else {
            DashboardWebSocketClient::connect(host, port, timeout).await
        };
        match connected {
            Ok(mut client) => {
                if let Err(error) = client.subscribe(&subscription).await {
                    eprintln!(
                        "Live subscription failed: {}",
                        escape_terminal_text(&error.to_string())
                    );
                    tokio::time::sleep(reconnect_delay).await;
                    reconnect_delay = (reconnect_delay * 2).min(Duration::from_secs(8));
                    continue;
                }
                reconnect_delay = Duration::from_millis(250);
                loop {
                    tokio::select! {
                        result = client.next_event() => match result {
                            Ok(Some(event)) => println!("{}", terminal_safe_json(&event, false)?),
                            Ok(None) => break,
                            Err(error) => {
                                eprintln!(
                                    "Live event stream interrupted: {}",
                                    escape_terminal_text(&error.to_string())
                                );
                                break;
                            }
                        },
                        signal = tokio::signal::ctrl_c() => {
                            signal.context("failed to listen for Ctrl-C")?;
                            let _ = client.close().await;
                            return Ok(());
                        }
                    }
                }
            }
            Err(error) => eprintln!(
                "Live connection unavailable: {}",
                escape_terminal_text(&error.to_string())
            ),
        }
        eprintln!("Reconnecting in {} ms...", reconnect_delay.as_millis());
        tokio::select! {
            _ = tokio::time::sleep(reconnect_delay) => {}
            signal = tokio::signal::ctrl_c() => {
                signal.context("failed to listen for Ctrl-C")?;
                return Ok(());
            }
        }
        reconnect_delay = (reconnect_delay * 2).min(Duration::from_secs(8));
    }
}

async fn dashboard_metric(
    host: &str,
    port: u16,
    token: Option<&str>,
    index: u8,
    patch: DashboardMetricPatch,
    timeout: Duration,
    wait: bool,
) -> Result<()> {
    patch.validate(index)?;
    let mut client = if let Some(token) = token {
        DashboardWebSocketClient::connect_with_token(host, port, token, timeout).await?
    } else {
        DashboardWebSocketClient::connect(host, port, timeout).await?
    };
    client.subscribe(&DashboardSubscription::default()).await?;
    let request_id = "cli_metric";
    client.update_metric(request_id, index, &patch).await?;
    let accepted = client.wait_for_ack(request_id).await?;
    println!(
        "Queued metric {} patch as revision {} over the live dashboard connection.",
        index, accepted.revision
    );
    let _ = client.close().await;
    wait_for_dashboard_if_requested(host, port, token, accepted.revision, timeout, wait).await
}

async fn wait_for_dashboard_if_requested(
    host: &str,
    port: u16,
    token: Option<&str>,
    revision: u64,
    timeout: Duration,
    wait: bool,
) -> Result<()> {
    if !wait {
        return Ok(());
    }
    eprintln!("Waiting for e-paper refresh of revision {revision}...");
    let status = if let Some(token) = token {
        wait_dashboard_revision_with_token(host, port, token, revision, timeout).await?
    } else {
        wait_dashboard_revision(host, port, revision, timeout).await?
    };
    let region = status.last_region.map_or_else(
        || "unknown".to_owned(),
        |region| {
            format!(
                "{}x{}@{},{} ({})",
                region.width,
                region.height,
                region.x,
                region.y,
                if region.full { "full" } else { "partial" }
            )
        },
    );
    println!(
        "Rendered revision {} in {} ms (render={} ms, upload={} ms, waveform={} ms, region={}, mode={:?}, refresh_count={}).",
        status.rendered_revision,
        status.last_refresh_ms.unwrap_or(0),
        status.last_render_ms.unwrap_or(0),
        status.last_upload_ms.unwrap_or(0),
        status.last_waveform_ms.unwrap_or(0),
        region,
        status.mode,
        status.refresh_count
    );
    Ok(())
}

fn read_bounded_dashboard_json(path: &Path) -> Result<Vec<u8>> {
    let file = fs::File::open(path)
        .with_context(|| format!("failed to open dashboard JSON {}", terminal_safe_path(path)))?;
    let mut bytes = Vec::new();
    file.take((MAX_DASHBOARD_MODEL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read dashboard JSON {}", terminal_safe_path(path)))?;
    if bytes.is_empty() || bytes.len() > MAX_DASHBOARD_MODEL_BYTES {
        bail!(
            "dashboard JSON must be 1-{MAX_DASHBOARD_MODEL_BYTES} bytes, got at least {}",
            bytes.len()
        );
    }
    Ok(bytes)
}

async fn export_config(args: ConnectionArgs, output: &Path) -> Result<()> {
    let resolved = resolve_connection(&args).await?;
    let mut device = Device::new(resolved.transport()?);
    device.connect().await?;
    let config = device.read_config().await?;
    write_new_secret(output, config.as_bytes())?;
    println!(
        "Saved lossless {}-byte configuration to {} (contains secrets; mode 0600).",
        config.as_bytes().len(),
        terminal_safe_path(output)
    );
    device.disconnect().await?;
    Ok(())
}

async fn enable_grayscale(
    args: ConnectionArgs,
    ble_device: &str,
    backup: &Path,
    reboot: bool,
) -> Result<()> {
    if backup.exists() {
        bail!(
            "refusing to overwrite existing backup {}",
            terminal_safe_path(backup)
        );
    }
    let master_key = args
        .key
        .as_deref()
        .map(parse_master_key)
        .transpose()?
        .context("authenticated BLE migration requires --key or OPENDISPLAY_KEY")?;
    let selector = parse_ble_selector(ble_device);
    let ble = BleTransport::new(selector)
        .with_scan_timeout(seconds(args.timeout))
        .with_operation_timeout(seconds(args.timeout));
    let mut device = Device::new(SecureTransport::new(ble, master_key));
    let before = device.interrogate().await?;
    let mut config: ConfigContainer = device
        .config()
        .cloned()
        .context("device returned no configuration")?;
    write_new_secret(backup, config.as_bytes())?;
    println!(
        "Backed up original config to {}.",
        terminal_safe_path(backup)
    );

    let patch = config.patch_e1003_grayscale16()?;
    if !patch.display_changed && !patch.manufacturer_index_changed {
        println!("Device is already configured for native E1003 grayscale.");
    } else {
        device.write_config(&config).await?;
        // Firmware deliberately clears the application-security session after
        // reloading a saved config. Establish a fresh session before the
        // lossless read-back check.
        device
            .transport_mut()
            .authenticate()
            .await
            .context("failed to re-authenticate after config reload")?;
        let persisted = device.read_config().await?;
        if persisted.as_bytes() != config.as_bytes() {
            bail!("device read-back differs from the acknowledged grayscale config");
        }
        println!(
            "Changed panel {}/scheme {} to panel 3001/scheme 6; exact read-back verified.",
            before.panel_ic_type, before.color_scheme
        );
    }
    if reboot && (patch.display_changed || patch.manufacturer_index_changed) {
        device.reboot().await?;
        println!("Device reboot requested; allow several seconds for Wi-Fi to return.");
    } else {
        device.disconnect().await?;
    }
    Ok(())
}

fn parse_ble_selector(value: &str) -> BleDeviceSelector {
    if uuid::Uuid::parse_str(value).is_ok() {
        BleDeviceSelector::platform_identifier(value)
    } else if value.contains(':') {
        BleDeviceSelector::address(value)
    } else {
        BleDeviceSelector::name(value)
    }
}

async fn reboot(args: ConnectionArgs) -> Result<()> {
    let resolved = resolve_connection(&args).await?;
    let mut device = Device::new(resolved.transport()?);
    device.connect().await?;
    device.reboot().await?;
    println!("Reboot requested.");
    Ok(())
}

async fn resolve_connection(args: &ConnectionArgs) -> Result<ResolvedConnection> {
    let discovered = if args.host.is_none() {
        discover_lan(Duration::from_secs(4)).await?
    } else {
        Vec::new()
    };
    let resolved = resolve_connection_from_discovery(args, &discovered)?;
    eprintln!("{}", endpoint_summary(&resolved));
    Ok(resolved)
}

fn resolve_connection_from_discovery(
    args: &ConnectionArgs,
    discovered: &[DiscoveredDevice],
) -> Result<ResolvedConnection> {
    let advertised = if args.host.is_some() {
        None
    } else {
        match discovered {
            [device] => Some(device),
            [] => None,
            devices => bail!(
                "discovered {} LAN OpenDisplay devices; automatic selection requires exactly one, so run `opendisplay scan` and pass --host",
                devices.len()
            ),
        }
    };
    let host = args
        .host
        .clone()
        .or_else(|| advertised.map(|d| d.hostname.clone()))
        .context("no --host supplied and no LAN OpenDisplay device was discovered")?;
    let key = args.key.as_deref().map(parse_master_key).transpose()?;
    if args.plaintext && key.is_some() {
        bail!(
            "--plaintext cannot be combined with --key or OPENDISPLAY_KEY; a supplied key always requires TLS-PSK"
        );
    }
    let tls = if args.plaintext {
        false
    } else if args.tls || key.is_some() || advertised.is_some_and(|device| device.tls) {
        true
    } else {
        bail!(
            "{} has no authenticated security mode selected; pass --tls with --key/OPENDISPLAY_KEY, or explicitly authorize unencrypted TCP with --plaintext",
            escape_terminal_text(&host)
        )
    };
    let port = args
        .port
        // An unauthenticated advertisement may supply a port only when its
        // advertised security mode matches the fail-closed local decision.
        .or_else(|| {
            advertised
                .filter(|device| device.tls == tls)
                .map(|d| d.port)
        })
        .unwrap_or(if tls {
            OD_LAN_TLS_PORT
        } else {
            OD_LAN_TCP_PORT
        });
    if tls && key.is_none() {
        bail!(
            "{}:{port} requires TLS-PSK; pass --key or set OPENDISPLAY_KEY",
            escape_terminal_text(&host)
        );
    }
    Ok(ResolvedConnection {
        host,
        port,
        tls,
        key,
        timeout: seconds(args.timeout),
    })
}

fn endpoint_summary(connection: &ResolvedConnection) -> String {
    format!(
        "OpenDisplay endpoint: {}:{} ({})",
        escape_terminal_text(&connection.host),
        connection.port,
        if connection.tls {
            "TLS-PSK"
        } else {
            "PLAINTEXT, explicitly authorized"
        }
    )
}

fn parse_master_key(value: &str) -> Result<[u8; 16]> {
    let cleaned: Zeroizing<String> = Zeroizing::new(
        value
            .chars()
            .filter(|character| !matches!(character, ':' | ' ' | '-'))
            .collect(),
    );
    if cleaned.len() != 32 {
        bail!("master key must contain exactly 32 hexadecimal characters");
    }
    let mut key = [0_u8; 16];
    hex::decode_to_slice(cleaned.as_bytes(), &mut key)
        .context("master key contains non-hexadecimal characters")?;
    Ok(key)
}

fn seconds(value: f64) -> Duration {
    Duration::from_secs_f64(value.max(0.1))
}

fn terminal_safe_path(path: &Path) -> String {
    escape_terminal_text(&path.to_string_lossy()).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn every_dashboard_command_accepts_the_shared_token_option() {
        Cli::command().debug_assert();
        let root = Cli::command();
        for subcommand in [
            "dashboard-upload",
            "dashboard-layout",
            "dashboard-watch",
            "dashboard-metric",
        ] {
            let command = root
                .find_subcommand(subcommand)
                .expect("dashboard subcommand");
            let token = command
                .get_arguments()
                .find(|argument| argument.get_id() == "token")
                .expect("--token argument");
            assert_eq!(token.get_long(), Some("token"));
            assert_eq!(
                token.get_env(),
                Some(std::ffi::OsStr::new("E1003_DASHBOARD_TOKEN"))
            );
            assert!(token.is_hide_env_values_set());
        }
    }

    #[test]
    fn structured_json_keeps_untrusted_device_text_for_serializer_escaping() {
        let info = DeviceInfo {
            firmware: "1.2.3".into(),
            firmware_sha: "sha\n\x1b]52;c;Zm9yZ2Vk\x07".into(),
            width: 1872,
            height: 1404,
            panel_ic_type: 3001,
            color_scheme: 6,
            rotation: 0,
            partial_update_support: 0,
            transmission_modes: 0,
            manufacturer_id: None,
            board_type: None,
            board_revision: None,
            encryption_enabled: None,
            wifi_ssid: Some("ssid\x1b[2J".into()),
        };
        let json = terminal_safe_json(&info, false).unwrap();
        assert!(json.contains(r"sha\n\u001b]52"));
        assert!(json.contains(r"ssid\u001b[2J"));
        assert!(!json.contains('\x1b'));
    }

    #[test]
    fn structured_json_escapes_bidi_and_invisible_unicode_but_remains_equivalent() {
        let device = DiscoveredDevice {
            name: "café\n\x1b[2J".into(),
            hostname: "synthetic.local".into(),
            addresses: vec![],
            port: 80,
            mac: Some("02:00:00:00:00:01\x1b]52;c;Zm9yZ2Vk\x07".into()),
            tls: false,
            firmware: Some("1.2.3\u{202e}\u{200b}".into()),
            protocol_version: None,
            communication_modes: None,
            device_id: None,
            manufacturer_data: None,
            txt: Default::default(),
        };
        let json = terminal_safe_json(&device, false).unwrap();
        assert!(json.contains(r"café\n\u001b[2J"));
        assert!(json.contains(r"1.2.3\u202e\u200b"));
        assert!(!json.contains('\u{202e}'));
        assert!(!json.contains('\u{200b}'));
        assert!(!json.contains('\n'));
        assert!(!json.contains('\x1b'));
        assert!(!json.contains('\x07'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json).unwrap(),
            serde_json::to_value(&device).unwrap()
        );
    }

    #[test]
    fn ndjson_helper_preserves_structure_and_ordinary_unicode() {
        let event = serde_json::json!({
            "kind": "status",
            "label": "temperature café",
            "detail": "left\u{2066}spoof\u{2069}",
        });
        let json = terminal_safe_json(&event, false).unwrap();
        assert!(!json.contains('\n'));
        assert!(json.contains("temperature café"));
        assert!(json.contains(r"left\u2066spoof\u2069"));
        assert!(!json.contains('\u{2066}'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json).unwrap(),
            event
        );
    }

    fn synthetic_discovered(name: &str, hostname: &str, port: u16, tls: bool) -> DiscoveredDevice {
        DiscoveredDevice {
            name: name.into(),
            hostname: hostname.into(),
            addresses: vec!["192.0.2.1".parse().unwrap()],
            port,
            mac: None,
            tls,
            firmware: None,
            protocol_version: None,
            communication_modes: None,
            device_id: None,
            manufacturer_data: None,
            txt: Default::default(),
        }
    }

    fn connection_args() -> ConnectionArgs {
        ConnectionArgs {
            host: None,
            port: None,
            tls: false,
            plaintext: false,
            key: None,
            timeout: 15.0,
        }
    }

    #[test]
    fn supplied_key_forces_tls_despite_plaintext_mdns_metadata() {
        let mut args = connection_args();
        args.key = Some("00112233445566778899aabbccddeeff".into());
        let advertised = synthetic_discovered("ODABC123", "odabc123.local", 2446, false);
        let resolved = resolve_connection_from_discovery(&args, &[advertised]).unwrap();
        assert!(resolved.tls);
        assert_eq!(resolved.port, OD_LAN_TLS_PORT);
        assert!(resolved.key.is_some());
    }

    #[test]
    fn plaintext_requires_an_explicit_flag() {
        let args = connection_args();
        let advertised = synthetic_discovered("ODABC123", "odabc123.local", 2446, false);
        let error = resolve_connection_from_discovery(&args, &[advertised])
            .err()
            .expect("implicit plaintext must fail");
        assert!(error.to_string().contains("--plaintext"));

        let mut explicit = connection_args();
        explicit.plaintext = true;
        let advertised = synthetic_discovered("ODABC123", "odabc123.local", 2446, false);
        let resolved = resolve_connection_from_discovery(&explicit, &[advertised]).unwrap();
        assert!(!resolved.tls);
        assert_eq!(resolved.port, OD_LAN_TCP_PORT);
    }

    #[test]
    fn automatic_selection_rejects_multiple_devices() {
        let mut args = connection_args();
        args.key = Some("00112233445566778899aabbccddeeff".into());
        let devices = [
            synthetic_discovered("ODABC123", "one.local", 2447, true),
            synthetic_discovered("ODDEF456", "two.local", 2447, true),
        ];
        let error = resolve_connection_from_discovery(&args, &devices)
            .err()
            .expect("ambiguous discovery must fail");
        assert!(error.to_string().contains("exactly one"));
        assert!(error.to_string().contains("--host"));
    }

    #[test]
    fn explicit_host_ignores_unauthenticated_discovery_metadata() {
        let mut args = connection_args();
        args.host = Some("operator-selected.local".into());
        args.key = Some("00112233445566778899aabbccddeeff".into());
        let forged = synthetic_discovered("ODABC123", "attacker.local", 2446, false);
        let resolved = resolve_connection_from_discovery(&args, &[forged]).unwrap();
        assert_eq!(resolved.host, "operator-selected.local");
        assert_eq!(resolved.port, OD_LAN_TLS_PORT);
        assert!(resolved.tls);
    }

    #[test]
    fn endpoint_summary_is_terminal_safe_and_names_security_mode() {
        let connection = ResolvedConnection {
            host: "peer\n\x1b[2J\u{202e}".into(),
            port: OD_LAN_TLS_PORT,
            tls: true,
            key: Some([0; 16]),
            timeout: Duration::from_secs(1),
        };
        let summary = endpoint_summary(&connection);
        assert!(summary.contains("TLS-PSK"));
        assert!(!summary.contains('\n'));
        assert!(!summary.contains('\x1b'));
        assert!(!summary.contains('\u{202e}'));
    }

    #[test]
    fn caller_controlled_paths_are_terminal_safe_without_changing_plain_text() {
        let malicious = Path::new("preview\n\x1b[2J\x1b]52;c;Zm9yZ2Vk\x07\u{202e}\u{2066}.png");
        let escaped = terminal_safe_path(malicious);
        assert!(escaped.contains(r"\n"));
        assert!(escaped.contains(r"\u{1b}[2J"));
        assert!(escaped.contains(r"\u{7}"));
        assert!(escaped.contains(r"\u{202e}"));
        assert!(escaped.contains(r"\u{2066}"));
        assert!(!escaped.contains('\n'));
        assert!(!escaped.contains('\x1b'));
        assert!(!escaped.contains('\x07'));
        assert!(!escaped.contains('\u{202e}'));
        assert!(!escaped.contains('\u{2066}'));
        assert_eq!(
            terminal_safe_path(Path::new("local/preview.png")),
            "local/preview.png"
        );
    }
}

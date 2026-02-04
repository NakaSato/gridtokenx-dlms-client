//! DLMS Simulator CLI
//!
//! Run a simulated DLMS meter for testing.

use clap::Parser;
use tracing::{info, Level};
use tracing_subscriber::FmtSubscriber;

use gridtokenx_dlms_client::{
    SimulatorServer, SimulatorConfig,
    simulator::meter_data::{SimulatedMeter, MeterProfile},
};

#[derive(Parser, Debug)]
#[command(name = "dlms-simulator")]
#[command(author, version, about = "DLMS/COSEM meter simulator", long_about = None)]
struct Args {
    /// Port to listen on
    #[arg(short, long, default_value = "4059")]
    port: u16,

    /// Meter serial number
    #[arg(short, long, default_value = "SIM00000001")]
    serial: String,

    /// Initial import energy in kWh
    #[arg(long, default_value = "1234.567")]
    import_kwh: f64,

    /// Initial export energy in kWh
    #[arg(long, default_value = "567.890")]
    export_kwh: f64,

    /// Use HDLC framing instead of TCP wrapper
    #[arg(long)]
    hdlc: bool,

    /// LLS authentication password
    #[arg(long, default_value = "00000000")]
    password: String,

    /// Verbose output
    #[arg(short, long)]
    verbose: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Set up logging
    let level = if args.verbose { Level::DEBUG } else { Level::INFO };
    let subscriber = FmtSubscriber::builder()
        .with_max_level(level)
        .with_target(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber)?;

    // Create meter profile
    let profile = MeterProfile {
        serial_number: args.serial.clone(),
        manufacturer: "GTX".to_string(),
        model: "DLMS-SIM-1000".to_string(),
        firmware_version: "1.0.0".to_string(),
        initial_import_wh: (args.import_kwh * 1000.0) as u64,
        initial_export_wh: (args.export_kwh * 1000.0) as u64,
        nominal_voltage: 2300,
        max_current: 1000,
        phases: 1,
    };

    info!("Starting DLMS Simulator");
    info!("  Serial: {}", profile.serial_number);
    info!("  Port: {}", args.port);
    info!("  Protocol: {}", if args.hdlc { "HDLC" } else { "TCP Wrapper" });
    info!("  Import: {:.3} kWh", args.import_kwh);
    info!("  Export: {:.3} kWh", args.export_kwh);

    // Create simulator config
    let config = SimulatorConfig {
        port: args.port,
        use_hdlc: args.hdlc,
        lls_password: Some(args.password),
        verbose: args.verbose,
        ..Default::default()
    };

    // Create meter and server
    let meter = SimulatedMeter::with_profile(profile);
    let mut server = SimulatorServer::with_meter(config, meter);

    // Handle Ctrl+C
    let server_handle = server.meter();
    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        info!("Shutting down...");
        std::process::exit(0);
    });

    // Run server
    server.start().await?;

    Ok(())
}

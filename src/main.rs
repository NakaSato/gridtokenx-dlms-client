//! GridTokenX DLMS Client - Main Entry Point
//!
//! This binary provides a CLI for reading smart meters and
//! signing readings for the GridTokenX Oracle.

use std::path::PathBuf;
use clap::{Parser, Subcommand};
use tracing::{info, Level};
use tracing_subscriber::FmtSubscriber;

use gridtokenx_dlms_client::{
    DlmsClient, ObisCode, TransportConfig, OracleSigner,
    MeterConfigBackup, RestoreOptions,
    MultiMeterReader, MeterConfig as MultiMeterConfig,
};

#[derive(Parser)]
#[command(name = "dlms-client")]
#[command(author = "GridTokenX Team")]
#[command(version = "0.1.0")]
#[command(about = "DLMS/COSEM client for GridTokenX Smart Grid Oracle")]
struct Cli {
    /// Meter IP address
    #[arg(short = 'H', long, default_value = "127.0.0.1")]
    host: String,
    
    /// Meter port
    #[arg(short, long, default_value = "4059")]
    port: u16,
    
    /// Authentication password (for LLS)
    #[arg(short = 'P', long)]
    password: Option<String>,
    
    /// Solana keypair file for signing
    #[arg(short, long)]
    keypair: Option<PathBuf>,
    
    /// Oracle program ID
    #[arg(long)]
    program_id: Option<String>,
    
    /// Verbose output
    #[arg(short, long)]
    verbose: bool,
    
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Read meter information
    Info,
    
    /// Read energy registers
    Energy,
    
    /// Read instantaneous values
    Instant,
    
    /// Read a specific OBIS code
    Read {
        /// OBIS code (e.g., "1-0:1.8.0.255")
        obis: String,
        
        /// COSEM class ID
        #[arg(short, long, default_value = "3")]
        class_id: u16,
        
        /// Attribute ID
        #[arg(short, long, default_value = "2")]
        attribute: u8,
    },
    
    /// Read load profile (15-minute intervals)
    Profile {
        /// Number of entries to read
        #[arg(short, long, default_value = "96")]
        count: u32,
        
        /// Output as JSON
        #[arg(short, long)]
        json: bool,
        
        /// Read by time range (hours ago)
        #[arg(long)]
        hours: Option<u32>,
    },
    
    /// Read event log
    Events {
        /// Number of events to read
        #[arg(short, long, default_value = "20")]
        count: u32,
        
        /// Output as JSON
        #[arg(short, long)]
        json: bool,
    },
    
    /// Take a complete meter snapshot
    Snapshot {
        /// Output as JSON
        #[arg(short, long)]
        json: bool,
    },
    
    /// Sign a reading for oracle submission
    Sign {
        /// Output file for signed reading
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    
    /// Control disconnect relay
    Relay {
        /// Action: connect or disconnect
        action: String,
    },
    
    /// Backup meter configuration
    Backup {
        /// Output file for backup
        #[arg(short, long, default_value = "meter_backup.json")]
        output: PathBuf,
        
        /// Optional description
        #[arg(short, long)]
        description: Option<String>,
    },
    
    /// Restore meter configuration from backup
    Restore {
        /// Backup file to restore from
        #[arg(short, long)]
        input: PathBuf,
        
        /// Dry run (don't actually write)
        #[arg(long)]
        dry_run: bool,
        
        /// Restore only safe settings (no communication)
        #[arg(long)]
        safe: bool,
    },
    
    /// Synchronize meter clock
    Sync {
        /// Time to set (ISO 8601 format, e.g., "2024-01-15T10:30:00"). Uses system time if not specified.
        #[arg(short, long)]
        time: Option<String>,
        
        /// Timezone offset in minutes from UTC (e.g., 420 for UTC+7)
        #[arg(short = 'z', long, default_value = "0")]
        timezone: i16,
        
        /// Show current meter time instead of setting
        #[arg(long)]
        show: bool,
    },
    
    /// Read from multiple meters in parallel
    Multi {
        /// JSON file with meter configurations
        #[arg(short = 'f', long)]
        config: Option<PathBuf>,
        
        /// Additional hosts in format "id:host:port" (can be repeated)
        #[arg(short = 'M', long = "meter", value_name = "ID:HOST:PORT")]
        meters: Vec<String>,
        
        /// Maximum concurrent connections
        #[arg(short = 'c', long, default_value = "10")]
        concurrent: usize,
        
        /// Output as JSON
        #[arg(short, long)]
        json: bool,
        
        /// Read only energy (faster)
        #[arg(short, long)]
        energy_only: bool,
    },

    /// Associate with HLS-SHA256 authentication
    #[cfg(feature = "hls")]
    HlsConnect {
        /// HLS secret (hex string)
        #[arg(short, long)]
        secret: String,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    
    // Setup logging
    let level = if cli.verbose { Level::DEBUG } else { Level::INFO };
    let subscriber = FmtSubscriber::builder()
        .with_max_level(level)
        .with_target(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber)?;
    
    // Handle multi-meter command separately (doesn't use single client)
    if let Commands::Multi { config, meters, concurrent, json, energy_only } = cli.command {
        return cmd_multi(config, meters, concurrent, json, energy_only).await;
    }
    
    // Create transport config
    let config = TransportConfig::tcp(&cli.host, cli.port);
    
    // Create client
    let mut client = DlmsClient::new(config).await?;
    
    // Connect
    info!("Connecting to meter at {}:{}", cli.host, cli.port);
    client.connect().await?;
    
    // Authenticate
    if let Some(password) = &cli.password {
        info!("Authenticating with LLS");
        client.associate_lls(password.as_bytes()).await?;
    } else {
        info!("Associating as public client");
        client.associate_public().await?;
    }
    
    // Execute command
    let result = match cli.command {
        Commands::Info => cmd_info(&mut client).await,
        Commands::Energy => cmd_energy(&mut client).await,
        Commands::Instant => cmd_instant(&mut client).await,
        Commands::Read { obis, class_id, attribute } => {
            cmd_read(&mut client, &obis, class_id, attribute).await
        }
        Commands::Profile { count, json, hours } => {
            cmd_profile(&mut client, count, json, hours).await
        }
        Commands::Events { count, json } => cmd_events(&mut client, count, json).await,
        Commands::Snapshot { json } => cmd_snapshot(&mut client, json).await,
        Commands::Sign { output } => {
            cmd_sign(&mut client, cli.keypair, cli.program_id, output).await
        }
        Commands::Relay { action } => cmd_relay(&mut client, &action).await,
        Commands::Backup { output, description } => {
            cmd_backup(&mut client, output, description).await
        }
        Commands::Restore { input, dry_run, safe } => {
            cmd_restore(&mut client, input, dry_run, safe).await
        }
        Commands::Sync { time, timezone, show } => {
            cmd_sync(&mut client, time, timezone, show).await
        }
        Commands::Multi { .. } => unreachable!(), // Handled above
        #[cfg(feature = "hls")]
        Commands::HlsConnect { secret } => cmd_hls_connect(&mut client, &secret).await,
    };
    
    // Disconnect
    client.disconnect().await?;
    
    result
}

async fn cmd_info(client: &mut DlmsClient) -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Meter Information ===");
    
    match client.get_serial_number().await {
        Ok(serial) => println!("Serial Number: {}", serial),
        Err(e) => println!("Serial Number: <error: {}>", e),
    }
    
    // Try to read firmware version
    match client.get(ObisCode::FIRMWARE_VERSION, 1, 2).await {
        Ok(fw) => {
            if let Some(s) = fw.as_string() {
                println!("Firmware: {}", s);
            }
        }
        Err(_) => {}
    }
    
    // Try to read meter clock
    match client.get(ObisCode::CLOCK, 8, 2).await {
        Ok(time) => {
            println!("Meter Clock: {:?}", time);
        }
        Err(_) => {}
    }
    
    Ok(())
}

async fn cmd_energy(client: &mut DlmsClient) -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Energy Readings ===");
    
    let energy = client.read_energy().await?;
    
    println!("Import: {:.3} kWh", energy.import_kwh());
    println!("Export: {:.3} kWh", energy.export_kwh());
    println!("Net:    {:.3} kWh", energy.net_kwh());
    
    // Read tariff registers
    for tariff in 1..=4 {
        let obis = ObisCode::new(1, 0, 1, 8, tariff, 255);
        if let Ok(reading) = client.get_register(obis).await {
            if let Some(value) = reading.scaled_value {
                println!("Import T{}: {:.3} {}", tariff, value, reading.unit_symbol());
            }
        }
    }
    
    Ok(())
}

async fn cmd_instant(client: &mut DlmsClient) -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Instantaneous Values ===");
    
    // Power
    if let Ok(power) = client.read_power().await {
        println!("Active Power: {:.1} W", power.active_power_w);
        if let Some(reactive) = power.reactive_power_var {
            println!("Reactive Power: {:.1} var", reactive);
        }
        if let Some(pf) = power.power_factor {
            println!("Power Factor: {:.3}", pf);
        }
    }
    
    // Voltage and Current per phase
    let phases = client.read_phases().await?;
    for phase in phases {
        println!("Phase L{}:", phase.phase);
        println!("  Voltage: {:.1} V", phase.voltage_v);
        println!("  Current: {:.3} A", phase.current_a);
    }
    
    // Frequency
    if let Ok(reading) = client.get_register(ObisCode::FREQUENCY).await {
        if let Some(freq) = reading.scaled_value {
            println!("Frequency: {:.2} Hz", freq);
        }
    }
    
    Ok(())
}

async fn cmd_read(
    client: &mut DlmsClient,
    obis_str: &str,
    class_id: u16,
    attribute: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let obis: ObisCode = obis_str.parse()?;
    
    println!("Reading {} (class {}, attribute {})", obis, class_id, attribute);
    
    let value = client.get(obis, class_id, attribute).await?;
    
    println!("Value: {:?}", value);
    
    if let Some(num) = value.as_f64() {
        println!("Numeric: {}", num);
    }
    if let Some(s) = value.as_string() {
        println!("String: {}", s);
    }
    
    Ok(())
}

async fn cmd_profile(
    client: &mut DlmsClient,
    count: u32,
    json: bool,
    hours: Option<u32>,
) -> Result<(), Box<dyn std::error::Error>> {
    use chrono::{Duration, Utc};
    
    let entries = if let Some(h) = hours {
        // Read by time range
        let to = Utc::now();
        let from = to - Duration::hours(h as i64);
        info!("Reading load profile from {} to {}", from, to);
        client.read_load_profile_range(from, to).await?
    } else {
        // Read by entry count
        info!("Reading last {} load profile entries", count);
        client.read_load_profile_entries(1, count).await?
    };
    
    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
    } else {
        println!("=== Load Profile ({} entries) ===", entries.len());
        println!("{:<20} {:>12} {:>12} {:>10}", "Timestamp", "Import(Wh)", "Export(Wh)", "Power(W)");
        println!("{}", "-".repeat(60));
        
        for entry in &entries {
            let ts = entry.timestamp
                .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| "N/A".to_string());
            
            println!("{:<20} {:>12} {:>12} {:>10}",
                ts,
                entry.import_wh,
                entry.export_wh,
                entry.active_power_w
            );
        }
        
        // Summary
        if !entries.is_empty() {
            let total_import: i64 = entries.iter().map(|e| e.import_wh).sum();
            let total_export: i64 = entries.iter().map(|e| e.export_wh).sum();
            let avg_power: f64 = entries.iter().map(|e| e.active_power_w as f64).sum::<f64>() / entries.len() as f64;
            
            println!("{}", "-".repeat(60));
            println!("Period Total Import: {} Wh ({:.3} kWh)", total_import, total_import as f64 / 1000.0);
            println!("Period Total Export: {} Wh ({:.3} kWh)", total_export, total_export as f64 / 1000.0);
            println!("Average Power: {:.1} W", avg_power);
        }
    }
    
    Ok(())
}

async fn cmd_events(
    client: &mut DlmsClient,
    count: u32,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    info!("Reading last {} event log entries", count);
    let events = client.read_event_log(count).await?;
    
    if json {
        println!("{}", serde_json::to_string_pretty(&events)?);
    } else {
        println!("=== Event Log ({} entries) ===", events.len());
        println!("{:<20} {:>6} {}", "Timestamp", "Code", "Description");
        println!("{}", "-".repeat(60));
        
        for event in &events {
            let ts = event.timestamp
                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_else(|| "N/A".to_string());
            
            println!("{:<20} {:>6} {}", ts, event.event_code, event.description);
        }
    }
    
    Ok(())
}

async fn cmd_snapshot(
    client: &mut DlmsClient,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let snapshot = client.get_snapshot().await?;
    
    if json {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
    } else {
        println!("=== Meter Snapshot ===");
        println!("Meter ID: {}", snapshot.meter_id);
        println!("Timestamp: {}", snapshot.timestamp);
        println!();
        println!("Energy:");
        println!("  Import: {:.3} kWh", snapshot.energy.import_kwh());
        println!("  Export: {:.3} kWh", snapshot.energy.export_kwh());
        println!("  Net:    {:.3} kWh", snapshot.energy.net_kwh());
        
        if let Some(power) = &snapshot.power {
            println!();
            println!("Power: {:.1} W", power.active_power_w);
        }
        
        if !snapshot.phases.is_empty() {
            println!();
            println!("Phases:");
            for phase in &snapshot.phases {
                println!("  L{}: {:.1} V, {:.3} A", phase.phase, phase.voltage_v, phase.current_a);
            }
        }
        
        if let Some(freq) = snapshot.frequency_hz {
            println!();
            println!("Frequency: {:.2} Hz", freq);
        }
    }
    
    Ok(())
}

async fn cmd_sign(
    client: &mut DlmsClient,
    keypair_path: Option<PathBuf>,
    program_id: Option<String>,
    output: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Check for required arguments
    let keypair_path = keypair_path
        .ok_or("Keypair file required for signing (--keypair)")?;
    let program_id = program_id
        .ok_or("Program ID required for signing (--program-id)")?;
    
    // Read energy
    let energy = client.read_energy().await?;
    
    info!("Reading: import={} Wh, export={} Wh", energy.import_wh, energy.export_wh);
    
    // Create signer
    let signer = OracleSigner::from_keypair_file(
        keypair_path.to_str().unwrap(),
        &program_id,
    )?;
    
    info!("Signer pubkey: {}", signer.pubkey());
    
    // Sign the reading
    let signed = signer.sign_reading(&energy)?;
    
    let json = signed.to_json()?;
    
    if let Some(output_path) = output {
        std::fs::write(&output_path, &json)?;
        println!("Signed reading written to: {}", output_path.display());
    } else {
        println!("{}", json);
    }
    
    Ok(())
}

async fn cmd_relay(
    client: &mut DlmsClient,
    action: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    match action.to_lowercase().as_str() {
        "connect" | "on" | "1" => {
            info!("Reconnecting relay...");
            client.reconnect_relay().await?;
            println!("Relay connected");
        }
        "disconnect" | "off" | "0" => {
            info!("Disconnecting relay...");
            client.disconnect_relay().await?;
            println!("Relay disconnected");
        }
        _ => {
            return Err(format!("Unknown action: {}. Use 'connect' or 'disconnect'", action).into());
        }
    }
    
    Ok(())
}

async fn cmd_backup(
    client: &mut DlmsClient,
    output: PathBuf,
    description: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Configuration Backup ===");
    println!("Creating meter configuration backup...");
    
    let mut backup = client.backup_config().await?;
    
    if let Some(desc) = description {
        backup.metadata.description = Some(desc);
    }
    
    // Save to file
    backup.save_to_file(&output).await?;
    
    // Show summary
    let summary = backup.summary();
    println!();
    println!("Backup Summary:");
    println!("  Meter: {} {} ({})", summary.manufacturer, summary.model, summary.meter_serial);
    println!("  Created: {}", summary.created_at);
    println!("  Clock config: {}", if summary.has_clock { "Yes" } else { "No" });
    println!("  HDLC config: {}", if summary.has_hdlc { "Yes" } else { "No" });
    println!("  TCP/UDP config: {}", if summary.has_tcp_udp { "Yes" } else { "No" });
    println!("  Registers: {}", summary.num_registers);
    println!("  Tariff schedules: {}", summary.num_tariff_schedules);
    println!("  Special days: {}", summary.num_special_days);
    println!();
    println!("Backup saved to: {}", output.display());
    
    Ok(())
}

async fn cmd_restore(
    client: &mut DlmsClient,
    input: PathBuf,
    dry_run: bool,
    safe: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Configuration Restore ===");
    
    // Load backup
    let backup = MeterConfigBackup::load_from_file(&input).await?;
    let summary = backup.summary();
    
    println!("Backup Info:");
    println!("  Meter: {} {} ({})", summary.manufacturer, summary.model, summary.meter_serial);
    println!("  Created: {}", summary.created_at);
    if let Some(ref desc) = backup.metadata.description {
        println!("  Description: {}", desc);
    }
    println!();
    
    // Determine restore options
    let options = if safe {
        println!("Using SAFE restore mode (no communication settings)");
        RestoreOptions::safe()
    } else {
        println!("Using FULL restore mode");
        RestoreOptions::all()
    };
    
    let options = RestoreOptions {
        dry_run,
        ..options
    };
    
    if dry_run {
        println!("DRY RUN MODE - no changes will be made");
    }
    println!();
    
    // Perform restore
    let result = client.restore_config(&backup, &options).await?;
    
    // Show results
    println!("Restore Results:");
    println!("  Items restored: {}", result.items_restored);
    println!("  Items failed: {}", result.items_failed);
    
    if !result.errors.is_empty() {
        println!();
        println!("Errors:");
        for error in &result.errors {
            println!("  - {}", error);
        }
    }
    
    if result.success {
        println!();
        println!("Configuration restore completed successfully!");
    } else {
        println!();
        println!("Configuration restore completed with errors.");
    }
    
    Ok(())
}

async fn cmd_sync(
    client: &mut DlmsClient,
    time: Option<String>,
    timezone: i16,
    show: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use chrono::{DateTime, NaiveDateTime, Utc, Local, TimeZone};
    
    println!("=== Clock Synchronization ===");
    
    // If show flag, just read and display current time
    if show {
        match client.get_clock().await {
            Ok(meter_time) => {
                println!("Meter Time:");
                println!("  Date: {:04}-{:02}-{:02}", meter_time.year, meter_time.month, meter_time.day);
                println!("  Time: {:02}:{:02}:{:02}.{:02}", 
                         meter_time.hour, meter_time.minute, meter_time.second, meter_time.hundredths);
                println!("  Day of Week: {}", meter_time.day_of_week);
                println!("  Timezone: {} minutes from UTC", meter_time.deviation);
                println!("  Status: 0x{:02X}", meter_time.clock_status);
                
                if let Some(utc_time) = meter_time.to_datetime_utc() {
                    println!("  UTC: {}", utc_time.format("%Y-%m-%d %H:%M:%S"));
                }
                
                // Show drift from system time
                let now = Utc::now();
                if let Some(meter_utc) = meter_time.to_datetime_utc() {
                    let drift = now.signed_duration_since(meter_utc);
                    let drift_secs = drift.num_seconds();
                    if drift_secs.abs() > 1 {
                        println!();
                        if drift_secs > 0 {
                            println!("  Drift: Meter is {} seconds behind system", drift_secs);
                        } else {
                            println!("  Drift: Meter is {} seconds ahead of system", -drift_secs);
                        }
                    } else {
                        println!("  Drift: <1 second (synchronized)");
                    }
                }
            }
            Err(e) => {
                println!("Failed to read meter clock: {}", e);
            }
        }
        return Ok(());
    }
    
    // Determine time to set
    let datetime: DateTime<Utc> = if let Some(ref time_str) = time {
        // Parse ISO 8601 format
        if let Ok(dt) = DateTime::parse_from_rfc3339(time_str) {
            dt.with_timezone(&Utc)
        } else if let Ok(naive) = NaiveDateTime::parse_from_str(time_str, "%Y-%m-%dT%H:%M:%S") {
            Utc.from_utc_datetime(&naive)
        } else if let Ok(naive) = NaiveDateTime::parse_from_str(time_str, "%Y-%m-%d %H:%M:%S") {
            Utc.from_utc_datetime(&naive)
        } else {
            return Err(format!("Invalid time format: {}. Use ISO 8601 format (e.g., 2024-01-15T10:30:00)", time_str).into());
        }
    } else {
        // Use current system time
        Utc::now()
    };
    
    let local: DateTime<Local> = datetime.into();
    
    println!("Setting meter clock:");
    println!("  UTC Time: {}", datetime.format("%Y-%m-%d %H:%M:%S"));
    println!("  Local Time: {}", local.format("%Y-%m-%d %H:%M:%S"));
    println!("  Timezone Offset: {} minutes", timezone);
    println!();
    
    // Set the clock
    match client.set_clock(&datetime, timezone).await {
        Ok(()) => {
            println!("✓ Meter clock synchronized successfully!");
            
            // Verify by reading back
            if let Ok(meter_time) = client.get_clock().await {
                println!();
                println!("Verification - Meter now shows:");
                println!("  {:04}-{:02}-{:02} {:02}:{:02}:{:02}", 
                         meter_time.year, meter_time.month, meter_time.day,
                         meter_time.hour, meter_time.minute, meter_time.second);
            }
        }
        Err(e) => {
            println!("✗ Failed to set meter clock: {}", e);
            return Err(e.into());
        }
    }
    
    Ok(())
}
async fn cmd_multi(
    config_file: Option<PathBuf>,
    meter_args: Vec<String>,
    concurrent: usize,
    json_output: bool,
    energy_only: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Multi-Meter Reading ===");
    
    // Build the multi-meter reader
    let mut reader = if let Some(ref path) = config_file {
        println!("Loading configuration from: {}", path.display());
        MultiMeterReader::load_from_file(path).await?
    } else {
        MultiMeterReader::new()
    };
    
    // Add meters from command line arguments
    for arg in meter_args {
        let parts: Vec<&str> = arg.split(':').collect();
        if parts.len() < 3 {
            eprintln!("Warning: Invalid meter format '{}', expected 'id:host:port[:password]'", arg);
            continue;
        }
        
        let id = parts[0].to_string();
        let host = parts[1].to_string();
        let port: u16 = parts[2].parse().map_err(|_| {
            format!("Invalid port in meter '{}': {}", id, parts[2])
        })?;
        
        let mut config = MultiMeterConfig::new(id.clone(), host, port);
        if parts.len() > 3 {
            config = config.with_password(parts[3]);
        }
        
        reader.add_meter(config);
    }
    
    if reader.is_empty() {
        return Err("No meters configured. Use --config or --meter options.".into());
    }
    
    let reader = reader.with_max_concurrent(concurrent);
    
    println!("Configured meters: {}", reader.len());
    println!("Max concurrent: {}", concurrent);
    println!("Mode: {}", if energy_only { "Energy only" } else { "Full snapshot" });
    println!();
    
    // Read meters
    let result = if energy_only {
        reader.read_all_energy().await
    } else {
        reader.read_all().await
    };
    
    // Output results
    if json_output {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!("=== Results ===");
        println!();
        println!("Summary:");
        println!("  Successful: {}/{}", result.success_count, result.results.len());
        println!("  Failed: {}", result.failure_count);
        println!("  Total time: {}ms", result.total_duration_ms);
        println!();
        
        // Show successful readings
        if result.success_count > 0 {
            println!("Successful Readings:");
            for r in result.successful() {
                if let Some(ref energy) = r.energy {
                    println!("  {} - Import: {:.3} kWh, Export: {:.3} kWh ({}ms)",
                             r.meter_id,
                             energy.import_kwh(),
                             energy.export_kwh(),
                             r.duration_ms);
                } else {
                    println!("  {} - Read successful ({}ms)", r.meter_id, r.duration_ms);
                }
            }
            println!();
            
            // Show totals
            let total_import = result.total_import_kwh();
            let total_export = result.total_export_kwh();
            if total_import > 0.0 || total_export > 0.0 {
                println!("Totals:");
                println!("  Total Import: {:.3} kWh", total_import);
                println!("  Total Export: {:.3} kWh", total_export);
                println!("  Net Energy:   {:.3} kWh", total_import - total_export);
                println!();
            }
        }
        
        // Show failures
        if result.failure_count > 0 {
            println!("Failed Readings:");
            for r in result.failed() {
                println!("  {} - {} ({}ms)", 
                         r.meter_id, 
                         r.error.as_deref().unwrap_or("Unknown error"),
                         r.duration_ms);
            }
            println!();
        }
    }
    
    Ok(())
}
//! Example: Read Smart Meter and Sign for Oracle
//!
//! This example demonstrates the complete workflow:
//! 1. Connect to a DLMS meter
//! 2. Authenticate (LLS or HLS)
//! 3. Read energy registers
//! 4. Sign the reading for Solana Oracle
//!
//! Run with: cargo run --example read_meter

use std::env;
use gridtokenx_dlms_client::{
    DlmsClient, ObisCode, TransportConfig, OracleSigner,
    cosem::interface::EnergyReading,
    error::Result,
};
use tracing::{info, Level};
use tracing_subscriber::FmtSubscriber;

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize logging
    let subscriber = FmtSubscriber::builder()
        .with_max_level(Level::INFO)
        .finish();
    tracing::subscriber::set_global_default(subscriber).ok();
    
    // Configuration from environment or defaults
    let host = env::var("METER_HOST").unwrap_or_else(|_| "192.168.1.100".to_string());
    let port: u16 = env::var("METER_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(4059);
    let password = env::var("METER_PASSWORD").ok();
    
    println!("=== GridTokenX DLMS Client Example ===\n");
    
    // Create transport configuration
    let config = TransportConfig::tcp(&host, port)
        .with_io_timeout(std::time::Duration::from_secs(30));
    
    println!("Connecting to meter at {}:{}", host, port);
    
    // Create client
    let mut client = DlmsClient::new(config).await?;
    
    // Connect (TCP layer)
    client.connect().await?;
    println!("✓ TCP connection established");
    
    // Authenticate
    if let Some(pwd) = password {
        println!("Authenticating with password...");
        client.associate_lls(pwd.as_bytes()).await?;
        println!("✓ LLS authentication successful");
    } else {
        println!("Associating as public client...");
        client.associate_public().await?;
        println!("✓ Public association successful");
    }
    
    // Read meter serial number
    println!("\n--- Meter Information ---");
    match client.get_serial_number().await {
        Ok(serial) => println!("Serial Number: {}", serial),
        Err(e) => println!("Serial Number: (error: {})", e),
    }
    
    // Read energy registers
    println!("\n--- Energy Registers ---");
    
    // Active Energy Import (Total consumption)
    println!("\nReading Active Energy Import (1.0.1.8.0.255)...");
    match client.get_register(ObisCode::ACTIVE_ENERGY_IMPORT).await {
        Ok(reading) => {
            println!("  Description: {}", reading.description());
            println!("  Raw value: {:?}", reading.value);
            if let Some(scaled) = reading.scaled_value {
                println!("  Scaled value: {:.3} {}", scaled, reading.unit_symbol());
            }
        }
        Err(e) => println!("  Error: {}", e),
    }
    
    // Active Energy Export (Solar generation)
    println!("\nReading Active Energy Export (1.0.2.8.0.255)...");
    match client.get_register(ObisCode::ACTIVE_ENERGY_EXPORT).await {
        Ok(reading) => {
            println!("  Description: {}", reading.description());
            if let Some(scaled) = reading.scaled_value {
                println!("  Scaled value: {:.3} {}", scaled, reading.unit_symbol());
            }
        }
        Err(e) => println!("  Error: {} (export may not be available)", e),
    }
    
    // Read instantaneous values
    println!("\n--- Instantaneous Values ---");
    
    // Voltage L1
    match client.get_register(ObisCode::VOLTAGE_L1).await {
        Ok(reading) => {
            if let Some(v) = reading.scaled_value {
                println!("Voltage L1: {:.1} V", v);
            }
        }
        Err(_) => {}
    }
    
    // Current L1
    match client.get_register(ObisCode::CURRENT_L1).await {
        Ok(reading) => {
            if let Some(i) = reading.scaled_value {
                println!("Current L1: {:.3} A", i);
            }
        }
        Err(_) => {}
    }
    
    // Power
    match client.get_register(ObisCode::INSTANT_POWER_IMPORT).await {
        Ok(reading) => {
            if let Some(p) = reading.scaled_value {
                println!("Active Power: {:.1} W", p);
            }
        }
        Err(_) => {}
    }
    
    // Frequency
    match client.get_register(ObisCode::FREQUENCY).await {
        Ok(reading) => {
            if let Some(f) = reading.scaled_value {
                println!("Frequency: {:.2} Hz", f);
            }
        }
        Err(_) => {}
    }
    
    // Get complete energy reading
    println!("\n--- Energy Summary ---");
    let energy = client.read_energy().await?;
    println!("Import: {:.3} kWh", energy.import_kwh());
    println!("Export: {:.3} kWh", energy.export_kwh());
    println!("Net:    {:.3} kWh", energy.net_kwh());
    
    // Sign for Oracle (if keypair is available)
    println!("\n--- Oracle Signing ---");
    if let (Ok(keypair_path), Ok(program_id)) = (
        env::var("SOLANA_KEYPAIR"),
        env::var("ORACLE_PROGRAM_ID"),
    ) {
        println!("Signing reading for Solana Oracle...");
        
        match OracleSigner::from_keypair_file(&keypair_path, &program_id) {
            Ok(signer) => {
                println!("Signer pubkey: {}", signer.pubkey());
                
                let signed = signer.sign_reading(&energy)?;
                println!("\nSigned Reading:");
                println!("{}", signed.to_json()?);
            }
            Err(e) => println!("Could not load keypair: {}", e),
        }
    } else {
        println!("Skipping signing (set SOLANA_KEYPAIR and ORACLE_PROGRAM_ID env vars)");
        
        // Show what the message would look like
        println!("\nUnsigned message preview:");
        println!("  Meter ID: {}", energy.meter_id);
        println!("  Import: {} Wh", energy.import_wh);
        println!("  Export: {} Wh", energy.export_wh);
        println!("  Timestamp: {}", energy.timestamp);
    }
    
    // Disconnect
    println!("\n--- Disconnecting ---");
    client.disconnect().await?;
    println!("✓ Disconnected from meter");
    
    println!("\n=== Example Complete ===");
    
    Ok(())
}

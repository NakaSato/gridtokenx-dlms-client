//! # GridTokenX DLMS Client
//!
//! A Rust implementation of the DLMS/COSEM protocol (IEC 62056) for the
//! GridTokenX Smart Grid Oracle Bridge.
//!
//! ## Architecture
//!
//! This library implements the DLMS Client (Primary Station) to communicate
//! with smart meters (Secondary Station) and sign readings for Solana.
//!
//! ## Protocol Layers
//!
//! - **COSEM**: Data model layer - defines OBIS codes and interface objects
//! - **DLMS**: Messaging layer - GET/SET/ACTION requests
//! - **HDLC/TCP Wrapper**: Transport layer
//!
//! ## Example
//!
//! ```rust,no_run
//! use gridtokenx_dlms_client::{DlmsClient, ObisCode, TransportConfig};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let config = TransportConfig::tcp("192.168.1.100", 4059);
//!     let mut client = DlmsClient::new(config).await?;
//!     
//!     // Connect and associate with public access
//!     client.connect().await?;
//!     client.associate_public().await?;
//!     
//!     // Read active energy import (1.0.1.8.0.255)
//!     let obis = ObisCode::ACTIVE_ENERGY_IMPORT;
//!     let reading = client.get_register(obis).await?;
//!     
//!     println!("Energy: {:?}", reading.value);
//!     Ok(())
//! }
//! ```

pub mod protocol;
pub mod transport;
pub mod cosem;
pub mod crypto;
pub mod client;
pub mod oracle;
pub mod error;
pub mod simulator;
pub mod discovery;
pub mod config;
pub mod multi;

// Re-exports for convenience
pub use client::{DlmsClient, LoadProfileEntry, EventLogEntry};
pub use cosem::obis::ObisCode;
pub use cosem::data::{CosemData, CosemDateTime};
pub use transport::TransportConfig;
pub use transport::{TlsTransport, TlsConfig, DtlsTransport, DtlsConfig};
pub use error::{DlmsError, Result};
pub use oracle::OracleSigner;
pub use simulator::{SimulatorServer, SimulatorConfig, SimulatedMeter};
pub use discovery::MeterDiscovery;
pub use config::{MeterConfigBackup, RestoreOptions, BackupSummary};
pub use multi::{MultiMeterReader, MeterConfig, MeterResult, MultiMeterResult};

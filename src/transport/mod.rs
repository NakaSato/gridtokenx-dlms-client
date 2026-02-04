//! Transport Layer
//!
//! Handles TCP/HDLC communication with meters.

pub mod tcp;
pub mod udp;
pub mod serial;
pub mod config;
pub mod tls;
pub mod dtls;

#[cfg(feature = "serial")]
pub mod serial_impl;

pub use tcp::TcpTransport;
pub use udp::{UdpTransport, UdpConfig};
pub use serial::{SerialTransport, SerialConfig, Parity};
pub use config::TransportConfig;
pub use tls::{TlsTransport, TlsConfig, TlsConnectionInfo};
pub use dtls::{DtlsTransport, DtlsConfig, DtlsConnectionInfo};

#[cfg(feature = "serial")]
pub use serial_impl::{RealSerialTransport, RealModeEHandshake, list_serial_ports};

use async_trait::async_trait;
use crate::error::Result;

/// Transport trait for DLMS communication
#[async_trait]
pub trait Transport: Send + Sync {
    /// Connect to the meter
    async fn connect(&mut self) -> Result<()>;
    
    /// Disconnect from the meter
    async fn disconnect(&mut self) -> Result<()>;
    
    /// Send data and receive response
    async fn send_receive(&mut self, data: &[u8]) -> Result<Vec<u8>>;
    
    /// Check if connected
    fn is_connected(&self) -> bool;
}

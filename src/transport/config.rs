//! Transport Configuration

use std::time::Duration;
use serde::{Deserialize, Serialize};
use crate::protocol::constants::ports;

/// Transport configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportConfig {
    /// Transport type
    pub transport_type: TransportType,
    /// Host address
    pub host: String,
    /// Port number
    pub port: u16,
    /// Connection timeout
    #[serde(with = "humantime_serde")]
    pub connect_timeout: Duration,
    /// Read/write timeout
    #[serde(with = "humantime_serde")]
    pub io_timeout: Duration,
    /// Client address for HDLC
    pub client_address: u8,
    /// Server upper address
    pub server_upper_address: u8,
    /// Server lower address (logical device)
    pub server_lower_address: u8,
    /// Use DLMS wrapper (TCP/UDP) instead of HDLC
    pub use_wrapper: bool,
    /// Wrapper source address
    pub wrapper_source: u16,
    /// Wrapper destination address
    pub wrapper_destination: u16,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            transport_type: TransportType::Tcp,
            host: "127.0.0.1".to_string(),
            port: ports::DLMS_TCP,
            connect_timeout: Duration::from_secs(10),
            io_timeout: Duration::from_secs(30),
            client_address: 0x01,
            server_upper_address: 0x01,
            server_lower_address: 0x00,
            use_wrapper: true,  // TCP typically uses wrapper
            wrapper_source: 0x0001,
            wrapper_destination: 0x0001,
        }
    }
}

impl TransportConfig {
    /// Create TCP transport config
    pub fn tcp(host: &str, port: u16) -> Self {
        Self {
            transport_type: TransportType::Tcp,
            host: host.to_string(),
            port,
            use_wrapper: true,
            ..Default::default()
        }
    }
    
    /// Create TCP config with default port
    pub fn tcp_default(host: &str) -> Self {
        Self::tcp(host, ports::DLMS_TCP)
    }
    
    /// Create UDP transport config
    pub fn udp(host: &str, port: u16) -> Self {
        Self {
            transport_type: TransportType::Udp,
            host: host.to_string(),
            port,
            use_wrapper: true,  // UDP uses wrapper
            ..Default::default()
        }
    }
    
    /// Create serial/HDLC transport config
    pub fn serial(device: &str, client_addr: u8) -> Self {
        Self {
            transport_type: TransportType::Serial,
            host: device.to_string(),
            port: 0,
            client_address: client_addr,
            use_wrapper: false,  // Serial uses HDLC
            ..Default::default()
        }
    }
    
    /// Set connection timeout
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }
    
    /// Set I/O timeout
    pub fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }
    
    /// Set client address
    pub fn with_client_address(mut self, addr: u8) -> Self {
        self.client_address = addr;
        self
    }
    
    /// Set server addresses
    pub fn with_server_address(mut self, upper: u8, lower: u8) -> Self {
        self.server_upper_address = upper;
        self.server_lower_address = lower;
        self
    }
    
    /// Set wrapper addresses
    pub fn with_wrapper_addresses(mut self, source: u16, destination: u16) -> Self {
        self.wrapper_source = source;
        self.wrapper_destination = destination;
        self
    }
    
    /// Get full address string
    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Transport type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportType {
    /// TCP/IP with DLMS wrapper
    Tcp,
    /// UDP/IP with DLMS wrapper
    Udp,
    /// Serial with HDLC framing
    Serial,
}

// Support for humantime duration serialization
mod humantime_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::time::Duration;
    
    pub fn serialize<S>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        duration.as_secs().serialize(serializer)
    }
    
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        let secs = u64::deserialize(deserializer)?;
        Ok(Duration::from_secs(secs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_tcp_config() {
        let config = TransportConfig::tcp("192.168.1.100", 4059);
        assert_eq!(config.host, "192.168.1.100");
        assert_eq!(config.port, 4059);
        assert!(config.use_wrapper);
    }
}

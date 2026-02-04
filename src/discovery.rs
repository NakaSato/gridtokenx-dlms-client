//! Meter Discovery
//!
//! Utilities for discovering DLMS meters on the network.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use bytes::{Bytes, BytesMut, BufMut};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::error::{DlmsError, Result};
use crate::protocol::wrapper::WrapperFrame;

/// Discovered meter information
#[derive(Debug, Clone)]
pub struct DiscoveredMeter {
    /// IP address
    pub address: IpAddr,
    /// Port number
    pub port: u16,
    /// Response time in milliseconds
    pub response_time_ms: u64,
    /// Meter identification (if available)
    pub identification: Option<MeterIdentification>,
    /// Protocol type
    pub protocol: DiscoveredProtocol,
}

/// Meter identification from discovery
#[derive(Debug, Clone)]
pub struct MeterIdentification {
    /// Manufacturer ID
    pub manufacturer: String,
    /// Device type
    pub device_type: u32,
    /// Device address
    pub device_address: u32,
}

/// Discovered protocol type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveredProtocol {
    /// TCP wrapper
    TcpWrapper,
    /// UDP wrapper
    UdpWrapper,
    /// HDLC over TCP
    HdlcTcp,
}

/// Discovery configuration
#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    /// Discovery timeout per target
    pub timeout: Duration,
    /// Number of retries
    pub retries: u32,
    /// Ports to scan
    pub ports: Vec<u16>,
    /// Broadcast discovery enabled
    pub broadcast: bool,
    /// Broadcast address
    pub broadcast_addr: Ipv4Addr,
    /// Concurrent scan limit
    pub concurrent_limit: usize,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(2),
            retries: 1,
            ports: vec![4059, 4060, 4061], // Common DLMS ports
            broadcast: true,
            broadcast_addr: Ipv4Addr::new(255, 255, 255, 255),
            concurrent_limit: 50,
        }
    }
}

/// Meter discovery service
pub struct MeterDiscovery {
    config: DiscoveryConfig,
    discovered: Arc<Mutex<HashMap<SocketAddr, DiscoveredMeter>>>,
}

impl MeterDiscovery {
    /// Create new discovery service
    pub fn new(config: DiscoveryConfig) -> Self {
        Self {
            config,
            discovered: Arc::new(Mutex::new(HashMap::new())),
        }
    }
    
    /// Create with default configuration
    pub fn default_config() -> Self {
        Self::new(DiscoveryConfig::default())
    }
    
    /// Discover meters on a specific subnet
    pub async fn discover_subnet(&self, subnet: Ipv4Addr, mask: u8) -> Result<Vec<DiscoveredMeter>> {
        let hosts = generate_hosts(subnet, mask);
        info!("Scanning {} hosts on {}/{}", hosts.len(), subnet, mask);
        
        let mut tasks = Vec::new();
        let semaphore = Arc::new(tokio::sync::Semaphore::new(self.config.concurrent_limit));
        
        for host in hosts {
            for &port in &self.config.ports {
                let addr = SocketAddr::new(IpAddr::V4(host), port);
                let config = self.config.clone();
                let discovered = Arc::clone(&self.discovered);
                let permit = Arc::clone(&semaphore);
                
                tasks.push(tokio::spawn(async move {
                    let _permit = permit.acquire().await;
                    if let Ok(meter) = probe_meter(addr, &config).await {
                        discovered.lock().await.insert(addr, meter);
                    }
                }));
            }
        }
        
        // Wait for all tasks
        for task in tasks {
            let _ = task.await;
        }
        
        let meters: Vec<_> = self.discovered.lock().await.values().cloned().collect();
        info!("Discovered {} meters", meters.len());
        
        Ok(meters)
    }
    
    /// Discover using broadcast
    pub async fn discover_broadcast(&self) -> Result<Vec<DiscoveredMeter>> {
        if !self.config.broadcast {
            return Ok(Vec::new());
        }
        
        info!("Starting broadcast discovery");
        
        let socket = UdpSocket::bind("0.0.0.0:0").await
            .map_err(|e| DlmsError::ConnectionError(e.to_string()))?;
        
        socket.set_broadcast(true)
            .map_err(|e| DlmsError::ConnectionError(e.to_string()))?;
        
        // Build discovery probe
        let probe = build_discovery_probe();
        
        for &port in &self.config.ports {
            let target = SocketAddr::new(IpAddr::V4(self.config.broadcast_addr), port);
            
            if let Err(e) = socket.send_to(&probe, target).await {
                warn!("Broadcast send failed: {}", e);
                continue;
            }
            
            // Collect responses
            let mut buf = [0u8; 1024];
            let deadline = tokio::time::Instant::now() + self.config.timeout;
            
            loop {
                match timeout(
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                    socket.recv_from(&mut buf)
                ).await {
                    Ok(Ok((n, addr))) => {
                        if let Ok(meter) = parse_discovery_response(&buf[..n], addr) {
                            self.discovered.lock().await.insert(addr, meter);
                        }
                    }
                    _ => break,
                }
            }
        }
        
        let meters: Vec<_> = self.discovered.lock().await.values().cloned().collect();
        Ok(meters)
    }
    
    /// Probe a specific address
    pub async fn probe(&self, host: &str, port: u16) -> Result<DiscoveredMeter> {
        let addr = format!("{}:{}", host, port)
            .parse()
            .map_err(|e| DlmsError::ConfigError(format!("Invalid address: {}", e)))?;
        
        probe_meter(addr, &self.config).await
    }
    
    /// Get all discovered meters
    pub async fn get_discovered(&self) -> Vec<DiscoveredMeter> {
        self.discovered.lock().await.values().cloned().collect()
    }
    
    /// Clear discovered meters
    pub async fn clear(&self) {
        self.discovered.lock().await.clear();
    }
}

/// Generate all host addresses in a subnet
fn generate_hosts(subnet: Ipv4Addr, mask: u8) -> Vec<Ipv4Addr> {
    let subnet_u32 = u32::from(subnet);
    let mask_bits = !((1u32 << (32 - mask)) - 1);
    let network = subnet_u32 & mask_bits;
    let broadcast = network | !mask_bits;
    
    // Skip network and broadcast addresses
    ((network + 1)..broadcast)
        .map(Ipv4Addr::from)
        .collect()
}

/// Probe a single meter
async fn probe_meter(addr: SocketAddr, config: &DiscoveryConfig) -> Result<DiscoveredMeter> {
    let start = std::time::Instant::now();
    
    for attempt in 0..=config.retries {
        debug!("Probing {} (attempt {})", addr, attempt + 1);
        
        match probe_tcp_wrapper(addr, config.timeout).await {
            Ok(id) => {
                return Ok(DiscoveredMeter {
                    address: addr.ip(),
                    port: addr.port(),
                    response_time_ms: start.elapsed().as_millis() as u64,
                    identification: id,
                    protocol: DiscoveredProtocol::TcpWrapper,
                });
            }
            Err(_) if attempt < config.retries => continue,
            Err(e) => return Err(e),
        }
    }
    
    Err(DlmsError::ConnectionTimeout(config.timeout.as_millis() as u64))
}

/// Probe using TCP wrapper protocol
async fn probe_tcp_wrapper(addr: SocketAddr, timeout_duration: Duration) -> Result<Option<MeterIdentification>> {
    let stream = timeout(timeout_duration, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| DlmsError::ConnectionTimeout(timeout_duration.as_millis() as u64))?
        .map_err(|e| DlmsError::ConnectionError(e.to_string()))?;
    
    // Build minimal AARQ to test if it's a DLMS server
    let aarq = build_minimal_aarq();
    let frame = WrapperFrame::new(0x0001, 0x0001, aarq);
    
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = stream;
    
    stream.write_all(&frame.encode()).await
        .map_err(|e| DlmsError::ConnectionError(e.to_string()))?;
    
    let mut buf = [0u8; 256];
    let n = timeout(timeout_duration, stream.read(&mut buf))
        .await
        .map_err(|_| DlmsError::ConnectionTimeout(timeout_duration.as_millis() as u64))?
        .map_err(|e| DlmsError::ConnectionError(e.to_string()))?;
    
    if n < 8 {
        return Err(DlmsError::ProtocolError("Response too short".to_string()));
    }
    
    // Check if it's a valid AARE
    let response = WrapperFrame::parse(&buf[..n])?;
    
    if response.data.is_empty() || response.data[0] != 0x61 {
        return Err(DlmsError::ProtocolError("Not AARE response".to_string()));
    }
    
    // Parse identification from AARE (simplified)
    Ok(None)
}

/// Build minimal AARQ for probing
fn build_minimal_aarq() -> Bytes {
    Bytes::from_static(&[
        0x60, 0x1D, // AARQ tag, length
        0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01, // Application context
        0xBE, 0x10, 0x04, 0x0E, // User-information
        0x01, 0x00, 0x00, 0x00, 0x06, 0x5F, 0x1F, 0x04, 0x00, // xDLMS initiate
        0x00, 0x7E, 0x1F, 0x04, 0xB0, // Conformance block
    ])
}

/// Build discovery probe packet
fn build_discovery_probe() -> Bytes {
    // Use wrapper frame with AARQ
    let aarq = build_minimal_aarq();
    WrapperFrame::new(0x0001, 0xFFFF, aarq).encode().into()
}

/// Parse discovery response
fn parse_discovery_response(data: &[u8], addr: SocketAddr) -> Result<DiscoveredMeter> {
    if data.len() < 8 {
        return Err(DlmsError::ProtocolError("Response too short".to_string()));
    }
    
    let frame = WrapperFrame::parse(data)?;
    
    if frame.data.is_empty() || frame.data[0] != 0x61 {
        return Err(DlmsError::ProtocolError("Not AARE".to_string()));
    }
    
    Ok(DiscoveredMeter {
        address: addr.ip(),
        port: addr.port(),
        response_time_ms: 0,
        identification: None,
        protocol: DiscoveredProtocol::UdpWrapper,
    })
}

/// Network scan result
#[derive(Debug, Clone)]
pub struct ScanResult {
    /// Total hosts scanned
    pub hosts_scanned: usize,
    /// Meters found
    pub meters_found: usize,
    /// Scan duration
    pub duration: Duration,
    /// Errors encountered
    pub errors: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_hosts() {
        let hosts = generate_hosts(Ipv4Addr::new(192, 168, 1, 0), 30);
        assert_eq!(hosts.len(), 2); // /30 = 4 addresses - network - broadcast = 2
        
        let hosts = generate_hosts(Ipv4Addr::new(192, 168, 1, 0), 24);
        assert_eq!(hosts.len(), 254); // /24 = 256 - 2 = 254
    }

    #[test]
    fn test_discovery_config_default() {
        let config = DiscoveryConfig::default();
        assert!(config.ports.contains(&4059));
        assert!(config.broadcast);
    }

    #[tokio::test]
    async fn test_discovery_creation() {
        let discovery = MeterDiscovery::default_config();
        let discovered = discovery.get_discovered().await;
        assert!(discovered.is_empty());
    }

    #[test]
    fn test_build_probe() {
        let probe = build_discovery_probe();
        assert!(probe.len() > 8); // At least wrapper header
    }
}

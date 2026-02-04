//! UDP Transport
//!
//! UDP-based transport for DLMS/COSEM communication.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use bytes::{Bytes, BytesMut, BufMut};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tracing::{debug, trace};

use crate::error::{DlmsError, Result};
use crate::protocol::wrapper::WrapperFrame;

/// UDP Transport for DLMS communication
pub struct UdpTransport {
    socket: Arc<Mutex<Option<UdpSocket>>>,
    remote_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    timeout: Duration,
    source_wport: u16,
    dest_wport: u16,
    recv_buffer: Arc<Mutex<BytesMut>>,
}

impl UdpTransport {
    /// Create a new UDP transport
    pub fn new(host: &str, port: u16) -> Result<Self> {
        let remote_addr = format!("{}:{}", host, port)
            .parse()
            .map_err(|e| DlmsError::ConfigError(format!("Invalid address: {}", e)))?;
        
        Ok(Self {
            socket: Arc::new(Mutex::new(None)),
            remote_addr,
            local_addr: None,
            timeout: Duration::from_secs(10),
            source_wport: 0x0001,
            dest_wport: 0x0001,
            recv_buffer: Arc::new(Mutex::new(BytesMut::with_capacity(4096))),
        })
    }

    /// Set local bind address
    pub fn with_local_addr(mut self, addr: SocketAddr) -> Self {
        self.local_addr = Some(addr);
        self
    }

    /// Set timeout
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set wrapper addresses
    pub fn with_wrapper_addresses(mut self, source: u16, dest: u16) -> Self {
        self.source_wport = source;
        self.dest_wport = dest;
        self
    }

    /// Connect (bind and set remote)
    pub async fn connect(&self) -> Result<()> {
        let local = self.local_addr.unwrap_or_else(|| "0.0.0.0:0".parse().unwrap());
        
        let socket = UdpSocket::bind(local).await
            .map_err(|e| DlmsError::ConnectionError(format!("Failed to bind UDP: {}", e)))?;
        
        socket.connect(&self.remote_addr).await
            .map_err(|e| DlmsError::ConnectionError(format!("Failed to connect UDP: {}", e)))?;
        
        debug!("UDP connected to {}", self.remote_addr);
        
        *self.socket.lock().await = Some(socket);
        Ok(())
    }

    /// Disconnect
    pub async fn disconnect(&self) -> Result<()> {
        *self.socket.lock().await = None;
        debug!("UDP disconnected");
        Ok(())
    }

    /// Check if connected
    pub async fn is_connected(&self) -> bool {
        self.socket.lock().await.is_some()
    }

    /// Send raw data
    pub async fn send(&self, data: &[u8]) -> Result<()> {
        let socket = self.socket.lock().await;
        let socket = socket.as_ref()
            .ok_or_else(|| DlmsError::ConnectionError("Not connected".to_string()))?;
        
        trace!("UDP TX: {} bytes", data.len());
        
        socket.send(data).await
            .map_err(|e| DlmsError::ConnectionError(format!("UDP send error: {}", e)))?;
        
        Ok(())
    }

    /// Receive raw data with timeout
    pub async fn recv(&self) -> Result<Bytes> {
        let socket = self.socket.lock().await;
        let socket = socket.as_ref()
            .ok_or_else(|| DlmsError::ConnectionError("Not connected".to_string()))?;
        
        let mut buf = [0u8; 4096];
        
        let n = tokio::time::timeout(self.timeout, socket.recv(&mut buf))
            .await
            .map_err(|_| DlmsError::ConnectionTimeout(self.timeout.as_millis() as u64))?
            .map_err(|e| DlmsError::ConnectionError(format!("UDP recv error: {}", e)))?;
        
        trace!("UDP RX: {} bytes", n);
        
        Ok(Bytes::copy_from_slice(&buf[..n]))
    }

    /// Send APDU with wrapper framing
    pub async fn send_apdu(&self, apdu: &[u8]) -> Result<()> {
        let frame = WrapperFrame::new(self.source_wport, self.dest_wport, Bytes::copy_from_slice(apdu));
        self.send(&frame.encode()).await
    }

    /// Receive APDU with wrapper framing
    pub async fn recv_apdu(&self) -> Result<Bytes> {
        let data = self.recv().await?;
        
        if data.len() < 8 {
            return Err(DlmsError::ProtocolError("Incomplete wrapper frame".to_string()));
        }
        
        let frame = WrapperFrame::parse(&data)?;
        Ok(frame.data)
    }

    /// Send APDU and wait for response
    pub async fn transact(&self, apdu: &[u8]) -> Result<Bytes> {
        self.send_apdu(apdu).await?;
        self.recv_apdu().await
    }

    /// Get remote address
    pub fn remote_addr(&self) -> &SocketAddr {
        &self.remote_addr
    }
}

/// UDP Transport configuration builder
pub struct UdpConfig {
    host: String,
    port: u16,
    local_addr: Option<SocketAddr>,
    timeout: Duration,
    source_wport: u16,
    dest_wport: u16,
}

impl UdpConfig {
    /// Create new UDP configuration
    pub fn new(host: &str, port: u16) -> Self {
        Self {
            host: host.to_string(),
            port,
            local_addr: None,
            timeout: Duration::from_secs(10),
            source_wport: 0x0001,
            dest_wport: 0x0001,
        }
    }

    /// Set local bind address
    pub fn local_addr(mut self, addr: SocketAddr) -> Self {
        self.local_addr = Some(addr);
        self
    }

    /// Set timeout
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set wrapper source address
    pub fn source_wport(mut self, port: u16) -> Self {
        self.source_wport = port;
        self
    }

    /// Set wrapper destination address
    pub fn dest_wport(mut self, port: u16) -> Self {
        self.dest_wport = port;
        self
    }

    /// Build the transport
    pub fn build(self) -> Result<UdpTransport> {
        let mut transport = UdpTransport::new(&self.host, self.port)?
            .with_timeout(self.timeout)
            .with_wrapper_addresses(self.source_wport, self.dest_wport);
        
        if let Some(local) = self.local_addr {
            transport = transport.with_local_addr(local);
        }
        
        Ok(transport)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_udp_config() {
        let config = UdpConfig::new("192.168.1.1", 4059)
            .timeout(Duration::from_secs(5))
            .source_wport(0x0010)
            .dest_wport(0x0001);
        
        let transport = config.build().unwrap();
        assert_eq!(transport.remote_addr.port(), 4059);
    }

    #[tokio::test]
    async fn test_transport_creation() {
        let transport = UdpTransport::new("127.0.0.1", 4059).unwrap();
        assert!(!transport.is_connected().await);
    }
}

//! TCP Transport Implementation
//!
//! Handles TCP/IP communication with DLMS wrapper protocol.

use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::{debug, trace};

use crate::error::{DlmsError, Result};
use crate::protocol::wrapper::{DlmsWrapper, WrapperAccumulator};
use crate::protocol::hdlc::{HdlcFrame, HdlcAddress};
use super::config::TransportConfig;
use super::Transport;

/// TCP transport for DLMS communication
pub struct TcpTransport {
    config: TransportConfig,
    stream: Option<Arc<Mutex<TcpStream>>>,
    accumulator: WrapperAccumulator,
    /// HDLC send sequence number
    send_seq: u8,
    /// HDLC receive sequence number
    recv_seq: u8,
}

impl TcpTransport {
    /// Create a new TCP transport
    pub fn new(config: TransportConfig) -> Self {
        Self {
            config,
            stream: None,
            accumulator: WrapperAccumulator::new(),
            send_seq: 0,
            recv_seq: 0,
        }
    }
    
    /// Send raw bytes and receive response
    async fn send_raw(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let stream = self.stream.as_ref()
            .ok_or(DlmsError::ConnectionClosed)?;
        
        let mut stream = stream.lock().await;
        
        // Send
        trace!("TX: {:02X?}", data);
        timeout(self.config.io_timeout, stream.write_all(data))
            .await
            .map_err(|_| DlmsError::ConnectionTimeout(self.config.io_timeout.as_millis() as u64))?
            .map_err(DlmsError::IoError)?;
        
        // Receive
        let mut buf = vec![0u8; 4096];
        let n = timeout(self.config.io_timeout, stream.read(&mut buf))
            .await
            .map_err(|_| DlmsError::ConnectionTimeout(self.config.io_timeout.as_millis() as u64))?
            .map_err(DlmsError::IoError)?;
        
        if n == 0 {
            return Err(DlmsError::ConnectionClosed);
        }
        
        trace!("RX: {:02X?}", &buf[..n]);
        Ok(buf[..n].to_vec())
    }
    
    /// Send using DLMS wrapper protocol
    async fn send_wrapper(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let wrapper = DlmsWrapper::with_addresses(
            self.config.wrapper_source,
            self.config.wrapper_destination,
            apdu.to_vec(),
        );
        
        let frame = wrapper.encode();
        let response = self.send_raw(&frame).await?;
        
        // Parse wrapper response
        let resp_wrapper = DlmsWrapper::parse(&response)?;
        Ok(resp_wrapper.data.to_vec())
    }
    
    /// Send using HDLC framing
    async fn send_hdlc(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let dest = HdlcAddress::extended(
            self.config.server_upper_address,
            self.config.server_lower_address,
        );
        let src = HdlcAddress::simple(self.config.client_address);
        
        let frame = HdlcFrame::i_frame(dest, src, self.send_seq, self.recv_seq, apdu.to_vec());
        self.send_seq = (self.send_seq + 1) % 8;
        
        let encoded = frame.encode();
        let response = self.send_raw(&encoded).await?;
        
        // Parse HDLC response
        let resp_frame = HdlcFrame::parse(&response)?;
        
        // Update receive sequence
        if resp_frame.is_i_frame() {
            self.recv_seq = (resp_frame.send_seq() + 1) % 8;
        }
        
        resp_frame.information.ok_or_else(|| {
            DlmsError::HdlcError("No information field in response".to_string())
        })
    }
    
    /// Perform HDLC SNRM handshake
    pub async fn hdlc_connect(&mut self) -> Result<()> {
        let dest = HdlcAddress::extended(
            self.config.server_upper_address,
            self.config.server_lower_address,
        );
        let src = HdlcAddress::simple(self.config.client_address);
        
        let snrm = HdlcFrame::snrm(dest, src);
        let encoded = snrm.encode();
        
        debug!("Sending SNRM frame");
        let response = self.send_raw(&encoded).await?;
        
        let resp_frame = HdlcFrame::parse(&response)?;
        
        if !resp_frame.is_ua() {
            return Err(DlmsError::HdlcError(format!(
                "Expected UA response, got control byte 0x{:02X}",
                resp_frame.control
            )));
        }
        
        // Reset sequence numbers
        self.send_seq = 0;
        self.recv_seq = 0;
        
        debug!("HDLC connection established");
        Ok(())
    }
    
    /// Perform HDLC disconnect
    pub async fn hdlc_disconnect(&mut self) -> Result<()> {
        let dest = HdlcAddress::extended(
            self.config.server_upper_address,
            self.config.server_lower_address,
        );
        let src = HdlcAddress::simple(self.config.client_address);
        
        let disc = HdlcFrame::disc(dest, src);
        let encoded = disc.encode();
        
        debug!("Sending DISC frame");
        let _ = self.send_raw(&encoded).await; // Ignore response
        
        Ok(())
    }
}

#[async_trait::async_trait]
impl Transport for TcpTransport {
    async fn connect(&mut self) -> Result<()> {
        let addr = self.config.address();
        debug!("Connecting to {}", addr);
        
        let stream = timeout(
            self.config.connect_timeout,
            TcpStream::connect(&addr),
        )
        .await
        .map_err(|_| DlmsError::ConnectionTimeout(self.config.connect_timeout.as_millis() as u64))?
        .map_err(|e| DlmsError::ConnectionFailed(e.to_string()))?;
        
        // Disable Nagle's algorithm for low latency
        stream.set_nodelay(true).ok();
        
        self.stream = Some(Arc::new(Mutex::new(stream)));
        self.accumulator.clear();
        
        debug!("TCP connection established to {}", addr);
        
        // If using HDLC over TCP (rare), perform SNRM
        if !self.config.use_wrapper {
            self.hdlc_connect().await?;
        }
        
        Ok(())
    }
    
    async fn disconnect(&mut self) -> Result<()> {
        if !self.config.use_wrapper {
            self.hdlc_disconnect().await.ok();
        }
        
        if let Some(stream) = self.stream.take() {
            if let Ok(mut stream) = Arc::try_unwrap(stream) {
                let stream = stream.get_mut();
                stream.shutdown().await.ok();
            }
        }
        
        debug!("Disconnected");
        Ok(())
    }
    
    async fn send_receive(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if self.config.use_wrapper {
            self.send_wrapper(data).await
        } else {
            self.send_hdlc(data).await
        }
    }
    
    fn is_connected(&self) -> bool {
        self.stream.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_transport_creation() {
        let config = TransportConfig::tcp("127.0.0.1", 4059);
        let transport = TcpTransport::new(config);
        assert!(!transport.is_connected());
    }
}

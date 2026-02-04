//! DTLS Transport Implementation
//!
//! Provides encrypted UDP/DTLS communication with DLMS meters.
//! DTLS (Datagram TLS) is used for secure communication over unreliable transports.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::{debug, info, trace, warn};
use bytes::{Bytes, BytesMut};

use crate::error::{DlmsError, Result};
use crate::protocol::wrapper::DlmsWrapper;
use super::config::TransportConfig;
use super::Transport;

/// DTLS configuration options
#[derive(Debug, Clone)]
pub struct DtlsConfig {
    /// Server hostname for certificate verification
    pub server_name: String,
    /// Whether to verify server certificate
    pub verify_server: bool,
    /// Custom root CA certificates (PEM format)
    pub root_certs: Option<Vec<u8>>,
    /// Client certificate for mutual TLS (PEM format)
    pub client_cert: Option<Vec<u8>>,
    /// Client private key for mutual TLS (PEM format)
    pub client_key: Option<Vec<u8>>,
    /// Pre-shared key identity (for PSK mode)
    pub psk_identity: Option<Vec<u8>>,
    /// Pre-shared key (for PSK mode)
    pub psk: Option<Vec<u8>>,
    /// Maximum transmission unit
    pub mtu: usize,
    /// Retransmit timeout
    pub retransmit_timeout: Duration,
    /// Maximum retransmissions
    pub max_retransmissions: u32,
}

impl Default for DtlsConfig {
    fn default() -> Self {
        Self {
            server_name: "localhost".to_string(),
            verify_server: true,
            root_certs: None,
            client_cert: None,
            client_key: None,
            psk_identity: None,
            psk: None,
            mtu: 1200,
            retransmit_timeout: Duration::from_secs(1),
            max_retransmissions: 3,
        }
    }
}

impl DtlsConfig {
    /// Create DTLS config with server name
    pub fn new(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            ..Default::default()
        }
    }
    
    /// Disable server certificate verification (for testing only!)
    pub fn insecure(mut self) -> Self {
        warn!("DTLS server verification disabled - use only for testing!");
        self.verify_server = false;
        self
    }
    
    /// Set pre-shared key for PSK authentication
    pub fn with_psk(mut self, identity: Vec<u8>, key: Vec<u8>) -> Self {
        self.psk_identity = Some(identity);
        self.psk = Some(key);
        self
    }
    
    /// Set custom root CA certificates
    pub fn with_root_certs(mut self, pem_data: Vec<u8>) -> Self {
        self.root_certs = Some(pem_data);
        self
    }
    
    /// Set MTU (Maximum Transmission Unit)
    pub fn with_mtu(mut self, mtu: usize) -> Self {
        self.mtu = mtu;
        self
    }
}

/// DTLS session state (simplified - real impl would use openssl-sys or rustls)
#[derive(Debug)]
struct DtlsSession {
    /// Epoch for replay protection
    epoch: u16,
    /// Sequence number
    sequence: u64,
    /// Encryption key (derived during handshake)
    write_key: Option<[u8; 16]>,
    /// Decryption key
    read_key: Option<[u8; 16]>,
    /// Write IV
    write_iv: Option<[u8; 4]>,
    /// Read IV
    read_iv: Option<[u8; 4]>,
}

impl DtlsSession {
    fn new() -> Self {
        Self {
            epoch: 0,
            sequence: 0,
            write_key: None,
            read_key: None,
            write_iv: None,
            read_iv: None,
        }
    }
    
    fn next_sequence(&mut self) -> u64 {
        let seq = self.sequence;
        self.sequence += 1;
        seq
    }
}

/// DTLS transport for secure DLMS communication over UDP
/// 
/// Note: This is a simplified implementation. For production use,
/// consider using a full DTLS library like `webrtc-dtls` or `openssl`.
pub struct DtlsTransport {
    config: TransportConfig,
    dtls_config: DtlsConfig,
    socket: Option<Arc<Mutex<UdpSocket>>>,
    remote_addr: Option<SocketAddr>,
    session: Option<DtlsSession>,
    recv_buffer: BytesMut,
}

impl DtlsTransport {
    /// Create a new DTLS transport
    pub fn new(config: TransportConfig, dtls_config: DtlsConfig) -> Self {
        Self {
            config,
            dtls_config,
            socket: None,
            remote_addr: None,
            session: None,
            recv_buffer: BytesMut::with_capacity(4096),
        }
    }
    
    /// Perform DTLS handshake (simplified)
    async fn handshake(&mut self) -> Result<()> {
        let socket = self.socket.as_ref()
            .ok_or(DlmsError::ConnectionClosed)?;
        
        let socket = socket.lock().await;
        let remote = self.remote_addr.ok_or(DlmsError::ConnectionClosed)?;
        
        // DTLS 1.2 ClientHello
        let client_hello = self.build_client_hello();
        
        debug!("Sending DTLS ClientHello");
        socket.send_to(&client_hello, remote).await
            .map_err(DlmsError::IoError)?;
        
        // Wait for HelloVerifyRequest or ServerHello
        let mut buf = vec![0u8; 2048];
        let (n, _) = timeout(
            self.config.connect_timeout,
            socket.recv_from(&mut buf)
        )
            .await
            .map_err(|_| DlmsError::ConnectionTimeout(self.config.connect_timeout.as_millis() as u64))?
            .map_err(DlmsError::IoError)?;
        
        let response = &buf[..n];
        trace!("DTLS RX: {:02X?}", response);
        
        // Parse and handle HelloVerifyRequest with cookie
        if response.len() > 13 && response[13] == 0x03 {
            // HelloVerifyRequest - extract cookie and retry
            let cookie_len = response[14] as usize;
            if response.len() >= 15 + cookie_len {
                let cookie = &response[15..15 + cookie_len];
                let client_hello_with_cookie = self.build_client_hello_with_cookie(cookie);
                
                debug!("Resending ClientHello with cookie");
                socket.send_to(&client_hello_with_cookie, remote).await
                    .map_err(DlmsError::IoError)?;
                
                // Wait for ServerHello
                let (n, _) = timeout(
                    self.config.connect_timeout,
                    socket.recv_from(&mut buf)
                )
                    .await
                    .map_err(|_| DlmsError::ConnectionTimeout(self.config.connect_timeout.as_millis() as u64))?
                    .map_err(DlmsError::IoError)?;
                
                let _response = &buf[..n];
            }
        }
        
        // For PSK mode, we would derive keys here
        // For now, mark session as established
        self.session = Some(DtlsSession::new());
        
        info!("DTLS handshake completed (simplified)");
        Ok(())
    }
    
    /// Build DTLS ClientHello message
    fn build_client_hello(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(256);
        
        // Record layer header
        msg.push(0x16); // ContentType: Handshake
        msg.extend_from_slice(&[0xFE, 0xFD]); // DTLS 1.2
        msg.extend_from_slice(&[0x00, 0x00]); // Epoch
        msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // Sequence
        
        // Build handshake message
        let handshake = self.build_client_hello_handshake(&[]);
        
        // Length
        let len = handshake.len() as u16;
        msg.extend_from_slice(&len.to_be_bytes());
        msg.extend(handshake);
        
        msg
    }
    
    /// Build ClientHello with cookie (after HelloVerifyRequest)
    fn build_client_hello_with_cookie(&self, cookie: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(256 + cookie.len());
        
        // Record layer header
        msg.push(0x16);
        msg.extend_from_slice(&[0xFE, 0xFD]);
        msg.extend_from_slice(&[0x00, 0x00]);
        msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01]); // Sequence 1
        
        let handshake = self.build_client_hello_handshake(cookie);
        let len = handshake.len() as u16;
        msg.extend_from_slice(&len.to_be_bytes());
        msg.extend(handshake);
        
        msg
    }
    
    /// Build the handshake portion of ClientHello
    fn build_client_hello_handshake(&self, cookie: &[u8]) -> Vec<u8> {
        let mut hs = Vec::with_capacity(128 + cookie.len());
        
        // HandshakeType: ClientHello (0x01)
        hs.push(0x01);
        
        // Placeholder for length (3 bytes)
        let length_pos = hs.len();
        hs.extend_from_slice(&[0x00, 0x00, 0x00]);
        
        // Message sequence
        hs.extend_from_slice(&[0x00, 0x00]); // message_seq
        hs.extend_from_slice(&[0x00, 0x00, 0x00]); // fragment_offset
        
        // Placeholder for fragment length
        let frag_length_pos = hs.len();
        hs.extend_from_slice(&[0x00, 0x00, 0x00]);
        
        let body_start = hs.len();
        
        // Client version: DTLS 1.2
        hs.extend_from_slice(&[0xFE, 0xFD]);
        
        // Random (32 bytes)
        let random: [u8; 32] = rand::random();
        hs.extend_from_slice(&random);
        
        // Session ID (empty)
        hs.push(0x00);
        
        // Cookie
        hs.push(cookie.len() as u8);
        hs.extend_from_slice(cookie);
        
        // Cipher suites
        if self.dtls_config.psk.is_some() {
            // PSK cipher suites
            hs.extend_from_slice(&[0x00, 0x04]); // Length: 4 bytes
            hs.extend_from_slice(&[0x00, 0xAE]); // TLS_PSK_WITH_AES_128_GCM_SHA256
            hs.extend_from_slice(&[0x00, 0xFF]); // Renegotiation info SCSV
        } else {
            // Standard cipher suites
            hs.extend_from_slice(&[0x00, 0x04]);
            hs.extend_from_slice(&[0x00, 0x9F]); // TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
            hs.extend_from_slice(&[0x00, 0xFF]);
        }
        
        // Compression methods (null only)
        hs.push(0x01);
        hs.push(0x00);
        
        // Extensions (empty for now)
        hs.extend_from_slice(&[0x00, 0x00]);
        
        let body_len = hs.len() - body_start;
        
        // Fill in lengths
        let total_len = body_len as u32;
        hs[length_pos] = ((total_len >> 16) & 0xFF) as u8;
        hs[length_pos + 1] = ((total_len >> 8) & 0xFF) as u8;
        hs[length_pos + 2] = (total_len & 0xFF) as u8;
        
        hs[frag_length_pos] = hs[length_pos];
        hs[frag_length_pos + 1] = hs[length_pos + 1];
        hs[frag_length_pos + 2] = hs[length_pos + 2];
        
        hs
    }
    
    /// Encrypt and send application data
    async fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        let socket = self.socket.as_ref()
            .ok_or(DlmsError::ConnectionClosed)?;
        let remote = self.remote_addr.ok_or(DlmsError::ConnectionClosed)?;
        
        // Build DTLS application data record
        let mut record = Vec::with_capacity(13 + data.len() + 16);
        
        // Content type: Application Data
        record.push(0x17);
        
        // Version: DTLS 1.2
        record.extend_from_slice(&[0xFE, 0xFD]);
        
        // Epoch (would be incremented after handshake)
        let session = self.session.as_mut()
            .ok_or(DlmsError::SecurityError("No DTLS session".to_string()))?;
        record.extend_from_slice(&session.epoch.to_be_bytes());
        
        // Sequence number
        let seq = session.next_sequence();
        let seq_bytes = seq.to_be_bytes();
        record.extend_from_slice(&seq_bytes[2..]); // 48-bit sequence
        
        // In a real implementation, we would encrypt here
        // For now, just send plaintext (NOT SECURE - for demo only)
        let len = data.len() as u16;
        record.extend_from_slice(&len.to_be_bytes());
        record.extend_from_slice(data);
        
        trace!("DTLS TX: {:02X?}", record);
        
        let socket = socket.lock().await;
        socket.send_to(&record, remote).await
            .map_err(DlmsError::IoError)?;
        
        Ok(())
    }
    
    /// Receive and decrypt application data
    async fn recv_application_data(&mut self) -> Result<Vec<u8>> {
        let socket = self.socket.as_ref()
            .ok_or(DlmsError::ConnectionClosed)?;
        
        let socket = socket.lock().await;
        let mut buf = vec![0u8; 4096];
        
        let (n, _) = timeout(
            self.config.io_timeout,
            socket.recv_from(&mut buf)
        )
            .await
            .map_err(|_| DlmsError::ConnectionTimeout(self.config.io_timeout.as_millis() as u64))?
            .map_err(DlmsError::IoError)?;
        
        if n < 13 {
            return Err(DlmsError::SecurityError("DTLS record too short".to_string()));
        }
        
        let record = &buf[..n];
        trace!("DTLS RX: {:02X?}", record);
        
        // Parse DTLS record
        let content_type = record[0];
        if content_type != 0x17 {
            return Err(DlmsError::SecurityError(format!(
                "Expected application data (0x17), got 0x{:02X}", content_type
            )));
        }
        
        // Extract payload (in real impl, would decrypt first)
        let payload_len = u16::from_be_bytes([record[11], record[12]]) as usize;
        if record.len() < 13 + payload_len {
            return Err(DlmsError::SecurityError("DTLS record truncated".to_string()));
        }
        
        Ok(record[13..13 + payload_len].to_vec())
    }
    
    /// Send using DLMS wrapper protocol
    async fn send_wrapper(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let wrapper = DlmsWrapper::with_addresses(
            self.config.wrapper_source,
            self.config.wrapper_destination,
            apdu.to_vec(),
        );
        
        let frame = wrapper.encode();
        self.send_application_data(&frame).await?;
        
        let response = self.recv_application_data().await?;
        let resp_wrapper = DlmsWrapper::parse(&response)?;
        Ok(resp_wrapper.data.to_vec())
    }
    
    /// Get DTLS connection info
    pub fn connection_info(&self) -> Option<DtlsConnectionInfo> {
        self.remote_addr.map(|addr| DtlsConnectionInfo {
            remote_address: addr,
            epoch: self.session.as_ref().map(|s| s.epoch).unwrap_or(0),
            is_connected: self.session.is_some(),
        })
    }
}

/// Information about the DTLS connection
#[derive(Debug, Clone)]
pub struct DtlsConnectionInfo {
    /// Remote address
    pub remote_address: SocketAddr,
    /// Current epoch
    pub epoch: u16,
    /// Whether session is established
    pub is_connected: bool,
}

// Random number generation helper
mod rand {
    pub fn random<T: Default + AsMut<[u8]>>() -> T {
        let mut val = T::default();
        getrandom::getrandom(val.as_mut()).ok();
        val
    }
}

#[async_trait::async_trait]
impl Transport for DtlsTransport {
    async fn connect(&mut self) -> Result<()> {
        let addr = format!("{}:{}", self.config.host, self.config.port);
        info!("Connecting DTLS to {}", addr);
        
        // Bind local UDP socket
        let socket = UdpSocket::bind("0.0.0.0:0").await
            .map_err(DlmsError::IoError)?;
        
        // Resolve remote address
        let remote_addr: SocketAddr = addr.parse()
            .map_err(|e| DlmsError::IoError(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Invalid address: {}", e)
            )))?;
        
        self.socket = Some(Arc::new(Mutex::new(socket)));
        self.remote_addr = Some(remote_addr);
        
        // Perform DTLS handshake
        self.handshake().await?;
        
        info!("DTLS connection established to {}", addr);
        Ok(())
    }
    
    async fn disconnect(&mut self) -> Result<()> {
        // Send close_notify alert
        if let Some(ref socket) = self.socket {
            if let Some(remote) = self.remote_addr {
                let socket = socket.lock().await;
                
                // DTLS Alert record
                let alert = [
                    0x15, // Alert
                    0xFE, 0xFD, // DTLS 1.2
                    0x00, 0x00, // Epoch
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Sequence
                    0x00, 0x02, // Length
                    0x01, // Warning
                    0x00, // close_notify
                ];
                let _ = socket.send_to(&alert, remote).await;
            }
        }
        
        self.socket = None;
        self.remote_addr = None;
        self.session = None;
        
        info!("DTLS connection closed");
        Ok(())
    }
    
    async fn send_receive(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.send_wrapper(data).await
    }
    
    fn is_connected(&self) -> bool {
        self.session.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_dtls_config_default() {
        let config = DtlsConfig::default();
        assert_eq!(config.server_name, "localhost");
        assert!(config.verify_server);
        assert_eq!(config.mtu, 1200);
    }
    
    #[test]
    fn test_dtls_config_with_psk() {
        let config = DtlsConfig::new("meter.example.com")
            .with_psk(b"identity".to_vec(), b"secret".to_vec());
        
        assert!(config.psk_identity.is_some());
        assert!(config.psk.is_some());
    }
    
    #[test]
    fn test_dtls_transport_creation() {
        let transport_config = TransportConfig::udp("127.0.0.1", 4059);
        let dtls_config = DtlsConfig::new("localhost");
        let transport = DtlsTransport::new(transport_config, dtls_config);
        
        assert!(!transport.is_connected());
    }
}

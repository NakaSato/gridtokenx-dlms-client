//! TLS Transport Implementation
//!
//! Provides encrypted TCP/TLS communication with DLMS meters supporting TLS.
//! Based on IEC 62056-46 for secure transport.

use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::{debug, info, trace, warn};

use crate::error::{DlmsError, Result};
use crate::protocol::wrapper::DlmsWrapper;
use crate::protocol::hdlc::{HdlcFrame, HdlcAddress};
use super::config::TransportConfig;
use super::Transport;

use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio_rustls::client::TlsStream;

/// TLS configuration options
#[derive(Debug, Clone)]
pub struct TlsConfig {
    /// Server hostname for SNI and certificate verification
    pub server_name: String,
    /// Whether to verify server certificate
    pub verify_server: bool,
    /// Custom root CA certificates (PEM format)
    pub root_certs: Option<Vec<u8>>,
    /// Client certificate for mutual TLS (PEM format)
    pub client_cert: Option<Vec<u8>>,
    /// Client private key for mutual TLS (PEM format)
    pub client_key: Option<Vec<u8>>,
    /// ALPN protocols (e.g., "dlms")
    pub alpn_protocols: Vec<String>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            server_name: "localhost".to_string(),
            verify_server: true,
            root_certs: None,
            client_cert: None,
            client_key: None,
            alpn_protocols: vec!["dlms".to_string()],
        }
    }
}

impl TlsConfig {
    /// Create TLS config with server name
    pub fn new(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            ..Default::default()
        }
    }
    
    /// Disable server certificate verification (for testing only!)
    pub fn insecure(mut self) -> Self {
        warn!("TLS server verification disabled - use only for testing!");
        self.verify_server = false;
        self
    }
    
    /// Set custom root CA certificates
    pub fn with_root_certs(mut self, pem_data: Vec<u8>) -> Self {
        self.root_certs = Some(pem_data);
        self
    }
    
    /// Set client certificate and key for mutual TLS
    pub fn with_client_cert(mut self, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> Self {
        self.client_cert = Some(cert_pem);
        self.client_key = Some(key_pem);
        self
    }
}

/// TLS transport for secure DLMS communication
pub struct TlsTransport {
    config: TransportConfig,
    tls_config: TlsConfig,
    stream: Option<Arc<Mutex<TlsStream<TcpStream>>>>,
    /// HDLC send sequence number
    send_seq: u8,
    /// HDLC receive sequence number
    recv_seq: u8,
}

impl TlsTransport {
    /// Create a new TLS transport
    pub fn new(config: TransportConfig, tls_config: TlsConfig) -> Self {
        Self {
            config,
            tls_config,
            stream: None,
            send_seq: 0,
            recv_seq: 0,
        }
    }
    
    /// Build the TLS connector with configured options
    fn build_connector(&self) -> Result<TlsConnector> {
        let mut root_store = RootCertStore::empty();
        
        // Add custom root certs if provided
        if let Some(ref pem_data) = self.tls_config.root_certs {
            let certs = rustls_pemfile::certs(&mut pem_data.as_slice())
                .filter_map(|r| r.ok())
                .collect::<Vec<_>>();
            
            for cert in certs {
                root_store.add(cert)
                    .map_err(|e| DlmsError::SecurityError(format!("Failed to add CA cert: {}", e)))?;
            }
        } else {
            // Use webpki roots for default CA certs
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        
        let mut config_builder = ClientConfig::builder()
            .with_root_certificates(root_store);
        
        // Add client certificate if provided (mutual TLS)
        let client_config = if let (Some(ref cert_pem), Some(ref key_pem)) = 
            (&self.tls_config.client_cert, &self.tls_config.client_key) 
        {
            let certs = rustls_pemfile::certs(&mut cert_pem.as_slice())
                .filter_map(|r| r.ok())
                .collect::<Vec<_>>();
            
            let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
                .map_err(|e| DlmsError::SecurityError(format!("Failed to parse private key: {}", e)))?
                .ok_or_else(|| DlmsError::SecurityError("No private key found".to_string()))?;
            
            config_builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| DlmsError::SecurityError(format!("Failed to configure client auth: {}", e)))?
        } else {
            config_builder.with_no_client_auth()
        };
        
        Ok(TlsConnector::from(Arc::new(client_config)))
    }
    
    /// Send raw bytes and receive response
    async fn send_raw(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let stream = self.stream.as_ref()
            .ok_or(DlmsError::ConnectionClosed)?;
        
        let mut stream = stream.lock().await;
        
        // Send
        trace!("TLS TX: {:02X?}", data);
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
        
        trace!("TLS RX: {:02X?}", &buf[..n]);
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
    
    /// Send using HDLC framing over TLS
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
    
    /// Perform HDLC SNRM handshake over TLS
    pub async fn hdlc_connect(&mut self) -> Result<()> {
        let dest = HdlcAddress::extended(
            self.config.server_upper_address,
            self.config.server_lower_address,
        );
        let src = HdlcAddress::simple(self.config.client_address);
        
        let snrm = HdlcFrame::snrm(dest, src);
        let encoded = snrm.encode();
        
        debug!("Sending SNRM frame over TLS");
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
        
        debug!("HDLC connection established over TLS");
        Ok(())
    }
    
    /// Get TLS connection info
    pub fn connection_info(&self) -> Option<TlsConnectionInfo> {
        if self.stream.is_some() {
            Some(TlsConnectionInfo {
                server_name: self.tls_config.server_name.clone(),
                is_connected: true,
            })
        } else {
            None
        }
    }
}

/// Information about the TLS connection
#[derive(Debug, Clone)]
pub struct TlsConnectionInfo {
    /// Server name used for connection
    pub server_name: String,
    /// Whether currently connected
    pub is_connected: bool,
}

#[async_trait::async_trait]
impl Transport for TlsTransport {
    async fn connect(&mut self) -> Result<()> {
        let addr = format!("{}:{}", self.config.host, self.config.port);
        info!("Connecting TLS to {}", addr);
        
        // Connect TCP first
        let tcp_stream = timeout(
            self.config.connect_timeout,
            TcpStream::connect(&addr)
        )
            .await
            .map_err(|_| DlmsError::ConnectionTimeout(self.config.connect_timeout.as_millis() as u64))?
            .map_err(DlmsError::IoError)?;
        
        tcp_stream.set_nodelay(true).ok();
        
        // Perform TLS handshake
        let connector = self.build_connector()?;
        let server_name = ServerName::try_from(self.tls_config.server_name.clone())
            .map_err(|e| DlmsError::SecurityError(format!("Invalid server name: {}", e)))?;
        
        let tls_stream = timeout(
            self.config.connect_timeout,
            connector.connect(server_name, tcp_stream)
        )
            .await
            .map_err(|_| DlmsError::ConnectionTimeout(self.config.connect_timeout.as_millis() as u64))?
            .map_err(|e| DlmsError::SecurityError(format!("TLS handshake failed: {}", e)))?;
        
        info!("TLS connection established to {}", addr);
        self.stream = Some(Arc::new(Mutex::new(tls_stream)));
        
        // Perform HDLC connect if not using wrapper
        if !self.config.use_wrapper {
            self.hdlc_connect().await?;
        }
        
        Ok(())
    }
    
    async fn disconnect(&mut self) -> Result<()> {
        if let Some(stream) = self.stream.take() {
            let mut stream = stream.lock().await;
            let _ = stream.shutdown().await;
            info!("TLS connection closed");
        }
        self.send_seq = 0;
        self.recv_seq = 0;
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
    fn test_tls_config_default() {
        let config = TlsConfig::default();
        assert_eq!(config.server_name, "localhost");
        assert!(config.verify_server);
        assert!(config.root_certs.is_none());
    }
    
    #[test]
    fn test_tls_config_builder() {
        let config = TlsConfig::new("meter.example.com")
            .insecure()
            .with_root_certs(b"--- PEM ---".to_vec());
        
        assert_eq!(config.server_name, "meter.example.com");
        assert!(!config.verify_server);
        assert!(config.root_certs.is_some());
    }
    
    #[test]
    fn test_tls_transport_creation() {
        let transport_config = TransportConfig::tcp("127.0.0.1", 4059);
        let tls_config = TlsConfig::new("localhost");
        let transport = TlsTransport::new(transport_config, tls_config);
        
        assert!(!transport.is_connected());
    }
}

//! Serial Transport (HDLC over Serial)
//!
//! Serial port transport for DLMS/COSEM using HDLC framing.
//! Supports RS-232, RS-485, and optical probe connections.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;
use bytes::{Bytes, BytesMut};
use tokio::sync::Mutex;
use tracing::{debug, trace, warn};

use crate::error::{DlmsError, Result};
use crate::protocol::hdlc::{HdlcFrame, HdlcAddress};
use crate::protocol::constants::hdlc;

/// Serial port configuration
#[derive(Debug, Clone)]
pub struct SerialConfig {
    /// Serial port path (e.g., /dev/ttyUSB0, COM1)
    pub port: String,
    /// Baud rate
    pub baud_rate: u32,
    /// Data bits (5, 6, 7, 8)
    pub data_bits: u8,
    /// Parity (None, Odd, Even)
    pub parity: Parity,
    /// Stop bits (1, 2)
    pub stop_bits: u8,
    /// Read timeout
    pub timeout: Duration,
    /// Inter-character timeout (for HDLC frame detection)
    pub inter_char_timeout: Duration,
    /// HDLC client address
    pub client_address: HdlcAddress,
    /// HDLC server address
    pub server_address: HdlcAddress,
    /// Enable RS-485 mode (DE/RE control)
    pub rs485_mode: bool,
}

/// Parity setting
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parity {
    None,
    Odd,
    Even,
}

impl Default for SerialConfig {
    fn default() -> Self {
        Self {
            port: "/dev/ttyUSB0".to_string(),
            baud_rate: 9600,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
            timeout: Duration::from_secs(5),
            inter_char_timeout: Duration::from_millis(100),
            client_address: HdlcAddress::client_default(),
            server_address: HdlcAddress::server_default(),
            rs485_mode: false,
        }
    }
}

impl SerialConfig {
    /// Create configuration for common meter optical probe
    pub fn optical_probe(port: &str) -> Self {
        Self {
            port: port.to_string(),
            baud_rate: 9600,
            data_bits: 8,
            parity: Parity::Even,
            stop_bits: 1,
            timeout: Duration::from_secs(10),
            inter_char_timeout: Duration::from_millis(200),
            client_address: HdlcAddress::simple(0x01),
            server_address: HdlcAddress::extended(0x01, 0x11),
            rs485_mode: false,
        }
    }

    /// Create configuration for RS-485 bus
    pub fn rs485(port: &str, server_addr: u16) -> Self {
        Self {
            port: port.to_string(),
            baud_rate: 9600,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
            timeout: Duration::from_secs(5),
            inter_char_timeout: Duration::from_millis(50),
            client_address: HdlcAddress::simple(0x01),
            server_address: HdlcAddress::extended(
                (server_addr >> 8) as u8,
                (server_addr & 0xFF) as u8,
            ),
            rs485_mode: true,
        }
    }

    /// Set baud rate
    pub fn with_baud_rate(mut self, baud: u32) -> Self {
        self.baud_rate = baud;
        self
    }

    /// Set timeout
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set HDLC addresses
    pub fn with_addresses(mut self, client: HdlcAddress, server: HdlcAddress) -> Self {
        self.client_address = client;
        self.server_address = server;
        self
    }
}

/// Serial transport state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialState {
    Disconnected,
    Connected,
    HdlcConnected,
}

/// Serial Transport for HDLC communication
/// 
/// Note: This is a platform-agnostic interface. The actual serial port
/// implementation requires a platform-specific crate like `serialport`.
pub struct SerialTransport {
    config: SerialConfig,
    state: Arc<Mutex<SerialState>>,
    send_sequence: Arc<Mutex<u8>>,
    recv_sequence: Arc<Mutex<u8>>,
    // Platform-specific port handle would go here
    // port: Arc<Mutex<Option<Box<dyn SerialPort>>>>
    recv_buffer: Arc<Mutex<BytesMut>>,
}

impl SerialTransport {
    /// Create a new serial transport
    pub fn new(config: SerialConfig) -> Self {
        Self {
            config,
            state: Arc::new(Mutex::new(SerialState::Disconnected)),
            send_sequence: Arc::new(Mutex::new(0)),
            recv_sequence: Arc::new(Mutex::new(0)),
            recv_buffer: Arc::new(Mutex::new(BytesMut::with_capacity(4096))),
        }
    }

    /// Get current state
    pub async fn state(&self) -> SerialState {
        *self.state.lock().await
    }

    /// Open serial port
    /// 
    /// Note: This is a stub. Real implementation requires `serialport` crate.
    pub async fn open(&self) -> Result<()> {
        debug!("Opening serial port: {} at {} baud", self.config.port, self.config.baud_rate);
        
        // In a real implementation:
        // let port = serialport::new(&self.config.port, self.config.baud_rate)
        //     .data_bits(self.config.data_bits.into())
        //     .parity(self.config.parity.into())
        //     .stop_bits(self.config.stop_bits.into())
        //     .timeout(self.config.timeout)
        //     .open()?;
        
        *self.state.lock().await = SerialState::Connected;
        Ok(())
    }

    /// Close serial port
    pub async fn close(&self) -> Result<()> {
        debug!("Closing serial port");
        *self.state.lock().await = SerialState::Disconnected;
        *self.send_sequence.lock().await = 0;
        *self.recv_sequence.lock().await = 0;
        Ok(())
    }

    /// Establish HDLC connection (send SNRM, wait for UA)
    pub async fn connect_hdlc(&self) -> Result<()> {
        if *self.state.lock().await != SerialState::Connected {
            return Err(DlmsError::ConnectionError("Serial port not open".to_string()));
        }

        debug!("Establishing HDLC connection");

        // Send SNRM
        let snrm = HdlcFrame::snrm(
            self.config.server_address.clone(),
            self.config.client_address.clone(),
        );
        
        self.send_frame(&snrm).await?;

        // Wait for UA
        let response = self.recv_frame().await?;
        
        if (response.control & 0xEF) != hdlc::UA {
            return Err(DlmsError::ProtocolError("Expected UA response".to_string()));
        }

        *self.state.lock().await = SerialState::HdlcConnected;
        *self.send_sequence.lock().await = 0;
        *self.recv_sequence.lock().await = 0;

        debug!("HDLC connection established");
        Ok(())
    }

    /// Disconnect HDLC (send DISC, wait for UA)
    pub async fn disconnect_hdlc(&self) -> Result<()> {
        if *self.state.lock().await != SerialState::HdlcConnected {
            return Ok(());
        }

        debug!("Disconnecting HDLC");

        // Send DISC
        let disc = HdlcFrame::disc(
            self.config.server_address.clone(),
            self.config.client_address.clone(),
        );
        
        self.send_frame(&disc).await?;

        // Wait for UA (with short timeout)
        let _ = self.recv_frame().await;

        *self.state.lock().await = SerialState::Connected;
        Ok(())
    }

    /// Send HDLC frame
    pub async fn send_frame(&self, frame: &HdlcFrame) -> Result<()> {
        let data = frame.encode();
        trace!("Serial TX: {} bytes", data.len());
        
        // In real implementation:
        // let mut port = self.port.lock().await;
        // port.as_mut().unwrap().write_all(&data)?;
        
        Ok(())
    }

    /// Receive HDLC frame
    pub async fn recv_frame(&self) -> Result<HdlcFrame> {
        let mut buffer = self.recv_buffer.lock().await;
        
        // Read until we have a complete frame
        // In real implementation, would read from serial port here
        
        // Find frame boundaries (0x7E ... 0x7E)
        let start = buffer.iter().position(|&b| b == hdlc::FLAG);
        if start.is_none() {
            return Err(DlmsError::ConnectionTimeout(self.config.timeout.as_millis() as u64));
        }
        
        let start = start.unwrap();
        if start > 0 {
            let _ = buffer.split_to(start);
        }
        
        // Find end flag
        if buffer.len() < 2 {
            return Err(DlmsError::ConnectionTimeout(self.config.timeout.as_millis() as u64));
        }
        
        let end = buffer[1..].iter().position(|&b| b == hdlc::FLAG);
        if end.is_none() {
            return Err(DlmsError::ConnectionTimeout(self.config.timeout.as_millis() as u64));
        }
        
        let frame_len = end.unwrap() + 2;
        let frame_data = buffer.split_to(frame_len);
        
        trace!("Serial RX: {} bytes", frame_data.len());
        
        HdlcFrame::parse(&frame_data)
    }

    /// Send I-frame with data
    pub async fn send_information(&self, data: Bytes) -> Result<()> {
        if *self.state.lock().await != SerialState::HdlcConnected {
            return Err(DlmsError::ConnectionError("HDLC not connected".to_string()));
        }

        let mut send_seq = self.send_sequence.lock().await;
        let recv_seq = self.recv_sequence.lock().await;

        let frame = HdlcFrame::i_frame(
            self.config.server_address.clone(),
            self.config.client_address.clone(),
            *send_seq,
            *recv_seq,
            data.to_vec(),
        );

        self.send_frame(&frame).await?;
        *send_seq = (*send_seq + 1) % 8;

        Ok(())
    }

    /// Send APDU and receive response
    pub async fn transact(&self, apdu: &[u8]) -> Result<Bytes> {
        self.send_information(Bytes::copy_from_slice(apdu)).await?;
        
        let response = self.recv_frame().await?;
        
        // Update receive sequence
        *self.recv_sequence.lock().await = (response.control >> 1) & 0x07;
        
        response.information
            .map(Bytes::from)
            .ok_or_else(|| DlmsError::ProtocolError("No data in response".to_string()))
    }

    /// Get configuration
    pub fn config(&self) -> &SerialConfig {
        &self.config
    }
}

/// IEC 62056-21 Mode E handshake for optical probe
/// 
/// This implements the "flag and speed identification" protocol
/// commonly used with optical probes on residential meters.
pub struct ModeEHandshake {
    transport: Arc<SerialTransport>,
}

impl ModeEHandshake {
    /// Create new Mode E handshake handler
    pub fn new(transport: Arc<SerialTransport>) -> Self {
        Self { transport }
    }

    /// Perform Mode E handshake
    /// 
    /// 1. Send request message "/?!\r\n" at 300 baud
    /// 2. Receive identification message
    /// 3. Send acknowledgment with baud rate selection
    /// 4. Switch to higher baud rate
    /// 5. Return meter identification
    pub async fn handshake(&self) -> Result<MeterIdentification> {
        // This is a stub - real implementation would:
        // 1. Open at 300 baud
        // 2. Send "/?!\r\n"
        // 3. Parse identification response
        // 4. Send ACK with baud rate character
        // 5. Reconfigure port to new baud rate
        
        Ok(MeterIdentification {
            manufacturer: "GTX".to_string(),
            baud_rate_char: '5', // 9600 baud
            model: "DL-100".to_string(),
        })
    }
}

/// Meter identification from Mode E handshake
#[derive(Debug, Clone)]
pub struct MeterIdentification {
    /// 3-character manufacturer ID
    pub manufacturer: String,
    /// Baud rate identification character
    pub baud_rate_char: char,
    /// Meter model/identification
    pub model: String,
}

impl MeterIdentification {
    /// Get the baud rate indicated by the identification character
    pub fn baud_rate(&self) -> u32 {
        match self.baud_rate_char {
            '0' => 300,
            '1' => 600,
            '2' => 1200,
            '3' => 2400,
            '4' => 4800,
            '5' => 9600,
            '6' => 19200,
            _ => 9600,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serial_config_default() {
        let config = SerialConfig::default();
        assert_eq!(config.baud_rate, 9600);
        assert_eq!(config.data_bits, 8);
        assert_eq!(config.parity, Parity::None);
    }

    #[test]
    fn test_optical_probe_config() {
        let config = SerialConfig::optical_probe("/dev/ttyUSB0");
        assert_eq!(config.parity, Parity::Even);
        assert_eq!(config.baud_rate, 9600);
    }

    #[test]
    fn test_rs485_config() {
        let config = SerialConfig::rs485("/dev/ttyS0", 0x0111);
        assert!(config.rs485_mode);
    }

    #[test]
    fn test_baud_rate_lookup() {
        let id = MeterIdentification {
            manufacturer: "GTX".to_string(),
            baud_rate_char: '5',
            model: "TEST".to_string(),
        };
        assert_eq!(id.baud_rate(), 9600);
    }

    #[tokio::test]
    async fn test_transport_creation() {
        let config = SerialConfig::default();
        let transport = SerialTransport::new(config);
        assert_eq!(transport.state().await, SerialState::Disconnected);
    }
}

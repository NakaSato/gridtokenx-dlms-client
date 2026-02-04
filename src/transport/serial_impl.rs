//! Real Serial Port Implementation
//!
//! This module provides actual serial port communication using the `serialport` crate.
//! Only compiled when the `serial` feature is enabled.

#![cfg(feature = "serial")]

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};
use bytes::{Bytes, BytesMut, BufMut};
use tokio::sync::Mutex;
use tracing::{debug, trace, warn};

use crate::error::{DlmsError, Result};
use crate::protocol::hdlc::{HdlcFrame, HdlcAddress};
use crate::protocol::constants::hdlc;
use super::serial::{SerialConfig, Parity, SerialState, MeterIdentification};

/// Convert our Parity to serialport's Parity
impl From<Parity> for serialport::Parity {
    fn from(p: Parity) -> Self {
        match p {
            Parity::None => serialport::Parity::None,
            Parity::Odd => serialport::Parity::Odd,
            Parity::Even => serialport::Parity::Even,
        }
    }
}

/// Convert data bits to serialport DataBits
fn to_data_bits(bits: u8) -> serialport::DataBits {
    match bits {
        5 => serialport::DataBits::Five,
        6 => serialport::DataBits::Six,
        7 => serialport::DataBits::Seven,
        _ => serialport::DataBits::Eight,
    }
}

/// Convert stop bits to serialport StopBits
fn to_stop_bits(bits: u8) -> serialport::StopBits {
    match bits {
        2 => serialport::StopBits::Two,
        _ => serialport::StopBits::One,
    }
}

/// Real Serial Transport using serialport crate
pub struct RealSerialTransport {
    config: SerialConfig,
    port: Arc<Mutex<Option<Box<dyn serialport::SerialPort>>>>,
    state: Arc<Mutex<SerialState>>,
    send_sequence: Arc<Mutex<u8>>,
    recv_sequence: Arc<Mutex<u8>>,
    recv_buffer: Arc<Mutex<BytesMut>>,
}

impl RealSerialTransport {
    /// Create a new serial transport
    pub fn new(config: SerialConfig) -> Self {
        Self {
            config,
            port: Arc::new(Mutex::new(None)),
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

    /// Open the serial port
    pub async fn open(&self) -> Result<()> {
        debug!("Opening serial port: {} at {} baud", self.config.port, self.config.baud_rate);

        let port = serialport::new(&self.config.port, self.config.baud_rate)
            .data_bits(to_data_bits(self.config.data_bits))
            .parity(self.config.parity.into())
            .stop_bits(to_stop_bits(self.config.stop_bits))
            .timeout(self.config.timeout)
            .open()
            .map_err(|e| DlmsError::ConnectionError(format!("Failed to open serial port: {}", e)))?;

        *self.port.lock().await = Some(port);
        *self.state.lock().await = SerialState::Connected;

        debug!("Serial port opened successfully");
        Ok(())
    }

    /// Close the serial port
    pub async fn close(&self) -> Result<()> {
        debug!("Closing serial port");
        *self.port.lock().await = None;
        *self.state.lock().await = SerialState::Disconnected;
        *self.send_sequence.lock().await = 0;
        *self.recv_sequence.lock().await = 0;
        Ok(())
    }

    /// Write data to serial port
    async fn write(&self, data: &[u8]) -> Result<()> {
        let mut port_guard = self.port.lock().await;
        let port = port_guard.as_mut()
            .ok_or_else(|| DlmsError::ConnectionError("Port not open".to_string()))?;

        port.write_all(data)
            .map_err(|e| DlmsError::IoError(e))?;
        
        port.flush()
            .map_err(|e| DlmsError::IoError(e))?;

        trace!("Serial TX: {} bytes: {:02X?}", data.len(), data);
        Ok(())
    }

    /// Read data from serial port with timeout
    async fn read_with_timeout(&self, timeout: Duration) -> Result<Vec<u8>> {
        let mut port_guard = self.port.lock().await;
        let port = port_guard.as_mut()
            .ok_or_else(|| DlmsError::ConnectionError("Port not open".to_string()))?;

        let start = Instant::now();
        let mut buffer = Vec::new();
        let mut temp = [0u8; 256];

        // Set timeout for this read operation
        port.set_timeout(self.config.inter_char_timeout)
            .map_err(|e| DlmsError::IoError(std::io::Error::new(std::io::ErrorKind::Other, e.to_string())))?;

        loop {
            match port.read(&mut temp) {
                Ok(n) if n > 0 => {
                    buffer.extend_from_slice(&temp[..n]);
                    // Reset timeout when we receive data
                }
                Ok(_) => {
                    // No data, check overall timeout
                    if start.elapsed() > timeout {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    // Inter-character timeout, check if we have data
                    if !buffer.is_empty() {
                        break; // End of frame
                    }
                    if start.elapsed() > timeout {
                        return Err(DlmsError::ConnectionTimeout(timeout.as_millis() as u64));
                    }
                }
                Err(e) => return Err(DlmsError::IoError(e)),
            }
        }

        trace!("Serial RX: {} bytes: {:02X?}", buffer.len(), buffer);
        Ok(buffer)
    }

    /// Send HDLC frame
    pub async fn send_frame(&self, frame: &HdlcFrame) -> Result<()> {
        let data = frame.encode();
        self.write(&data).await
    }

    /// Receive HDLC frame
    pub async fn recv_frame(&self) -> Result<HdlcFrame> {
        let mut buffer = self.recv_buffer.lock().await;

        // Read more data
        drop(buffer); // Release lock for read
        let data = self.read_with_timeout(self.config.timeout).await?;
        
        let mut buffer = self.recv_buffer.lock().await;
        buffer.extend_from_slice(&data);

        // Find frame start (0x7E)
        let start = buffer.iter().position(|&b| b == hdlc::FLAG);
        if start.is_none() {
            return Err(DlmsError::ProtocolError("No frame start flag".to_string()));
        }
        let start = start.unwrap();
        if start > 0 {
            let _ = buffer.split_to(start);
        }

        // Find frame end
        if buffer.len() < 2 {
            return Err(DlmsError::ProtocolError("Frame too short".to_string()));
        }

        let end = buffer[1..].iter().position(|&b| b == hdlc::FLAG);
        if end.is_none() {
            return Err(DlmsError::ProtocolError("No frame end flag".to_string()));
        }

        let frame_len = end.unwrap() + 2;
        let frame_data = buffer.split_to(frame_len);

        HdlcFrame::parse(&frame_data)
    }

    /// Establish HDLC connection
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

        if !response.is_ua() {
            return Err(DlmsError::ProtocolError(format!(
                "Expected UA, got control byte 0x{:02X}", response.control
            )));
        }

        *self.state.lock().await = SerialState::HdlcConnected;
        *self.send_sequence.lock().await = 0;
        *self.recv_sequence.lock().await = 0;

        debug!("HDLC connection established");
        Ok(())
    }

    /// Disconnect HDLC
    pub async fn disconnect_hdlc(&self) -> Result<()> {
        if *self.state.lock().await != SerialState::HdlcConnected {
            return Ok(());
        }

        debug!("Disconnecting HDLC");

        let disc = HdlcFrame::disc(
            self.config.server_address.clone(),
            self.config.client_address.clone(),
        );
        self.send_frame(&disc).await?;

        // Wait for UA (with short timeout, ignore errors)
        let _ = self.recv_frame().await;

        *self.state.lock().await = SerialState::Connected;
        Ok(())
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
        if response.is_i_frame() {
            *self.recv_sequence.lock().await = (response.recv_seq() + 1) % 8;
            
            // Send RR acknowledgment
            let rr = HdlcFrame::rr(
                self.config.server_address.clone(),
                self.config.client_address.clone(),
                *self.recv_sequence.lock().await,
            );
            self.send_frame(&rr).await?;
        }

        response.information
            .map(Bytes::from)
            .ok_or_else(|| DlmsError::ProtocolError("No data in response".to_string()))
    }

    /// Get configuration
    pub fn config(&self) -> &SerialConfig {
        &self.config
    }
}

/// IEC 62056-21 Mode E handshake implementation
pub struct RealModeEHandshake {
    port_path: String,
    timeout: Duration,
}

impl RealModeEHandshake {
    /// Create new Mode E handshake handler
    pub fn new(port_path: &str) -> Self {
        Self {
            port_path: port_path.to_string(),
            timeout: Duration::from_secs(10),
        }
    }

    /// Perform Mode E handshake
    /// 
    /// Returns meter identification and the baud rate to use for HDLC
    pub fn handshake(&self) -> Result<(MeterIdentification, u32)> {
        debug!("Starting Mode E handshake on {}", self.port_path);

        // Step 1: Open at 300 baud (or 9600 for some meters)
        let mut port = serialport::new(&self.port_path, 300)
            .data_bits(serialport::DataBits::Seven)
            .parity(serialport::Parity::Even)
            .stop_bits(serialport::StopBits::One)
            .timeout(self.timeout)
            .open()
            .map_err(|e| DlmsError::ConnectionError(format!("Mode E open failed: {}", e)))?;

        // Step 2: Send request message "/?!\r\n"
        port.write_all(b"/?!\r\n")
            .map_err(|e| DlmsError::IoError(e))?;

        debug!("Sent Mode E request");

        // Step 3: Receive identification message
        // Format: /XXXZ ident\r\n
        // XXX = manufacturer ID, Z = baud rate char, ident = meter ID
        let mut response = Vec::new();
        let mut buf = [0u8; 1];
        let start = Instant::now();

        loop {
            if start.elapsed() > self.timeout {
                return Err(DlmsError::ConnectionTimeout(self.timeout.as_millis() as u64));
            }

            match port.read(&mut buf) {
                Ok(1) => {
                    response.push(buf[0]);
                    if response.ends_with(b"\r\n") {
                        break;
                    }
                }
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => continue,
                Err(e) => return Err(DlmsError::IoError(e)),
            }
        }

        let response_str = String::from_utf8_lossy(&response);
        debug!("Mode E identification: {}", response_str.trim());

        // Parse identification
        if !response_str.starts_with('/') || response_str.len() < 7 {
            return Err(DlmsError::ProtocolError(
                format!("Invalid Mode E response: {}", response_str.trim())
            ));
        }

        let manufacturer = response_str[1..4].to_string();
        let baud_char = response_str.chars().nth(4).unwrap_or('5');
        let model = response_str[5..].trim().trim_start_matches(' ').to_string();

        let identification = MeterIdentification {
            manufacturer,
            baud_rate_char: baud_char,
            model,
        };

        let new_baud = identification.baud_rate();

        // Step 4: Send acknowledgment
        // Format: <ACK>0Z0\r\n
        // ACK = 0x06, 0 = normal protocol, Z = baud rate, 0 = mode E
        let ack = format!("\x060{}0\r\n", baud_char);
        port.write_all(ack.as_bytes())
            .map_err(|e| DlmsError::IoError(e))?;

        debug!("Sent Mode E ACK, switching to {} baud", new_baud);

        // Step 5: Brief pause then switch baud rate
        std::thread::sleep(Duration::from_millis(300));

        Ok((identification, new_baud))
    }
}

/// List available serial ports
pub fn list_serial_ports() -> Result<Vec<String>> {
    let ports = serialport::available_ports()
        .map_err(|e| DlmsError::ConnectionError(format!("Failed to list ports: {}", e)))?;

    Ok(ports.into_iter().map(|p| p.port_name).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parity_conversion() {
        assert_eq!(serialport::Parity::from(Parity::None), serialport::Parity::None);
        assert_eq!(serialport::Parity::from(Parity::Even), serialport::Parity::Even);
        assert_eq!(serialport::Parity::from(Parity::Odd), serialport::Parity::Odd);
    }

    #[test]
    fn test_data_bits_conversion() {
        assert_eq!(to_data_bits(7), serialport::DataBits::Seven);
        assert_eq!(to_data_bits(8), serialport::DataBits::Eight);
    }
}

//! DLMS Simulator Server
//!
//! TCP server that simulates a DLMS/COSEM smart meter.

use std::sync::Arc;
use std::time::Duration;
use bytes::{Bytes, BytesMut, BufMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tracing::{info, debug, warn, error};

use crate::error::{DlmsError, Result};
use crate::protocol::constants::{hdlc, dlms, association_result, data_access_result};
use crate::protocol::hdlc::{HdlcFrame, HdlcAddress};
use crate::protocol::wrapper::WrapperFrame;
use crate::cosem::obis::ObisCode;
use crate::cosem::data::CosemData;
use super::meter_data::SimulatedMeter;

/// Simulator server configuration
#[derive(Debug, Clone)]
pub struct SimulatorConfig {
    /// TCP port to listen on
    pub port: u16,
    /// Whether to use HDLC or TCP wrapper
    pub use_hdlc: bool,
    /// Client address for HDLC
    pub client_address: u8,
    /// Server address for HDLC
    pub server_address: u16,
    /// Wrapper source address
    pub wrapper_source: u16,
    /// Wrapper destination address
    pub wrapper_dest: u16,
    /// Authentication password (for LLS)
    pub lls_password: Option<String>,
    /// Enable verbose logging
    pub verbose: bool,
    /// Tick interval for meter updates (ms)
    pub tick_interval_ms: u64,
}

impl Default for SimulatorConfig {
    fn default() -> Self {
        Self {
            port: 4059,
            use_hdlc: false, // TCP wrapper by default
            client_address: 0x01,
            server_address: 0x01,
            wrapper_source: 0x0001,
            wrapper_dest: 0x0001,
            lls_password: Some("00000000".to_string()),
            verbose: false,
            tick_interval_ms: 1000,
        }
    }
}

/// DLMS Simulator Server
pub struct SimulatorServer {
    config: SimulatorConfig,
    meter: Arc<SimulatedMeter>,
    shutdown_tx: Option<broadcast::Sender<()>>,
}

impl SimulatorServer {
    /// Create a new simulator server
    pub fn new(config: SimulatorConfig) -> Self {
        Self {
            config,
            meter: Arc::new(SimulatedMeter::new()),
            shutdown_tx: None,
        }
    }

    /// Create with a custom meter
    pub fn with_meter(config: SimulatorConfig, meter: SimulatedMeter) -> Self {
        Self {
            config,
            meter: Arc::new(meter),
            shutdown_tx: None,
        }
    }

    /// Get a reference to the meter
    pub fn meter(&self) -> Arc<SimulatedMeter> {
        Arc::clone(&self.meter)
    }

    /// Start the simulator server
    pub async fn start(&mut self) -> Result<()> {
        let addr = format!("0.0.0.0:{}", self.config.port);
        let listener = TcpListener::bind(&addr).await
            .map_err(|e| DlmsError::ConnectionError(e.to_string()))?;
        
        info!("DLMS Simulator listening on {}", addr);
        info!("Meter serial: {}", self.meter.profile.serial_number);
        
        let (shutdown_tx, _) = broadcast::channel(1);
        self.shutdown_tx = Some(shutdown_tx.clone());
        
        // Start meter tick task
        let meter_clone = Arc::clone(&self.meter);
        let tick_interval = self.config.tick_interval_ms;
        let mut tick_shutdown = shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(tick_interval));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        meter_clone.tick();
                    }
                    _ = tick_shutdown.recv() => {
                        break;
                    }
                }
            }
        });
        
        // Accept connections
        let config = self.config.clone();
        let meter = Arc::clone(&self.meter);
        
        loop {
            let mut shutdown_rx = shutdown_tx.subscribe();
            
            tokio::select! {
                result = listener.accept() => {
                    match result {
                        Ok((socket, addr)) => {
                            info!("Client connected from {}", addr);
                            let meter_clone = Arc::clone(&meter);
                            let config_clone = config.clone();
                            
                            tokio::spawn(async move {
                                if let Err(e) = handle_connection(socket, meter_clone, config_clone).await {
                                    warn!("Connection error: {}", e);
                                }
                                info!("Client disconnected: {}", addr);
                            });
                        }
                        Err(e) => {
                            error!("Accept error: {}", e);
                        }
                    }
                }
                _ = shutdown_rx.recv() => {
                    info!("Simulator shutting down");
                    break;
                }
            }
        }
        
        Ok(())
    }

    /// Stop the simulator server
    pub fn stop(&self) {
        if let Some(tx) = &self.shutdown_tx {
            let _ = tx.send(());
        }
    }
}

/// Connection state
struct ConnectionState {
    associated: bool,
    authenticated: bool,
    hdlc_connected: bool,
    send_sequence: u8,
    recv_sequence: u8,
}

impl Default for ConnectionState {
    fn default() -> Self {
        Self {
            associated: false,
            authenticated: false,
            hdlc_connected: false,
            send_sequence: 0,
            recv_sequence: 0,
        }
    }
}

/// Handle a client connection
async fn handle_connection(
    mut socket: TcpStream,
    meter: Arc<SimulatedMeter>,
    config: SimulatorConfig,
) -> Result<()> {
    let mut state = ConnectionState::default();
    let mut buffer = BytesMut::with_capacity(4096);
    
    loop {
        // Read data from socket
        let mut read_buf = [0u8; 1024];
        let n = match tokio::time::timeout(
            Duration::from_secs(300), // 5 minute timeout
            socket.read(&mut read_buf)
        ).await {
            Ok(Ok(0)) => break, // Connection closed
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(DlmsError::ConnectionError(e.to_string())),
            Err(_) => {
                debug!("Connection timeout");
                break;
            }
        };
        
        buffer.extend_from_slice(&read_buf[..n]);
        
        // Process frames
        while !buffer.is_empty() {
            let response = if config.use_hdlc {
                process_hdlc_frame(&mut buffer, &meter, &config, &mut state)?
            } else {
                process_wrapper_frame(&mut buffer, &meter, &config, &mut state)?
            };
            
            if let Some(response_data) = response {
                socket.write_all(&response_data).await
                    .map_err(|e| DlmsError::ConnectionError(e.to_string()))?;
            } else if buffer.len() < 8 {
                // Need more data
                break;
            }
        }
    }
    
    Ok(())
}

/// Process TCP wrapper frame
fn process_wrapper_frame(
    buffer: &mut BytesMut,
    meter: &SimulatedMeter,
    config: &SimulatorConfig,
    state: &mut ConnectionState,
) -> Result<Option<Bytes>> {
    // Need at least 8 bytes for wrapper header
    if buffer.len() < 8 {
        return Ok(None);
    }
    
    // Parse wrapper header
    let version = u16::from_be_bytes([buffer[0], buffer[1]]);
    if version != 0x0001 {
        buffer.clear();
        return Err(DlmsError::ProtocolError("Invalid wrapper version".to_string()));
    }
    
    let source = u16::from_be_bytes([buffer[2], buffer[3]]);
    let dest = u16::from_be_bytes([buffer[4], buffer[5]]);
    let length = u16::from_be_bytes([buffer[6], buffer[7]]) as usize;
    
    if buffer.len() < 8 + length {
        return Ok(None); // Need more data
    }
    
    let apdu = buffer.split_to(8 + length).split_off(8);
    
    debug!("Received wrapper frame: src={}, dst={}, len={}", source, dest, length);
    
    // Process APDU
    let response_apdu = process_apdu(&apdu, meter, config, state)?;
    
    if let Some(apdu_data) = response_apdu {
        // Build response wrapper frame
        let mut response = BytesMut::with_capacity(8 + apdu_data.len());
        response.put_u16(0x0001); // Version
        response.put_u16(dest);   // Swap source/dest
        response.put_u16(source);
        response.put_u16(apdu_data.len() as u16);
        response.extend_from_slice(&apdu_data);
        
        Ok(Some(response.freeze()))
    } else {
        Ok(None)
    }
}

/// Process HDLC frame
fn process_hdlc_frame(
    buffer: &mut BytesMut,
    meter: &SimulatedMeter,
    config: &SimulatorConfig,
    state: &mut ConnectionState,
) -> Result<Option<Bytes>> {
    // Find frame start
    let start = buffer.iter().position(|&b| b == hdlc::FLAG);
    if start.is_none() {
        buffer.clear();
        return Ok(None);
    }
    
    let start = start.unwrap();
    if start > 0 {
        let _ = buffer.split_to(start);
    }
    
    // Find frame end
    if buffer.len() < 2 {
        return Ok(None);
    }
    
    let end = buffer[1..].iter().position(|&b| b == hdlc::FLAG);
    if end.is_none() {
        return Ok(None);
    }
    
    let frame_len = end.unwrap() + 2;
    let frame_data = buffer.split_to(frame_len);
    
    // Parse HDLC frame
    let frame = HdlcFrame::parse(&frame_data)?;
    debug!("Received HDLC frame: control=0x{:02X}", frame.control);
    
    // Handle HDLC control frames
    let response_frame = match frame.control & 0xEF {
        ctrl if ctrl == hdlc::SNRM => {
            // SNRM - respond with UA
            state.hdlc_connected = true;
            state.send_sequence = 0;
            state.recv_sequence = 0;
            
            Some(HdlcFrame::ua(
                frame.source.clone(),
                frame.destination.clone(),
            ))
        }
        ctrl if ctrl == hdlc::DISC => {
            // DISC - respond with UA and close
            state.hdlc_connected = false;
            state.associated = false;
            
            Some(HdlcFrame::ua(
                frame.source.clone(),
                frame.destination.clone(),
            ))
        }
        ctrl if (ctrl & 0x01) == 0 => {
            // I-frame
            if let Some(info) = &frame.information {
                let response_apdu = process_apdu(info, meter, config, state)?;
                
                if let Some(apdu_data) = response_apdu {
                    let response = HdlcFrame::information(
                        frame.source.clone(),
                        frame.destination.clone(),
                        state.send_sequence,
                        state.recv_sequence,
                        apdu_data.into(),
                    );
                    state.send_sequence = (state.send_sequence + 1) % 8;
                    Some(response)
                } else {
                    // RR frame
                    Some(HdlcFrame::rr(
                        frame.source.clone(),
                        frame.destination.clone(),
                        state.recv_sequence,
                    ))
                }
            } else {
                None
            }
        }
        _ => None,
    };
    
    if let Some(resp) = response_frame {
        Ok(Some(resp.encode().into()))
    } else {
        Ok(None)
    }
}

/// Process DLMS APDU
fn process_apdu(
    apdu: &[u8],
    meter: &SimulatedMeter,
    config: &SimulatorConfig,
    state: &mut ConnectionState,
) -> Result<Option<Bytes>> {
    if apdu.is_empty() {
        return Ok(None);
    }
    
    let tag = apdu[0];
    debug!("Processing APDU tag: 0x{:02X}", tag);
    
    match tag {
        // AARQ - Association Request
        dlms::AARQ => {
            process_aarq(apdu, meter, config, state)
        }
        // RLRQ - Release Request
        dlms::RLRQ => {
            state.associated = false;
            state.authenticated = false;
            // RLRE - Release Response
            Ok(Some(Bytes::from_static(&[dlms::RLRE, 0x00])))
        }
        // GET-Request
        dlms::GET_REQUEST => {
            if !state.associated {
                return Ok(Some(build_exception_response(1))); // Read/write denied
            }
            process_get_request(apdu, meter, state)
        }
        // SET-Request
        dlms::SET_REQUEST => {
            if !state.associated {
                return Ok(Some(build_exception_response(1)));
            }
            process_set_request(apdu, meter, state)
        }
        // ACTION-Request
        dlms::ACTION_REQUEST => {
            if !state.associated {
                return Ok(Some(build_exception_response(1)));
            }
            process_action_request(apdu, meter, state)
        }
        _ => {
            warn!("Unknown APDU tag: 0x{:02X}", tag);
            Ok(None)
        }
    }
}

/// Process AARQ (Association Request)
fn process_aarq(
    apdu: &[u8],
    _meter: &SimulatedMeter,
    config: &SimulatorConfig,
    state: &mut ConnectionState,
) -> Result<Option<Bytes>> {
    debug!("Processing AARQ, len={}", apdu.len());
    
    // Simple AARQ parsing - just check for authentication
    let mut has_lls_auth = false;
    let mut auth_value: Option<Vec<u8>> = None;
    
    // Look for calling-authentication-value in AARQ
    // This is a simplified parser - real implementation should fully parse ASN.1
    for i in 0..apdu.len().saturating_sub(10) {
        if apdu[i] == 0xAC && i + 2 < apdu.len() {
            // Authentication value context tag
            has_lls_auth = true;
            let auth_len = apdu[i + 1] as usize;
            if i + 2 + auth_len <= apdu.len() {
                // Skip inner tags to get actual value
                let inner = &apdu[i + 2..i + 2 + auth_len];
                if inner.len() > 2 && inner[0] == 0x80 {
                    let val_len = inner[1] as usize;
                    if inner.len() >= 2 + val_len {
                        auth_value = Some(inner[2..2 + val_len].to_vec());
                    }
                }
            }
            break;
        }
    }
    
    // Build AARE response
    let mut aare = BytesMut::with_capacity(64);
    aare.put_u8(dlms::AARE); // Tag
    
    // We'll fill in length later
    let len_pos = aare.len();
    aare.put_u8(0); // Placeholder for length
    
    // Application context name (LN referencing with no ciphering)
    aare.put_slice(&[0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01]);
    
    // Check authentication
    let auth_ok = if has_lls_auth {
        if let (Some(pwd), Some(auth)) = (&config.lls_password, &auth_value) {
            pwd.as_bytes() == auth.as_slice()
        } else {
            false
        }
    } else {
        true // Public association
    };
    
    if auth_ok {
        // Association result: accepted
        aare.put_slice(&[0xA2, 0x03, 0x02, 0x01, association_result::ACCEPTED]);
        // Associate-source-diagnostic: null
        aare.put_slice(&[0xA3, 0x05, 0xA1, 0x03, 0x02, 0x01, 0x00]);
        
        state.associated = true;
        state.authenticated = has_lls_auth;
    } else {
        // Association result: rejected-permanent
        aare.put_slice(&[0xA2, 0x03, 0x02, 0x01, association_result::REJECTED_PERMANENT]);
        // Associate-source-diagnostic: authentication-failure
        aare.put_slice(&[0xA3, 0x05, 0xA1, 0x03, 0x02, 0x01, 0x02]);
    }
    
    // xDLMS context (conformance + max-receive-pdu-size)
    aare.put_slice(&[
        0xBE, 0x10, 0x04, 0x0E,
        0x08, 0x00, // xDLMS-Initiate.response tag
        0x00, 0x00, 0x00, 0x01, // negotiated-quality-of-service
        0x00, 0x00, 0x00, 0x07, // negotiated-dlms-version-number
        0x1F, 0xF0, // negotiated-conformance
        0x00, 0x00, // VAA-name
    ]);
    
    // Update length
    let total_len = aare.len() - 2;
    aare[len_pos] = total_len as u8;
    
    Ok(Some(aare.freeze()))
}

/// Process GET-Request
fn process_get_request(
    apdu: &[u8],
    meter: &SimulatedMeter,
    _state: &mut ConnectionState,
) -> Result<Option<Bytes>> {
    if apdu.len() < 12 {
        return Ok(Some(build_get_response_error(data_access_result::OTHER_REASON)));
    }
    
    let request_type = apdu[1];
    let invoke_id = apdu[2];
    
    debug!("GET-Request type={}, invoke_id={}", request_type, invoke_id);
    
    match request_type {
        1 => {
            // GET-Request-Normal
            // Parse class_id, obis, attribute_id
            let class_id = u16::from_be_bytes([apdu[3], apdu[4]]);
            let obis = ObisCode::from_bytes(&apdu[5..11])?;
            let attribute_id = apdu[11];
            
            debug!("GET class={}, obis={}, attr={}", class_id, obis, attribute_id);
            
            // Get register value
            if let Some((value, scaler_unit)) = meter.get_register(&obis) {
                // Build response
                let mut response = BytesMut::with_capacity(256);
                response.put_u8(dlms::GET_RESPONSE);
                response.put_u8(1); // GET-Response-Normal
                response.put_u8(invoke_id);
                
                // Data-Access-Result: success
                response.put_u8(0); // Choice: data
                
                // Encode value
                let encoded = value.encode();
                response.extend_from_slice(&encoded);
                
                // If attribute 3 (scaler_unit) was requested, include it
                if attribute_id == 3 {
                    if let Some(su) = scaler_unit {
                        // Structure of scaler, unit
                        response.put_u8(0x02); // Structure
                        response.put_u8(0x02); // 2 elements
                        response.put_u8(0x0F); // Int8
                        response.put_i8(su.scaler);
                        response.put_u8(0x16); // Enum
                        response.put_u8(su.unit as u8);
                    }
                }
                
                Ok(Some(response.freeze()))
            } else {
                Ok(Some(build_get_response_error(data_access_result::OBJECT_UNDEFINED)))
            }
        }
        _ => {
            Ok(Some(build_get_response_error(data_access_result::OTHER_REASON)))
        }
    }
}

/// Process SET-Request
fn process_set_request(
    apdu: &[u8],
    meter: &SimulatedMeter,
    _state: &mut ConnectionState,
) -> Result<Option<Bytes>> {
    if apdu.len() < 14 {
        return Ok(Some(build_set_response_error(data_access_result::OTHER_REASON)));
    }
    
    let request_type = apdu[1];
    let invoke_id = apdu[2];
    
    match request_type {
        1 => {
            // SET-Request-Normal
            let _class_id = u16::from_be_bytes([apdu[3], apdu[4]]);
            let obis = ObisCode::from_bytes(&apdu[5..11])?;
            let _attribute_id = apdu[11];
            
            // Parse value (simplified)
            if apdu.len() > 14 {
                let value_data = &apdu[14..];
                if let Ok((value, _)) = CosemData::parse(value_data) {
                    if meter.set_register(&obis, value) {
                        return Ok(Some(build_set_response_success(invoke_id)));
                    }
                }
            }
            
            Ok(Some(build_set_response_error(data_access_result::READ_WRITE_DENIED)))
        }
        _ => {
            Ok(Some(build_set_response_error(data_access_result::OTHER_REASON)))
        }
    }
}

/// Process ACTION-Request
fn process_action_request(
    apdu: &[u8],
    meter: &SimulatedMeter,
    _state: &mut ConnectionState,
) -> Result<Option<Bytes>> {
    if apdu.len() < 13 {
        return Ok(Some(build_action_response_error(1)));
    }
    
    let request_type = apdu[1];
    let invoke_id = apdu[2];
    
    match request_type {
        1 => {
            // ACTION-Request-Normal
            let _class_id = u16::from_be_bytes([apdu[3], apdu[4]]);
            let obis = ObisCode::from_bytes(&apdu[5..11])?;
            let method_id = apdu[11];
            
            debug!("ACTION obis={}, method={}", obis, method_id);
            
            if let Some(result) = meter.execute_action(&obis, method_id, None) {
                let mut response = BytesMut::with_capacity(64);
                response.put_u8(dlms::ACTION_RESPONSE);
                response.put_u8(1); // ACTION-Response-Normal
                response.put_u8(invoke_id);
                response.put_u8(0); // Action-Result: success
                
                // Optional return data
                response.put_u8(1); // Has data
                let encoded = result.encode();
                response.extend_from_slice(&encoded);
                
                Ok(Some(response.freeze()))
            } else {
                Ok(Some(build_action_response_error(1)))
            }
        }
        _ => {
            Ok(Some(build_action_response_error(1)))
        }
    }
}

/// Build exception response
fn build_exception_response(reason: u8) -> Bytes {
    Bytes::from(vec![dlms::EXCEPTION_RESPONSE, 0x01, reason])
}

/// Build GET response error
fn build_get_response_error(error: u8) -> Bytes {
    Bytes::from(vec![dlms::GET_RESPONSE, 0x01, 0x00, 0x01, error])
}

/// Build SET response success
fn build_set_response_success(invoke_id: u8) -> Bytes {
    Bytes::from(vec![dlms::SET_RESPONSE, 0x01, invoke_id, 0x00])
}

/// Build SET response error
fn build_set_response_error(error: u8) -> Bytes {
    Bytes::from(vec![dlms::SET_RESPONSE, 0x01, 0x00, 0x01, error])
}

/// Build ACTION response error
fn build_action_response_error(error: u8) -> Bytes {
    Bytes::from(vec![dlms::ACTION_RESPONSE, 0x01, 0x00, error])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_default() {
        let config = SimulatorConfig::default();
        assert_eq!(config.port, 4059);
        assert!(!config.use_hdlc);
    }

    #[test]
    fn test_server_creation() {
        let config = SimulatorConfig::default();
        let server = SimulatorServer::new(config);
        assert_eq!(server.meter().profile.serial_number, "SIM00000001");
    }
}

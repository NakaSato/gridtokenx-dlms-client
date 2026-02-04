//! DLMS Client
//!
//! High-level client for communicating with DLMS/COSEM smart meters.

use std::collections::HashMap;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::cosem::data::{CosemData, CosemDateTime, ScalerUnit};
use crate::cosem::interface::{EnergyReading, MeterSnapshot, PhaseReading, PowerReading, RegisterReading};
use crate::cosem::obis::ObisCode;
use crate::crypto::auth::HlsAuthenticator;
use crate::crypto::gcm::DlmsCipher;
use crate::error::{DataAccessResult, DlmsError, Result};
use crate::protocol::apdu::{
    ActionRequest, Apdu, AssociationRequest, AssociationResponse, GetDataResult, GetRequest,
    GetResponse, SetRequest,
};
use crate::protocol::constants::{apdu, auth_mechanism, class_id};
use crate::transport::{TcpTransport, Transport, TransportConfig};

/// DLMS Client for meter communication
pub struct DlmsClient {
    /// Transport layer
    transport: TcpTransport,
    /// Transport configuration
    config: TransportConfig,
    /// Association state
    associated: bool,
    /// Authenticator for HLS
    authenticator: Option<HlsAuthenticator>,
    /// Cipher for encrypted communication
    cipher: Option<DlmsCipher>,
    /// Invoke ID counter
    invoke_id: u8,
    /// Cached scaler/unit values
    scaler_cache: HashMap<ObisCode, ScalerUnit>,
    /// Meter serial number (if retrieved)
    meter_serial: Option<String>,
}

impl DlmsClient {
    /// Create a new DLMS client
    pub async fn new(config: TransportConfig) -> Result<Self> {
        let transport = TcpTransport::new(config.clone());
        
        Ok(Self {
            transport,
            config,
            associated: false,
            authenticator: None,
            cipher: None,
            invoke_id: 1,
            scaler_cache: HashMap::new(),
            meter_serial: None,
        })
    }
    
    /// Connect to the meter (TCP layer only)
    pub async fn connect(&mut self) -> Result<()> {
        info!("Connecting to meter at {}", self.config.address());
        self.transport.connect().await?;
        Ok(())
    }
    
    /// Disconnect from the meter
    pub async fn disconnect(&mut self) -> Result<()> {
        if self.associated {
            self.release_association().await.ok();
        }
        self.transport.disconnect().await?;
        self.associated = false;
        Ok(())
    }
    
    /// Check if connected
    pub fn is_connected(&self) -> bool {
        self.transport.is_connected()
    }
    
    /// Check if associated
    pub fn is_associated(&self) -> bool {
        self.associated
    }
    
    // =========================================================================
    // Association Management
    // =========================================================================
    
    /// Associate with no authentication (public client)
    pub async fn associate_public(&mut self) -> Result<()> {
        let aarq = AssociationRequest::default();
        self.send_association_request(aarq).await
    }
    
    /// Associate with Low Level Security (password)
    pub async fn associate_lls(&mut self, password: &[u8]) -> Result<()> {
        let aarq = AssociationRequest::with_lls(password);
        self.authenticator = Some(HlsAuthenticator::lls(password));
        self.send_association_request(aarq).await
    }
    
    /// Associate with High Level Security (GMAC)
    pub async fn associate_hls_gmac(
        &mut self,
        system_title: [u8; 8],
        block_cipher_key: [u8; 16],
        auth_key: [u8; 16],
    ) -> Result<()> {
        let cipher = DlmsCipher::new(block_cipher_key, auth_key, system_title);
        let challenge = HlsAuthenticator::generate_challenge();
        
        let aarq = AssociationRequest::with_hls_gmac(system_title, challenge.clone());
        
        // Store for later HLS processing
        let authenticator = HlsAuthenticator::hls_gmac(cipher.clone(), auth_key.to_vec());
        self.authenticator = Some(authenticator);
        self.cipher = Some(cipher);
        
        // Send AARQ and get AARE
        let aare = self.send_aarq(&aarq).await?;
        
        if !aare.is_accepted() {
            return Err(DlmsError::AssociationRejected {
                result: aare.result,
                diagnostic: aare.diagnostic,
            });
        }
        
        // Process HLS
        if let Some(server_challenge) = aare.auth_value {
            self.process_hls_authentication(server_challenge).await?;
        }
        
        self.associated = true;
        info!("HLS-GMAC association established");
        Ok(())
    }
    
    /// Associate with HLS-SHA256
    pub async fn associate_hls_sha256(&mut self, secret: &[u8]) -> Result<()> {
        let challenge = HlsAuthenticator::generate_challenge();
        
        let mut aarq = AssociationRequest::default();
        aarq.auth_mechanism = auth_mechanism::HLS_SHA256;
        aarq.auth_value = Some(challenge.clone());
        
        let mut authenticator = HlsAuthenticator::hls_sha256(secret);
        authenticator.set_client_challenge(challenge);
        
        // Send AARQ
        let aare = self.send_aarq(&aarq).await?;
        
        if !aare.is_accepted() {
            return Err(DlmsError::AssociationRejected {
                result: aare.result,
                diagnostic: aare.diagnostic,
            });
        }
        
        // Process HLS
        if let Some(server_challenge) = aare.auth_value {
            authenticator.set_server_challenge(server_challenge);
            let response = authenticator.compute_client_response()?;
            
            // Send reply_to_hls_authentication
            self.send_hls_reply(&response).await?;
        }
        
        self.authenticator = Some(authenticator);
        self.associated = true;
        info!("HLS-SHA256 association established");
        Ok(())
    }
    
    /// Send AARQ and receive AARE
    async fn send_aarq(&mut self, aarq: &AssociationRequest) -> Result<AssociationResponse> {
        let encoded = aarq.encode();
        debug!("Sending AARQ ({} bytes)", encoded.len());
        
        let response = self.transport.send_receive(&encoded).await?;
        
        if response.is_empty() || response[0] != apdu::AARE {
            return Err(DlmsError::ApduError(format!(
                "Expected AARE, got: {:02X?}",
                &response[..response.len().min(4)]
            )));
        }
        
        AssociationResponse::parse(&response)
    }
    
    /// Send association request and handle response
    async fn send_association_request(&mut self, aarq: AssociationRequest) -> Result<()> {
        let aare = self.send_aarq(&aarq).await?;
        
        if !aare.is_accepted() {
            return Err(DlmsError::AssociationRejected {
                result: aare.result,
                diagnostic: aare.diagnostic,
            });
        }
        
        self.associated = true;
        info!("Association established (no HLS)");
        Ok(())
    }
    
    /// Process HLS authentication handshake
    async fn process_hls_authentication(&mut self, server_challenge: Vec<u8>) -> Result<()> {
        let authenticator = self.authenticator.as_mut()
            .ok_or_else(|| DlmsError::AuthenticationFailed("No authenticator".to_string()))?;
        
        authenticator.set_server_challenge(server_challenge);
        let response = authenticator.compute_client_response()?;
        
        self.send_hls_reply(&response).await
    }
    
    /// Send HLS authentication reply
    async fn send_hls_reply(&mut self, response: &[u8]) -> Result<()> {
        // ACTION on Association LN, method 1 (reply_to_hls_authentication)
        let mut action = ActionRequest::new(
            ObisCode::ASSOCIATION_LN,
            class_id::ASSOCIATION_LN,
            1, // reply_to_hls_authentication
        );
        action.parameters = Some(encode_octet_string(response));
        
        let encoded = Apdu::ActionRequest(action).encode();
        let response_data = self.transport.send_receive(&encoded).await?;
        
        // Check action response
        if response_data.len() >= 4 && response_data[0] == apdu::ACTION_RESPONSE {
            let result = response_data[3];
            if result != 0 {
                return Err(DlmsError::AuthenticationFailed(format!(
                    "HLS reply rejected: {}",
                    result
                )));
            }
        }
        
        Ok(())
    }
    
    /// Release association (RLRQ)
    async fn release_association(&mut self) -> Result<()> {
        let rlrq = Apdu::ReleaseRequest.encode();
        let _ = self.transport.send_receive(&rlrq).await; // Ignore response
        self.associated = false;
        Ok(())
    }
    
    // =========================================================================
    // Data Access (GET/SET/ACTION)
    // =========================================================================
    
    /// Get next invoke ID
    fn next_invoke_id(&mut self) -> u8 {
        let id = self.invoke_id;
        self.invoke_id = self.invoke_id.wrapping_add(1);
        if self.invoke_id == 0 {
            self.invoke_id = 1;
        }
        id
    }
    
    /// Send a GET request and receive response
    pub async fn get(&mut self, obis: ObisCode, class_id: u16, attribute_id: u8) -> Result<CosemData> {
        let mut request = GetRequest::new(obis, class_id, attribute_id);
        request.invoke_id = self.next_invoke_id();
        
        let encoded = Apdu::GetRequest(request).encode();
        
        // Encrypt if cipher is configured
        let to_send = if let Some(ref mut cipher) = self.cipher {
            cipher.cipher_apdu(&encoded)?
        } else {
            encoded
        };
        
        debug!("GET {} class={} attr={}", obis, class_id, attribute_id);
        let response = self.transport.send_receive(&to_send).await?;
        
        self.parse_get_response(&response)
    }
    
    /// Parse GET response
    fn parse_get_response(&self, data: &[u8]) -> Result<CosemData> {
        // Handle encrypted response
        let decrypted = if let Some(ref cipher) = self.cipher {
            if data[0] == 0xDB || data[0] == 0xCC {
                // Encrypted response
                cipher.decrypt(&data[1..])?
            } else {
                data.to_vec()
            }
        } else {
            data.to_vec()
        };
        
        let response = GetResponse::parse(&decrypted)?;
        
        match response.result {
            GetDataResult::Data(raw) => {
                let (value, _) = CosemData::parse(&raw)?;
                Ok(value)
            }
            GetDataResult::Error(code) => {
                Err(DlmsError::DataAccessError(DataAccessResult::from(code)))
            }
            GetDataResult::DataBlock { data, last_block: _, .. } => {
                // For now, just return the data from first block
                // Full block transfer would accumulate multiple blocks
                let (value, _) = CosemData::parse(&data)?;
                Ok(value)
            }
        }
    }
    
    /// Get a register value
    pub async fn get_register(&mut self, obis: ObisCode) -> Result<RegisterReading> {
        let value = self.get(obis, class_id::REGISTER, 2).await?;
        let mut reading = RegisterReading::new(obis, value);
        
        // Try to get scaler/unit
        if let Some(su) = self.scaler_cache.get(&obis) {
            reading = reading.with_scaler_unit(*su);
        } else {
            // Fetch scaler/unit
            match self.get(obis, class_id::REGISTER, 3).await {
                Ok(su_data) => {
                    if let Some(su) = ScalerUnit::parse(&su_data) {
                        self.scaler_cache.insert(obis, su);
                        reading = reading.with_scaler_unit(su);
                    }
                }
                Err(e) => {
                    warn!("Could not get scaler/unit for {}: {}", obis, e);
                }
            }
        }
        
        Ok(reading)
    }
    
    /// Get multiple registers at once
    pub async fn get_registers(&mut self, obis_codes: &[ObisCode]) -> Result<Vec<RegisterReading>> {
        let mut readings = Vec::with_capacity(obis_codes.len());
        
        for obis in obis_codes {
            match self.get_register(*obis).await {
                Ok(reading) => readings.push(reading),
                Err(e) => {
                    warn!("Failed to read {}: {}", obis, e);
                }
            }
        }
        
        Ok(readings)
    }
    
    /// Set a value
    pub async fn set(
        &mut self,
        obis: ObisCode,
        class_id: u16,
        attribute_id: u8,
        value: CosemData,
    ) -> Result<()> {
        let mut request = SetRequest::new(obis, class_id, attribute_id, value.encode().to_vec());
        request.invoke_id = self.next_invoke_id();
        
        let encoded = Apdu::SetRequest(request).encode();
        
        let to_send = if let Some(ref mut cipher) = self.cipher {
            cipher.cipher_apdu(&encoded)?
        } else {
            encoded
        };
        
        debug!("SET {} class={} attr={}", obis, class_id, attribute_id);
        let response = self.transport.send_receive(&to_send).await?;
        
        // Check response
        if response.len() >= 4 && response[0] == apdu::SET_RESPONSE {
            let result = response[3];
            if result != 0 {
                return Err(DlmsError::DataAccessError(DataAccessResult::from(result)));
            }
        }
        
        Ok(())
    }
    
    /// Execute an action (method)
    pub async fn action(
        &mut self,
        obis: ObisCode,
        class_id: u16,
        method_id: u8,
        parameters: Option<Vec<u8>>,
    ) -> Result<Option<CosemData>> {
        let mut request = ActionRequest::new(obis, class_id, method_id);
        request.invoke_id = self.next_invoke_id();
        request.parameters = parameters;
        
        let encoded = Apdu::ActionRequest(request).encode();
        
        let to_send = if let Some(ref mut cipher) = self.cipher {
            cipher.cipher_apdu(&encoded)?
        } else {
            encoded
        };
        
        debug!("ACTION {} class={} method={}", obis, class_id, method_id);
        let response = self.transport.send_receive(&to_send).await?;
        
        // Parse response
        if response.len() >= 4 && response[0] == apdu::ACTION_RESPONSE {
            let result = response[3];
            if result != 0 {
                return Err(DlmsError::DataAccessError(DataAccessResult::from(result)));
            }
            
            // Check for return data
            if response.len() > 5 && response[4] == 0x01 {
                let (value, _) = CosemData::parse(&response[5..])?;
                return Ok(Some(value));
            }
        }
        
        Ok(None)
    }
    
    // =========================================================================
    // High-Level Operations
    // =========================================================================
    
    /// Read energy totals (import/export)
    pub async fn read_energy(&mut self) -> Result<EnergyReading> {
        // Read active energy import
        let import_reading = self.get_register(ObisCode::ACTIVE_ENERGY_IMPORT).await?;
        let import_wh = import_reading.scaled_value
            .map(|v| v as u64)
            .or_else(|| import_reading.value.as_u32().map(|v| v as u64))
            .unwrap_or(0);
        
        // Read active energy export
        let export_wh = match self.get_register(ObisCode::ACTIVE_ENERGY_EXPORT).await {
            Ok(reading) => reading.scaled_value
                .map(|v| v as u64)
                .or_else(|| reading.value.as_u32().map(|v| v as u64))
                .unwrap_or(0),
            Err(_) => 0, // Export may not be available
        };
        
        let meter_id = self.meter_serial.clone().unwrap_or_else(|| "UNKNOWN".to_string());
        
        Ok(EnergyReading::new(import_wh, export_wh, meter_id))
    }
    
    /// Read instantaneous power
    pub async fn read_power(&mut self) -> Result<PowerReading> {
        let import = self.get_register(ObisCode::INSTANT_POWER_IMPORT).await
            .map(|r| r.scaled_value.unwrap_or(0.0))
            .unwrap_or(0.0);
        
        let export = self.get_register(ObisCode::INSTANT_POWER_EXPORT).await
            .map(|r| r.scaled_value.unwrap_or(0.0))
            .ok();
        
        let reactive = self.get_register(ObisCode::INSTANT_REACTIVE_POWER_IMPORT).await
            .map(|r| r.scaled_value.unwrap_or(0.0))
            .ok();
        
        let power_factor = self.get_register(ObisCode::POWER_FACTOR_L1).await
            .map(|r| r.scaled_value.unwrap_or(0.0))
            .ok();
        
        Ok(PowerReading {
            active_power_w: import - export.unwrap_or(0.0),
            reactive_power_var: reactive,
            apparent_power_va: None,
            power_factor,
            timestamp: chrono::Utc::now(),
        })
    }
    
    /// Read voltage and current for all phases
    pub async fn read_phases(&mut self) -> Result<Vec<PhaseReading>> {
        let mut phases = Vec::new();
        
        for (phase, (v_obis, i_obis)) in [
            (ObisCode::VOLTAGE_L1, ObisCode::CURRENT_L1),
            (ObisCode::VOLTAGE_L2, ObisCode::CURRENT_L2),
            (ObisCode::VOLTAGE_L3, ObisCode::CURRENT_L3),
        ].iter().enumerate() {
            let voltage = match self.get_register(*v_obis).await {
                Ok(r) => r.scaled_value.unwrap_or(0.0),
                Err(_) => continue, // Phase not present
            };
            
            let current = self.get_register(*i_obis).await
                .map(|r| r.scaled_value.unwrap_or(0.0))
                .unwrap_or(0.0);
            
            phases.push(PhaseReading {
                phase: (phase + 1) as u8,
                voltage_v: voltage,
                current_a: current,
                power_factor: None,
                timestamp: chrono::Utc::now(),
            });
        }
        
        Ok(phases)
    }
    
    /// Get meter serial number
    pub async fn get_serial_number(&mut self) -> Result<String> {
        if let Some(ref serial) = self.meter_serial {
            return Ok(serial.clone());
        }
        
        let data = self.get(ObisCode::SERIAL_NUMBER, class_id::DATA, 2).await?;
        let serial = data.as_string()
            .or_else(|| data.as_bytes().map(|b| String::from_utf8_lossy(b).to_string()))
            .ok_or_else(|| DlmsError::InvalidDataFormat("Invalid serial number format".to_string()))?;
        
        self.meter_serial = Some(serial.clone());
        Ok(serial)
    }
    
    /// Get complete meter snapshot
    pub async fn get_snapshot(&mut self) -> Result<MeterSnapshot> {
        let meter_id = self.get_serial_number().await.unwrap_or_else(|_| "UNKNOWN".to_string());
        let energy = self.read_energy().await?;
        let power = self.read_power().await.ok();
        let phases = self.read_phases().await.unwrap_or_default();
        
        let frequency = self.get_register(ObisCode::FREQUENCY).await
            .map(|r| r.scaled_value.unwrap_or(0.0))
            .ok();
        
        Ok(MeterSnapshot {
            meter_id,
            firmware: None,
            meter_time: None,
            energy,
            power,
            phases,
            frequency_hz: frequency,
            timestamp: chrono::Utc::now(),
        })
    }
    
    /// Disconnect relay (if supported)
    pub async fn disconnect_relay(&mut self) -> Result<()> {
        self.action(ObisCode::DISCONNECT_CONTROL, class_id::DISCONNECT_CONTROL, 1, None).await?;
        Ok(())
    }
    
    /// Reconnect relay (if supported)
    pub async fn reconnect_relay(&mut self) -> Result<()> {
        self.action(ObisCode::DISCONNECT_CONTROL, class_id::DISCONNECT_CONTROL, 2, None).await?;
        Ok(())
    }
    
    /// Synchronize meter clock with the given time
    /// 
    /// # Arguments
    /// * `datetime` - The time to set on the meter
    /// * `timezone_offset` - Timezone offset in minutes from UTC (e.g., 420 for UTC+7)
    /// 
    /// # Example
    /// ```ignore
    /// use chrono::Utc;
    /// client.set_clock(&Utc::now(), 420).await?; // Set to current time, UTC+7
    /// ```
    pub async fn set_clock<Tz: chrono::TimeZone>(
        &mut self,
        datetime: &DateTime<Tz>,
        timezone_offset: i16,
    ) -> Result<()> {
        use crate::config::backup::config_obis;
        
        // Create COSEM datetime
        let cosem_dt = CosemDateTime::from_datetime(datetime, timezone_offset);
        
        debug!("Setting meter clock to {:04}-{:02}-{:02} {:02}:{:02}:{:02} (TZ offset: {} min)",
               cosem_dt.year, cosem_dt.month, cosem_dt.day,
               cosem_dt.hour, cosem_dt.minute, cosem_dt.second,
               timezone_offset);
        
        // Encode the datetime (octet-string of 12 bytes)
        let dt_bytes = cosem_dt.encode();
        let dt_data = CosemData::OctetString(dt_bytes.to_vec());
        
        // Write to clock object attribute 2 (time)
        self.set(config_obis::CLOCK, class_id::CLOCK, 2, dt_data).await?;
        
        info!("Meter clock synchronized successfully");
        
        Ok(())
    }
    
    /// Get current meter time
    pub async fn get_clock(&mut self) -> Result<CosemDateTime> {
        use crate::config::backup::config_obis;
        
        let data = self.get(config_obis::CLOCK, class_id::CLOCK, 2).await?;
        
        match data {
            CosemData::DateTime(dt) => Ok(dt),
            CosemData::OctetString(bytes) => {
                CosemDateTime::parse(&bytes)
            }
            _ => Err(DlmsError::InvalidDataFormat(
                format!("Expected DateTime or OctetString, got {:?}", data)
            )),
        }
    }
    
    /// Read load profile entries by entry index
    pub async fn read_load_profile_entries(
        &mut self,
        from_entry: u32,
        to_entry: u32,
    ) -> Result<Vec<LoadProfileEntry>> {
        use crate::cosem::profile::{SelectiveAccess, AccessSelector, SelectiveAccessParams};
        
        let selective_access = SelectiveAccess {
            selector: AccessSelector::ByEntry,
            parameters: SelectiveAccessParams::Entry {
                from_entry,
                to_entry,
                from_column: 1,
                to_column: 0, // All columns
            },
        };
        
        let access_descriptor = selective_access.encode();
        
        // GET with selective access
        let mut request = GetRequest::new(ObisCode::LOAD_PROFILE, class_id::PROFILE_GENERIC, 2);
        request.invoke_id = self.next_invoke_id();
        request.access_selection = Some(access_descriptor.to_vec());
        
        let encoded = Apdu::GetRequest(request).encode();
        
        let to_send = if let Some(ref mut cipher) = self.cipher {
            cipher.cipher_apdu(&encoded)?
        } else {
            encoded
        };
        
        debug!("Reading load profile entries {}-{}", from_entry, to_entry);
        let response = self.transport.send_receive(&to_send).await?;
        
        let data = self.parse_get_response(&response)?;
        self.parse_load_profile_data(&data)
    }
    
    /// Read load profile by time range
    pub async fn read_load_profile_range(
        &mut self,
        from: chrono::DateTime<chrono::Utc>,
        to: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<LoadProfileEntry>> {
        use crate::cosem::profile::{SelectiveAccess, AccessSelector, SelectiveAccessParams};
        
        let selective_access = SelectiveAccess {
            selector: AccessSelector::ByRange,
            parameters: SelectiveAccessParams::Range {
                from,
                to,
                selected_columns: vec![],
            },
        };
        
        let access_descriptor = selective_access.encode();
        
        let mut request = GetRequest::new(ObisCode::LOAD_PROFILE, class_id::PROFILE_GENERIC, 2);
        request.invoke_id = self.next_invoke_id();
        request.access_selection = Some(access_descriptor.to_vec());
        
        let encoded = Apdu::GetRequest(request).encode();
        
        let to_send = if let Some(ref mut cipher) = self.cipher {
            cipher.cipher_apdu(&encoded)?
        } else {
            encoded
        };
        
        debug!("Reading load profile from {} to {}", from, to);
        let response = self.transport.send_receive(&to_send).await?;
        
        let data = self.parse_get_response(&response)?;
        self.parse_load_profile_data(&data)
    }
    
    /// Parse load profile data from COSEM array
    fn parse_load_profile_data(&self, data: &CosemData) -> Result<Vec<LoadProfileEntry>> {
        let mut entries = Vec::new();
        
        if let CosemData::Array(items) = data {
            for item in items {
                if let CosemData::Structure(fields) = item {
                    if fields.len() >= 4 {
                        let timestamp = if let CosemData::DateTime(dt) = &fields[0] {
                            dt.to_datetime_utc()
                        } else {
                            None
                        };
                        
                        let import_wh = fields.get(1)
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        let export_wh = fields.get(2)
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        let active_power_w = fields.get(3)
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        
                        entries.push(LoadProfileEntry {
                            timestamp,
                            import_wh,
                            export_wh,
                            active_power_w,
                            reactive_power_var: fields.get(4).and_then(|v| v.as_i64()),
                        });
                    }
                }
            }
        }
        
        Ok(entries)
    }
    
    /// Read event log entries
    pub async fn read_event_log(&mut self, count: u32) -> Result<Vec<EventLogEntry>> {
        let mut request = GetRequest::new(
            ObisCode::new(0, 0, 99, 98, 0, 255), // Standard event log
            class_id::PROFILE_GENERIC,
            2,
        );
        request.invoke_id = self.next_invoke_id();
        
        let encoded = Apdu::GetRequest(request).encode();
        
        let response = self.transport.send_receive(&encoded).await?;
        let data = self.parse_get_response(&response)?;
        
        let mut entries = Vec::new();
        if let CosemData::Array(items) = data {
            for item in items.into_iter().take(count as usize) {
                if let CosemData::Structure(fields) = item {
                    if fields.len() >= 2 {
                        let timestamp = if let CosemData::DateTime(dt) = &fields[0] {
                            dt.to_datetime_utc()
                        } else {
                            None
                        };
                        
                        let event_code = fields.get(1)
                            .and_then(|v| v.as_u32())
                            .unwrap_or(0);
                        
                        entries.push(EventLogEntry {
                            timestamp,
                            event_code,
                            description: event_code_to_description(event_code),
                        });
                    }
                }
            }
        }
        
        Ok(entries)
    }
}

/// Load profile entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadProfileEntry {
    /// Timestamp
    pub timestamp: Option<DateTime<Utc>>,
    /// Import energy (Wh)
    pub import_wh: i64,
    /// Export energy (Wh)
    pub export_wh: i64,
    /// Active power (W)
    pub active_power_w: i64,
    /// Reactive power (var) - optional
    pub reactive_power_var: Option<i64>,
}

/// Event log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventLogEntry {
    /// Timestamp
    pub timestamp: Option<DateTime<Utc>>,
    /// Event code
    pub event_code: u32,
    /// Event description
    pub description: String,
}

/// Map event code to description
fn event_code_to_description(code: u32) -> String {
    match code {
        1 => "Power down".to_string(),
        2 => "Power up".to_string(),
        3 => "Daylight saving time change".to_string(),
        4 => "Clock adjusted".to_string(),
        5 => "Clock invalid".to_string(),
        10 => "Terminal cover opened".to_string(),
        11 => "Terminal cover closed".to_string(),
        20 => "Parameter changed".to_string(),
        30 => "Over voltage".to_string(),
        31 => "Under voltage".to_string(),
        40 => "Over current".to_string(),
        50 => "Phase failure".to_string(),
        100 => "Remote disconnect".to_string(),
        101 => "Remote reconnect".to_string(),
        102 => "Local disconnect".to_string(),
        103 => "Local reconnect".to_string(),
        200 => "Billing period reset".to_string(),
        _ => format!("Event {}", code),
    }
}

/// Encode an octet string for ACTION parameters
fn encode_octet_string(data: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(2 + data.len());
    encoded.push(0x09); // OCTET_STRING tag
    encoded.push(data.len() as u8);
    encoded.extend_from_slice(data);
    encoded
}

// ============================================================================
// Configuration Backup and Restore
// ============================================================================

use crate::config::{
    MeterConfigBackup, RestoreOptions, ClockConfig,
    HdlcSetup, TcpUdpSetup, LoadProfileConfig, CaptureObject, RegisterConfig,
    config_obis,
};

impl DlmsClient {
    /// Create a complete configuration backup of the meter
    pub async fn backup_config(&mut self) -> Result<MeterConfigBackup> {
        info!("Starting meter configuration backup");
        
        // Get meter serial number
        let serial = self.get_serial_number().await.unwrap_or_else(|_| "UNKNOWN".to_string());
        
        // Try to read manufacturer/model from device ID (often combined)
        let manufacturer = "Unknown".to_string();
        let model = "Unknown".to_string();
        let firmware = "Unknown".to_string();
        
        let mut backup = MeterConfigBackup::new(
            serial,
            manufacturer,
            model,
            firmware,
        );
        
        // Backup clock configuration
        if let Ok(clock) = self.backup_clock().await {
            backup.clock = Some(clock);
        }
        
        // Backup HDLC setup
        if let Ok(hdlc) = self.backup_hdlc_setup().await {
            backup.communication.hdlc = Some(hdlc);
        }
        
        // Backup TCP/UDP setup
        if let Ok(tcp_udp) = self.backup_tcp_udp_setup().await {
            backup.communication.tcp_udp = Some(tcp_udp);
        }
        
        // Backup load profile configuration
        if let Ok(lp_config) = self.backup_load_profile_config().await {
            backup.load_profile = lp_config;
        }
        
        // Backup standard registers
        backup.registers = self.backup_register_configs().await;
        
        info!("Configuration backup completed: {} registers, clock={}, hdlc={}", 
              backup.registers.len(),
              backup.clock.is_some(),
              backup.communication.hdlc.is_some());
        
        Ok(backup)
    }
    
    /// Backup clock configuration
    async fn backup_clock(&mut self) -> Result<ClockConfig> {
        debug!("Backing up clock configuration");
        
        // Read timezone offset (attribute 3)
        let tz_data = self.get(config_obis::CLOCK, class_id::CLOCK, 3).await?;
        let timezone_offset = tz_data.as_i64().unwrap_or(0) as i16;
        
        // Read status (attribute 4)
        let status_data = self.get(config_obis::CLOCK, class_id::CLOCK, 4).await?;
        let status = status_data.as_u32().unwrap_or(0) as u8;
        
        // Read DST enabled (attribute 5)
        let dst_data = self.get(config_obis::CLOCK, class_id::CLOCK, 5).await?;
        let dst_enabled = dst_data.as_u32().unwrap_or(0) != 0;
        
        Ok(ClockConfig {
            timezone_offset,
            dst_enabled,
            dst_start: None, // Would need to parse attribute 6
            dst_end: None,   // Would need to parse attribute 7
            status,
        })
    }
    
    /// Backup HDLC setup
    async fn backup_hdlc_setup(&mut self) -> Result<HdlcSetup> {
        debug!("Backing up HDLC setup");
        
        // Read baud rate (attribute 2)
        let baud = self.get(config_obis::HDLC_SETUP, class_id::IEC_HDLC_SETUP, 2).await?;
        let baud_rate = baud.as_u32().unwrap_or(9600);
        
        // Read max info field TX (attribute 3)
        let max_tx = self.get(config_obis::HDLC_SETUP, class_id::IEC_HDLC_SETUP, 3).await?;
        let max_info_tx = max_tx.as_u32().unwrap_or(128) as u16;
        
        // Read max info field RX (attribute 4)
        let max_rx = self.get(config_obis::HDLC_SETUP, class_id::IEC_HDLC_SETUP, 4).await?;
        let max_info_rx = max_rx.as_u32().unwrap_or(128) as u16;
        
        // Read window size TX (attribute 5)
        let win_tx = self.get(config_obis::HDLC_SETUP, class_id::IEC_HDLC_SETUP, 5).await?;
        let window_tx = win_tx.as_u32().unwrap_or(1) as u8;
        
        // Read window size RX (attribute 6)
        let win_rx = self.get(config_obis::HDLC_SETUP, class_id::IEC_HDLC_SETUP, 6).await?;
        let window_rx = win_rx.as_u32().unwrap_or(1) as u8;
        
        // Read inactivity timeout (attribute 7)
        let timeout = self.get(config_obis::HDLC_SETUP, class_id::IEC_HDLC_SETUP, 7).await?;
        let inactivity_timeout = timeout.as_u32().unwrap_or(120) as u16;
        
        // Read device address (attribute 8)
        let addr = self.get(config_obis::HDLC_SETUP, class_id::IEC_HDLC_SETUP, 8).await?;
        let device_address = addr.as_u32().unwrap_or(1) as u16;
        
        Ok(HdlcSetup {
            baud_rate,
            max_info_tx,
            max_info_rx,
            window_tx,
            window_rx,
            inactivity_timeout,
            device_address,
        })
    }
    
    /// Backup TCP/UDP setup
    async fn backup_tcp_udp_setup(&mut self) -> Result<TcpUdpSetup> {
        debug!("Backing up TCP/UDP setup");
        
        // Read TCP port (attribute 2)
        let tcp = self.get(config_obis::TCP_UDP_SETUP, class_id::TCP_UDP_SETUP, 2).await?;
        let tcp_port = tcp.as_u32().unwrap_or(4059) as u16;
        
        // Read UDP port (attribute 3)
        let udp = self.get(config_obis::TCP_UDP_SETUP, class_id::TCP_UDP_SETUP, 3).await?;
        let udp_port = udp.as_u32().unwrap_or(4059) as u16;
        
        // Read max connections (attribute 5)
        let max_conn = self.get(config_obis::TCP_UDP_SETUP, class_id::TCP_UDP_SETUP, 5).await?;
        let max_connections = max_conn.as_u32().unwrap_or(1) as u8;
        
        // Read inactivity timeout (attribute 6)
        let timeout = self.get(config_obis::TCP_UDP_SETUP, class_id::TCP_UDP_SETUP, 6).await?;
        let inactivity_timeout = timeout.as_u32().unwrap_or(120) as u16;
        
        Ok(TcpUdpSetup {
            tcp_port,
            udp_port,
            ip_reference: String::new(),
            max_connections,
            inactivity_timeout,
        })
    }
    
    /// Backup load profile configuration
    async fn backup_load_profile_config(&mut self) -> Result<LoadProfileConfig> {
        debug!("Backing up load profile configuration");
        
        // Read capture period (attribute 4)
        let period = self.get(config_obis::LOAD_PROFILE_1, class_id::PROFILE_GENERIC, 4).await?;
        let capture_period = period.as_u32().unwrap_or(900);
        
        // Read profile entries (attribute 7)
        let entries = self.get(config_obis::LOAD_PROFILE_1, class_id::PROFILE_GENERIC, 7).await?;
        let profile_entries = entries.as_u32().unwrap_or(2880);
        
        // Read sort method (attribute 5)
        let sort = self.get(config_obis::LOAD_PROFILE_1, class_id::PROFILE_GENERIC, 5).await?;
        let sort_method = sort.as_u32().unwrap_or(0) as u8;
        
        // Read capture objects (attribute 3)
        let mut capture_objects = Vec::new();
        if let Ok(CosemData::Array(objects)) = self.get(config_obis::LOAD_PROFILE_1, class_id::PROFILE_GENERIC, 3).await {
            for obj in objects {
                if let CosemData::Structure(fields) = obj {
                    if fields.len() >= 4 {
                        let class_id = fields[0].as_u32().unwrap_or(0) as u16;
                        let obis = if let CosemData::OctetString(bytes) = &fields[1] {
                            if bytes.len() == 6 {
                                format!("{}.{}.{}.{}.{}.{}", 
                                    bytes[0], bytes[1], bytes[2], 
                                    bytes[3], bytes[4], bytes[5])
                            } else {
                                String::new()
                            }
                        } else {
                            String::new()
                        };
                        let attribute_index = fields[2].as_i64().unwrap_or(0) as i8;
                        let data_index = fields[3].as_u32().unwrap_or(0) as u16;
                        
                        capture_objects.push(CaptureObject {
                            class_id,
                            obis,
                            attribute_index,
                            data_index,
                        });
                    }
                }
            }
        }
        
        Ok(LoadProfileConfig {
            capture_period,
            profile_entries,
            capture_objects,
            sort_method,
        })
    }
    
    /// Backup standard register configurations
    async fn backup_register_configs(&mut self) -> Vec<RegisterConfig> {
        let mut configs = Vec::new();
        
        let standard_registers = [
            (ObisCode::ACTIVE_ENERGY_IMPORT, "Active Energy Import"),
            (ObisCode::ACTIVE_ENERGY_EXPORT, "Active Energy Export"),
            (ObisCode::REACTIVE_ENERGY_IMPORT, "Reactive Energy Import"),
            (ObisCode::REACTIVE_ENERGY_EXPORT, "Reactive Energy Export"),
        ];
        
        for (obis, desc) in standard_registers {
            // Try to read scaler/unit (attribute 3)
            if let Ok(su_data) = self.get(obis, class_id::REGISTER, 3).await {
                if let Some(su) = ScalerUnit::parse(&su_data) {
                    configs.push(RegisterConfig {
                        obis: obis.to_string(),
                        class_id: class_id::REGISTER,
                        scaler: su.scaler,
                        unit: su.unit as u8,
                        description: Some(desc.to_string()),
                    });
                }
            }
        }
        
        configs
    }
    
    /// Restore configuration from a backup
    pub async fn restore_config(
        &mut self,
        backup: &MeterConfigBackup,
        options: &RestoreOptions,
    ) -> Result<RestoreResult> {
        info!("Starting meter configuration restore");
        
        let mut result = RestoreResult {
            success: true,
            items_restored: 0,
            items_failed: 0,
            errors: Vec::new(),
        };
        
        // Restore clock
        if options.restore_clock {
            if let Some(ref clock) = backup.clock {
                match self.restore_clock(clock, options.dry_run).await {
                    Ok(_) => result.items_restored += 1,
                    Err(e) => {
                        result.items_failed += 1;
                        result.errors.push(format!("Clock restore failed: {}", e));
                    }
                }
            }
        }
        
        // Restore HDLC setup
        if options.restore_communication {
            if let Some(ref hdlc) = backup.communication.hdlc {
                match self.restore_hdlc_setup(hdlc, options.dry_run).await {
                    Ok(_) => result.items_restored += 1,
                    Err(e) => {
                        result.items_failed += 1;
                        result.errors.push(format!("HDLC restore failed: {}", e));
                    }
                }
            }
        }
        
        // Restore load profile configuration
        if options.restore_load_profile {
            match self.restore_load_profile_config(&backup.load_profile, options.dry_run).await {
                Ok(_) => result.items_restored += 1,
                Err(e) => {
                    result.items_failed += 1;
                    result.errors.push(format!("Load profile restore failed: {}", e));
                }
            }
        }
        
        result.success = result.items_failed == 0;
        
        info!("Configuration restore completed: {} restored, {} failed",
              result.items_restored, result.items_failed);
        
        Ok(result)
    }
    
    /// Restore clock configuration
    async fn restore_clock(&mut self, clock: &ClockConfig, dry_run: bool) -> Result<()> {
        debug!("Restoring clock configuration (dry_run={})", dry_run);
        
        if dry_run {
            return Ok(());
        }
        
        // Set timezone offset (Int16)
        let tz_data = CosemData::Int16(clock.timezone_offset);
        self.set(config_obis::CLOCK, class_id::CLOCK, 3, tz_data).await?;
        
        // Set DST enabled
        let dst_data = CosemData::Boolean(clock.dst_enabled);
        self.set(config_obis::CLOCK, class_id::CLOCK, 5, dst_data).await?;
        
        Ok(())
    }
    
    /// Restore HDLC setup
    async fn restore_hdlc_setup(&mut self, hdlc: &HdlcSetup, dry_run: bool) -> Result<()> {
        debug!("Restoring HDLC setup (dry_run={})", dry_run);
        
        if dry_run {
            return Ok(());
        }
        
        // Warning: Changing HDLC settings may break communication!
        warn!("Restoring HDLC settings - this may affect communication");
        
        // Set baud rate (Uint32)
        let baud_data = CosemData::Uint32(hdlc.baud_rate);
        self.set(config_obis::HDLC_SETUP, class_id::IEC_HDLC_SETUP, 2, baud_data).await?;
        
        // Set inactivity timeout (Uint16)
        let timeout_data = CosemData::Uint16(hdlc.inactivity_timeout);
        self.set(config_obis::HDLC_SETUP, class_id::IEC_HDLC_SETUP, 7, timeout_data).await?;
        
        Ok(())
    }
    
    /// Restore load profile configuration
    async fn restore_load_profile_config(&mut self, config: &LoadProfileConfig, dry_run: bool) -> Result<()> {
        debug!("Restoring load profile configuration (dry_run={})", dry_run);
        
        if dry_run {
            return Ok(());
        }
        
        // Set capture period (Uint32)
        let period_data = CosemData::Uint32(config.capture_period);
        self.set(config_obis::LOAD_PROFILE_1, class_id::PROFILE_GENERIC, 4, period_data).await?;
        
        Ok(())
    }
}

/// Result of a restore operation
#[derive(Debug, Clone, Serialize)]
pub struct RestoreResult {
    /// Overall success
    pub success: bool,
    /// Number of items successfully restored
    pub items_restored: usize,
    /// Number of items that failed
    pub items_failed: usize,
    /// Error messages
    pub errors: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_client_creation() {
        let config = TransportConfig::tcp("127.0.0.1", 4059);
        let client = DlmsClient::new(config).await.unwrap();
        
        assert!(!client.is_connected());
        assert!(!client.is_associated());
    }
}

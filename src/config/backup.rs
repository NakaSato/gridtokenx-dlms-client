//! Meter Configuration Backup and Restore
//!
//! Provides functionality to save and restore meter configuration including:
//! - Clock settings
//! - Communication parameters
//! - Security settings
//! - Load profile configuration
//! - Tariff schedules
//! - Activity calendar

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use tokio::fs;
use tracing::{debug, info, warn};

use crate::cosem::{ObisCode, CosemData};
use crate::error::{DlmsError, Result};
use crate::protocol::constants::class_id;

/// Complete meter configuration backup
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeterConfigBackup {
    /// Backup metadata
    pub metadata: BackupMetadata,
    /// Clock configuration
    pub clock: Option<ClockConfig>,
    /// Communication setup
    pub communication: CommunicationConfig,
    /// Security configuration (non-sensitive parts)
    pub security: SecurityConfig,
    /// Tariff configuration
    pub tariff: TariffConfig,
    /// Load profile configuration
    pub load_profile: LoadProfileConfig,
    /// Register configurations
    pub registers: Vec<RegisterConfig>,
    /// Activity calendar
    pub activity_calendar: Option<ActivityCalendarConfig>,
    /// Custom attributes (raw OBIS -> value mappings)
    pub custom_attributes: HashMap<String, AttributeBackup>,
}

/// Backup metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupMetadata {
    /// Backup creation timestamp
    pub created_at: DateTime<Utc>,
    /// Meter serial number
    pub meter_serial: String,
    /// Meter manufacturer
    pub manufacturer: String,
    /// Meter model
    pub model: String,
    /// Firmware version
    pub firmware_version: String,
    /// Backup tool version
    pub backup_version: String,
    /// Optional description
    pub description: Option<String>,
}

/// Clock configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClockConfig {
    /// Timezone offset in minutes from UTC
    pub timezone_offset: i16,
    /// DST enabled
    pub dst_enabled: bool,
    /// DST start (month, day, hour)
    pub dst_start: Option<(u8, u8, u8)>,
    /// DST end (month, day, hour)
    pub dst_end: Option<(u8, u8, u8)>,
    /// Clock status at backup time
    pub status: u8,
}

/// Communication configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommunicationConfig {
    /// HDLC setup
    pub hdlc: Option<HdlcSetup>,
    /// TCP/UDP setup
    pub tcp_udp: Option<TcpUdpSetup>,
    /// PPP setup
    pub ppp: Option<PppSetup>,
    /// GPRS/3G setup
    pub gprs: Option<GprsSetup>,
}

/// HDLC setup parameters
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HdlcSetup {
    /// Baud rate
    pub baud_rate: u32,
    /// Max info field length TX
    pub max_info_tx: u16,
    /// Max info field length RX
    pub max_info_rx: u16,
    /// Window size TX
    pub window_tx: u8,
    /// Window size RX
    pub window_rx: u8,
    /// Inactivity timeout
    pub inactivity_timeout: u16,
    /// Device address
    pub device_address: u16,
}

/// TCP/UDP setup parameters
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpUdpSetup {
    /// TCP port
    pub tcp_port: u16,
    /// UDP port
    pub udp_port: u16,
    /// IP reference
    pub ip_reference: String,
    /// Maximum simultaneous connections
    pub max_connections: u8,
    /// Inactivity timeout (seconds)
    pub inactivity_timeout: u16,
}

/// PPP setup parameters
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PppSetup {
    /// APN (redacted)
    pub apn: String,
    /// Authentication type
    pub auth_type: String,
    /// LCP options
    pub lcp_options: Vec<u8>,
    /// IPCP options  
    pub ipcp_options: Vec<u8>,
}

/// GPRS/Cellular setup
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GprsSetup {
    /// APN
    pub apn: String,
    /// PIN status (not the actual PIN)
    pub pin_status: String,
    /// Quality of service
    pub qos_requested: QualityOfService,
    /// Attached status at backup time
    pub attached: bool,
}

/// Quality of service parameters
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualityOfService {
    pub precedence: u8,
    pub delay: u8,
    pub reliability: u8,
    pub peak_throughput: u8,
    pub mean_throughput: u8,
}

/// Security configuration (non-sensitive)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Security policy
    pub security_policy: u8,
    /// Security suite
    pub security_suite: u8,
    /// Client SAP assignments
    pub client_sap: Vec<SapAssignment>,
    /// Authentication mechanisms enabled
    pub auth_mechanisms: Vec<String>,
}

/// SAP assignment entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SapAssignment {
    /// SAP index
    pub sap: u8,
    /// Logical device name
    pub logical_device_name: String,
}

/// Tariff configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TariffConfig {
    /// Number of tariffs
    pub num_tariffs: u8,
    /// Tariff schedule entries
    pub schedule: Vec<TariffScheduleEntry>,
    /// Special days
    pub special_days: Vec<SpecialDay>,
}

/// Tariff schedule entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TariffScheduleEntry {
    /// Schedule entry index
    pub index: u16,
    /// Script selector
    pub script_selector: u16,
    /// Switch time
    pub switch_time: String,
    /// Validity window
    pub validity_window: u16,
    /// Execution weekdays (bitmask)
    pub exec_weekdays: u8,
    /// Execution specific dates
    pub exec_spec_days: u16,
}

/// Special day entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpecialDay {
    /// Index
    pub index: u16,
    /// Date
    pub date: String,
    /// Day ID
    pub day_id: u8,
}

/// Load profile configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadProfileConfig {
    /// Capture period in seconds
    pub capture_period: u32,
    /// Profile entries (max count)
    pub profile_entries: u32,
    /// Capture objects (OBIS codes)
    pub capture_objects: Vec<CaptureObject>,
    /// Sort method
    pub sort_method: u8,
}

/// Capture object definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureObject {
    /// Class ID
    pub class_id: u16,
    /// OBIS code
    pub obis: String,
    /// Attribute index
    pub attribute_index: i8,
    /// Data index
    pub data_index: u16,
}

/// Register configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterConfig {
    /// OBIS code
    pub obis: String,
    /// Class ID
    pub class_id: u16,
    /// Scaler
    pub scaler: i8,
    /// Unit
    pub unit: u8,
    /// Description
    pub description: Option<String>,
}

/// Activity calendar configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityCalendarConfig {
    /// Calendar name active
    pub calendar_name_active: String,
    /// Calendar name passive
    pub calendar_name_passive: String,
    /// Season profiles
    pub season_profiles: Vec<SeasonProfile>,
    /// Week profiles
    pub week_profiles: Vec<WeekProfile>,
    /// Day profiles
    pub day_profiles: Vec<DayProfile>,
    /// Activation time
    pub activation_time: Option<String>,
}

/// Season profile
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeasonProfile {
    pub name: String,
    pub start: String,
    pub week_name: String,
}

/// Week profile
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeekProfile {
    pub name: String,
    pub monday: u8,
    pub tuesday: u8,
    pub wednesday: u8,
    pub thursday: u8,
    pub friday: u8,
    pub saturday: u8,
    pub sunday: u8,
}

/// Day profile
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DayProfile {
    pub day_id: u8,
    pub actions: Vec<DayProfileAction>,
}

/// Day profile action
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DayProfileAction {
    pub start_time: String,
    pub script_selector: u16,
}

/// Raw attribute backup for custom/unknown attributes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttributeBackup {
    /// Class ID
    pub class_id: u16,
    /// Attribute index
    pub attribute_index: u8,
    /// Raw hex-encoded value
    pub value_hex: String,
    /// Decoded value if possible
    pub value_decoded: Option<String>,
}

impl MeterConfigBackup {
    /// Create a new empty backup with metadata
    pub fn new(
        meter_serial: String,
        manufacturer: String,
        model: String,
        firmware_version: String,
    ) -> Self {
        Self {
            metadata: BackupMetadata {
                created_at: Utc::now(),
                meter_serial,
                manufacturer,
                model,
                firmware_version,
                backup_version: env!("CARGO_PKG_VERSION").to_string(),
                description: None,
            },
            clock: None,
            communication: CommunicationConfig {
                hdlc: None,
                tcp_udp: None,
                ppp: None,
                gprs: None,
            },
            security: SecurityConfig {
                security_policy: 0,
                security_suite: 0,
                client_sap: Vec::new(),
                auth_mechanisms: Vec::new(),
            },
            tariff: TariffConfig {
                num_tariffs: 1,
                schedule: Vec::new(),
                special_days: Vec::new(),
            },
            load_profile: LoadProfileConfig {
                capture_period: 900,
                profile_entries: 2880,
                capture_objects: Vec::new(),
                sort_method: 0,
            },
            registers: Vec::new(),
            activity_calendar: None,
            custom_attributes: HashMap::new(),
        }
    }
    
    /// Save backup to file
    pub async fn save_to_file(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let content = serde_json::to_string_pretty(self)
            .map_err(|e| DlmsError::ParseError(format!("Failed to serialize backup: {}", e)))?;
        
        fs::write(path, content).await
            .map_err(DlmsError::IoError)?;
        
        info!("Saved meter configuration backup to {:?}", path);
        Ok(())
    }
    
    /// Load backup from file
    pub async fn load_from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let content = fs::read_to_string(path).await
            .map_err(DlmsError::IoError)?;
        
        let backup: Self = serde_json::from_str(&content)
            .map_err(|e| DlmsError::ParseError(format!("Failed to parse backup: {}", e)))?;
        
        info!("Loaded meter configuration backup from {:?}", path);
        Ok(backup)
    }
    
    /// Set description
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.metadata.description = Some(description.into());
        self
    }
    
    /// Add a custom attribute backup
    pub fn add_custom_attribute(
        &mut self,
        obis: ObisCode,
        class_id: u16,
        attribute_index: u8,
        value: &[u8],
        decoded: Option<String>,
    ) {
        let key = format!("{}:{}:{}", obis, class_id, attribute_index);
        self.custom_attributes.insert(key, AttributeBackup {
            class_id,
            attribute_index,
            value_hex: hex::encode(value),
            value_decoded: decoded,
        });
    }
    
    /// Get a summary of the backup
    pub fn summary(&self) -> BackupSummary {
        BackupSummary {
            created_at: self.metadata.created_at,
            meter_serial: self.metadata.meter_serial.clone(),
            manufacturer: self.metadata.manufacturer.clone(),
            model: self.metadata.model.clone(),
            has_clock: self.clock.is_some(),
            has_hdlc: self.communication.hdlc.is_some(),
            has_tcp_udp: self.communication.tcp_udp.is_some(),
            num_registers: self.registers.len(),
            num_tariff_schedules: self.tariff.schedule.len(),
            num_special_days: self.tariff.special_days.len(),
            num_custom_attributes: self.custom_attributes.len(),
            has_activity_calendar: self.activity_calendar.is_some(),
        }
    }
}

/// Summary of a backup for display
#[derive(Debug, Clone, Serialize)]
pub struct BackupSummary {
    pub created_at: DateTime<Utc>,
    pub meter_serial: String,
    pub manufacturer: String,
    pub model: String,
    pub has_clock: bool,
    pub has_hdlc: bool,
    pub has_tcp_udp: bool,
    pub num_registers: usize,
    pub num_tariff_schedules: usize,
    pub num_special_days: usize,
    pub num_custom_attributes: usize,
    pub has_activity_calendar: bool,
}

/// Restore options
#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    /// Restore clock settings
    pub restore_clock: bool,
    /// Restore communication settings
    pub restore_communication: bool,
    /// Restore tariff configuration
    pub restore_tariff: bool,
    /// Restore load profile configuration
    pub restore_load_profile: bool,
    /// Restore activity calendar
    pub restore_activity_calendar: bool,
    /// Restore custom attributes
    pub restore_custom: bool,
    /// Dry run (don't actually write)
    pub dry_run: bool,
}

impl RestoreOptions {
    /// Restore everything
    pub fn all() -> Self {
        Self {
            restore_clock: true,
            restore_communication: true,
            restore_tariff: true,
            restore_load_profile: true,
            restore_activity_calendar: true,
            restore_custom: true,
            dry_run: false,
        }
    }
    
    /// Restore only safe settings (no security/comm)
    pub fn safe() -> Self {
        Self {
            restore_clock: true,
            restore_communication: false,
            restore_tariff: true,
            restore_load_profile: true,
            restore_activity_calendar: true,
            restore_custom: false,
            dry_run: false,
        }
    }
}

/// Standard OBIS codes for configuration objects
pub mod config_obis {
    use crate::cosem::ObisCode;
    
    /// Clock object
    pub const CLOCK: ObisCode = ObisCode::new(0, 0, 1, 0, 0, 255);
    
    /// HDLC setup
    pub const HDLC_SETUP: ObisCode = ObisCode::new(0, 0, 22, 0, 0, 255);
    
    /// TCP/UDP setup
    pub const TCP_UDP_SETUP: ObisCode = ObisCode::new(0, 0, 25, 0, 0, 255);
    
    /// PPP setup
    pub const PPP_SETUP: ObisCode = ObisCode::new(0, 0, 25, 1, 0, 255);
    
    /// GPRS modem setup
    pub const GPRS_SETUP: ObisCode = ObisCode::new(0, 0, 25, 4, 0, 255);
    
    /// Security setup
    pub const SECURITY_SETUP: ObisCode = ObisCode::new(0, 0, 43, 0, 0, 255);
    
    /// Activity calendar
    pub const ACTIVITY_CALENDAR: ObisCode = ObisCode::new(0, 0, 13, 0, 0, 255);
    
    /// Special days table
    pub const SPECIAL_DAYS: ObisCode = ObisCode::new(0, 0, 11, 0, 0, 255);
    
    /// Load profile 1
    pub const LOAD_PROFILE_1: ObisCode = ObisCode::new(1, 0, 99, 1, 0, 255);
    
    /// Tariff script table
    pub const TARIFF_SCRIPT: ObisCode = ObisCode::new(0, 0, 10, 0, 100, 255);
    
    /// Schedule 1
    pub const SCHEDULE_1: ObisCode = ObisCode::new(0, 0, 12, 0, 0, 255);
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_backup_creation() {
        let backup = MeterConfigBackup::new(
            "ABC123".to_string(),
            "ACME".to_string(),
            "SmartMeter 3000".to_string(),
            "1.2.3".to_string(),
        );
        
        assert_eq!(backup.metadata.meter_serial, "ABC123");
        assert_eq!(backup.metadata.manufacturer, "ACME");
    }
    
    #[test]
    fn test_backup_summary() {
        let backup = MeterConfigBackup::new(
            "ABC123".to_string(),
            "ACME".to_string(),
            "SmartMeter 3000".to_string(),
            "1.2.3".to_string(),
        );
        
        let summary = backup.summary();
        assert_eq!(summary.meter_serial, "ABC123");
        assert_eq!(summary.num_registers, 0);
    }
    
    #[test]
    fn test_restore_options() {
        let opts = RestoreOptions::safe();
        assert!(opts.restore_clock);
        assert!(!opts.restore_communication);
        
        let opts = RestoreOptions::all();
        assert!(opts.restore_clock);
        assert!(opts.restore_communication);
    }
    
    #[tokio::test]
    async fn test_backup_serialization() {
        let backup = MeterConfigBackup::new(
            "TEST001".to_string(),
            "TestCo".to_string(),
            "Test Model".to_string(),
            "0.0.1".to_string(),
        ).with_description("Test backup");
        
        let json = serde_json::to_string_pretty(&backup).unwrap();
        assert!(json.contains("TEST001"));
        assert!(json.contains("Test backup"));
        
        let parsed: MeterConfigBackup = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.metadata.meter_serial, "TEST001");
    }
}

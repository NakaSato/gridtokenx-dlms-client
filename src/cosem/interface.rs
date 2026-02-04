//! COSEM Interface Classes
//!
//! Defines the standard COSEM interface classes used in smart meters.

use serde::{Deserialize, Serialize};
use crate::cosem::obis::ObisCode;
use crate::cosem::data::{CosemData, ScalerUnit};
use crate::protocol::constants::class_id;

/// A register reading with value and metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterReading {
    /// The OBIS code that was read
    pub obis: ObisCode,
    /// The raw value
    pub value: CosemData,
    /// The scaled numeric value (if applicable)
    pub scaled_value: Option<f64>,
    /// Scaler and unit information
    pub scaler_unit: Option<ScalerUnit>,
    /// Timestamp when the reading was taken
    #[serde(with = "chrono::serde::ts_milliseconds")]
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

impl RegisterReading {
    /// Create a new register reading
    pub fn new(obis: ObisCode, value: CosemData) -> Self {
        let scaled_value = value.as_f64();
        
        Self {
            obis,
            value,
            scaled_value,
            scaler_unit: None,
            timestamp: chrono::Utc::now(),
        }
    }
    
    /// Add scaler/unit information and compute scaled value
    pub fn with_scaler_unit(mut self, scaler_unit: ScalerUnit) -> Self {
        if let Some(raw) = self.value.as_f64() {
            self.scaled_value = Some(scaler_unit.apply(raw));
        }
        self.scaler_unit = Some(scaler_unit);
        self
    }
    
    /// Get a human-readable description
    pub fn description(&self) -> String {
        self.obis.description().to_string()
    }
    
    /// Get the unit symbol
    pub fn unit_symbol(&self) -> &'static str {
        self.scaler_unit
            .map(|su| su.unit.symbol())
            .unwrap_or("")
    }
    
    /// Format the value with unit
    pub fn format_value(&self) -> String {
        match self.scaled_value {
            Some(v) => {
                let unit = self.unit_symbol();
                if unit.is_empty() {
                    format!("{:.3}", v)
                } else {
                    format!("{:.3} {}", v, unit)
                }
            }
            None => format!("{:?}", self.value),
        }
    }
}

/// Energy reading specifically for billing/oracle purposes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnergyReading {
    /// Import (consumption) in Wh
    pub import_wh: u64,
    /// Export (generation) in Wh
    pub export_wh: u64,
    /// Net energy (import - export) in Wh
    pub net_wh: i64,
    /// Reading timestamp
    #[serde(with = "chrono::serde::ts_milliseconds")]
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Meter serial number
    pub meter_id: String,
}

impl EnergyReading {
    /// Create from import/export readings
    pub fn new(import_wh: u64, export_wh: u64, meter_id: String) -> Self {
        Self {
            import_wh,
            export_wh,
            net_wh: import_wh as i64 - export_wh as i64,
            timestamp: chrono::Utc::now(),
            meter_id,
        }
    }
    
    /// Get import in kWh
    pub fn import_kwh(&self) -> f64 {
        self.import_wh as f64 / 1000.0
    }
    
    /// Get export in kWh
    pub fn export_kwh(&self) -> f64 {
        self.export_wh as f64 / 1000.0
    }
    
    /// Get net in kWh
    pub fn net_kwh(&self) -> f64 {
        self.net_wh as f64 / 1000.0
    }
}

/// Instantaneous power reading
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerReading {
    /// Active power in W (positive = import, negative = export)
    pub active_power_w: f64,
    /// Reactive power in var
    pub reactive_power_var: Option<f64>,
    /// Apparent power in VA
    pub apparent_power_va: Option<f64>,
    /// Power factor
    pub power_factor: Option<f64>,
    /// Reading timestamp
    #[serde(with = "chrono::serde::ts_milliseconds")]
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

/// Voltage/Current reading for a single phase
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhaseReading {
    /// Phase number (1, 2, or 3)
    pub phase: u8,
    /// Voltage in V
    pub voltage_v: f64,
    /// Current in A
    pub current_a: f64,
    /// Power factor
    pub power_factor: Option<f64>,
    /// Reading timestamp
    #[serde(with = "chrono::serde::ts_milliseconds")]
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

/// Complete meter snapshot with all relevant readings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeterSnapshot {
    /// Meter identification
    pub meter_id: String,
    /// Firmware version
    pub firmware: Option<String>,
    /// Meter clock time
    pub meter_time: Option<chrono::DateTime<chrono::Utc>>,
    /// Energy totals
    pub energy: EnergyReading,
    /// Instantaneous power
    pub power: Option<PowerReading>,
    /// Phase readings (1-3 phases)
    pub phases: Vec<PhaseReading>,
    /// Frequency in Hz
    pub frequency_hz: Option<f64>,
    /// Snapshot timestamp (local time)
    #[serde(with = "chrono::serde::ts_milliseconds")]
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

/// COSEM Interface Class identifiers
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceClass {
    Data,
    Register,
    ExtendedRegister,
    DemandRegister,
    ProfileGeneric,
    Clock,
    AssociationLn,
    DisconnectControl,
    SecuritySetup,
    Unknown(u16),
}

impl From<u16> for InterfaceClass {
    fn from(value: u16) -> Self {
        match value {
            1 => Self::Data,
            3 => Self::Register,
            4 => Self::ExtendedRegister,
            5 => Self::DemandRegister,
            7 => Self::ProfileGeneric,
            8 => Self::Clock,
            15 => Self::AssociationLn,
            70 => Self::DisconnectControl,
            64 => Self::SecuritySetup,
            _ => Self::Unknown(value),
        }
    }
}

impl InterfaceClass {
    /// Get the class ID
    pub fn class_id(&self) -> u16 {
        match self {
            Self::Data => class_id::DATA,
            Self::Register => class_id::REGISTER,
            Self::ExtendedRegister => class_id::EXTENDED_REGISTER,
            Self::DemandRegister => class_id::DEMAND_REGISTER,
            Self::ProfileGeneric => class_id::PROFILE_GENERIC,
            Self::Clock => class_id::CLOCK,
            Self::AssociationLn => class_id::ASSOCIATION_LN,
            Self::DisconnectControl => class_id::DISCONNECT_CONTROL,
            Self::SecuritySetup => class_id::SECURITY_SETUP,
            Self::Unknown(id) => *id,
        }
    }
    
    /// Get the value attribute index for this class
    pub fn value_attribute(&self) -> u8 {
        match self {
            Self::Data => 2,          // value
            Self::Register => 2,       // value
            Self::ExtendedRegister => 2, // value
            Self::DemandRegister => 2, // current_average_value
            Self::ProfileGeneric => 2, // buffer
            Self::Clock => 2,         // time
            Self::DisconnectControl => 2, // output_state
            _ => 2,
        }
    }
    
    /// Get the scaler_unit attribute index (for registers)
    pub fn scaler_unit_attribute(&self) -> Option<u8> {
        match self {
            Self::Register => Some(3),
            Self::ExtendedRegister => Some(3),
            Self::DemandRegister => Some(4),
            _ => None,
        }
    }
}

/// Disconnect control state
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DisconnectState {
    Disconnected = 0,
    Connected = 1,
    ReadyForReconnection = 2,
    Unknown = 255,
}

impl From<u8> for DisconnectState {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Disconnected,
            1 => Self::Connected,
            2 => Self::ReadyForReconnection,
            _ => Self::Unknown,
        }
    }
}

/// Control mode for disconnect
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ControlMode {
    None = 0,
    Disconnect = 1,
    PrepaymentCredit = 2,
    LocalDisconnect = 3,
    RemoteDisconnect = 4,
    LocalAndRemote = 5,
    Limited = 6,
}

impl From<u8> for ControlMode {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::None,
            1 => Self::Disconnect,
            2 => Self::PrepaymentCredit,
            3 => Self::LocalDisconnect,
            4 => Self::RemoteDisconnect,
            5 => Self::LocalAndRemote,
            6 => Self::Limited,
            _ => Self::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cosem::data::PhysicalUnit;
    
    #[test]
    fn test_register_reading() {
        let obis = ObisCode::ACTIVE_ENERGY_IMPORT;
        let value = CosemData::Uint32(123456);
        let scaler_unit = ScalerUnit {
            scaler: -3,
            unit: PhysicalUnit::WattHour,
        };
        
        let reading = RegisterReading::new(obis, value)
            .with_scaler_unit(scaler_unit);
        
        assert_eq!(reading.scaled_value, Some(123.456));
        assert_eq!(reading.unit_symbol(), "Wh");
    }
    
    #[test]
    fn test_energy_reading() {
        let reading = EnergyReading::new(1000000, 250000, "METER001".to_string());
        
        assert_eq!(reading.import_kwh(), 1000.0);
        assert_eq!(reading.export_kwh(), 250.0);
        assert_eq!(reading.net_kwh(), 750.0);
    }
}

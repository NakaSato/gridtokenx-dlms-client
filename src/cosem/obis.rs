//! OBIS Code Implementation (IEC 62056-61)
//!
//! OBIS (Object Identification System) codes uniquely identify
//! data items in a metering device.
//!
//! Format: A-B:C.D.E.F
//! - A: Media (electricity = 1)
//! - B: Channel
//! - C: Physical quantity (abstract)
//! - D: Processing algorithm
//! - E: Further classification
//! - F: Historical values / billing periods

use std::fmt;
use std::str::FromStr;
use serde::{Deserialize, Serialize};
use crate::error::{DlmsError, Result};

/// OBIS Code representing a COSEM object address
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObisCode {
    /// A: Media/energy type (1 = electricity)
    pub a: u8,
    /// B: Channel
    pub b: u8,
    /// C: Abstract (measurement type)
    pub c: u8,
    /// D: Processing (rate, demand, etc.)
    pub d: u8,
    /// E: Tariff/classification
    pub e: u8,
    /// F: Historical/billing period
    pub f: u8,
}

impl ObisCode {
    // =========================================================================
    // Common OBIS Codes for Smart Grid Applications
    // =========================================================================
    
    /// Active Energy Import Total (+A) - kWh consumed
    pub const ACTIVE_ENERGY_IMPORT: ObisCode = ObisCode::new(1, 0, 1, 8, 0, 255);
    
    /// Active Energy Import Tariff 1
    pub const ACTIVE_ENERGY_IMPORT_T1: ObisCode = ObisCode::new(1, 0, 1, 8, 1, 255);
    
    /// Active Energy Import Tariff 2
    pub const ACTIVE_ENERGY_IMPORT_T2: ObisCode = ObisCode::new(1, 0, 1, 8, 2, 255);
    
    /// Active Energy Export Total (-A) - kWh exported (solar)
    pub const ACTIVE_ENERGY_EXPORT: ObisCode = ObisCode::new(1, 0, 2, 8, 0, 255);
    
    /// Active Energy Export Tariff 1
    pub const ACTIVE_ENERGY_EXPORT_T1: ObisCode = ObisCode::new(1, 0, 2, 8, 1, 255);
    
    /// Reactive Energy Import Total (+R)
    pub const REACTIVE_ENERGY_IMPORT: ObisCode = ObisCode::new(1, 0, 3, 8, 0, 255);
    
    /// Reactive Energy Export Total (-R)
    pub const REACTIVE_ENERGY_EXPORT: ObisCode = ObisCode::new(1, 0, 4, 8, 0, 255);
    
    /// Apparent Energy Import
    pub const APPARENT_ENERGY_IMPORT: ObisCode = ObisCode::new(1, 0, 9, 8, 0, 255);
    
    /// Apparent Energy Export
    pub const APPARENT_ENERGY_EXPORT: ObisCode = ObisCode::new(1, 0, 10, 8, 0, 255);
    
    // =========================================================================
    // Instantaneous Values
    // =========================================================================
    
    /// Instantaneous Active Power Import (+P)
    pub const INSTANT_POWER_IMPORT: ObisCode = ObisCode::new(1, 0, 1, 7, 0, 255);
    
    /// Alias for INSTANT_POWER_IMPORT - Active Power Plus (+P)
    pub const ACTIVE_POWER_PLUS: ObisCode = ObisCode::new(1, 0, 1, 7, 0, 255);
    
    /// Instantaneous Active Power Export (-P)
    pub const INSTANT_POWER_EXPORT: ObisCode = ObisCode::new(1, 0, 2, 7, 0, 255);
    
    /// Alias for INSTANT_POWER_EXPORT - Active Power Minus (-P)
    pub const ACTIVE_POWER_MINUS: ObisCode = ObisCode::new(1, 0, 2, 7, 0, 255);
    
    /// Instantaneous Reactive Power Import (+Q)
    pub const INSTANT_REACTIVE_POWER_IMPORT: ObisCode = ObisCode::new(1, 0, 3, 7, 0, 255);
    
    /// Alias for INSTANT_REACTIVE_POWER_IMPORT - Reactive Power Plus (+Q)
    pub const REACTIVE_POWER_PLUS: ObisCode = ObisCode::new(1, 0, 3, 7, 0, 255);
    
    /// Instantaneous Reactive Power Export (-Q)
    pub const INSTANT_REACTIVE_POWER_EXPORT: ObisCode = ObisCode::new(1, 0, 4, 7, 0, 255);
    
    /// Alias for INSTANT_REACTIVE_POWER_EXPORT - Reactive Power Minus (-Q)
    pub const REACTIVE_POWER_MINUS: ObisCode = ObisCode::new(1, 0, 4, 7, 0, 255);
    
    /// Instantaneous Voltage L1
    pub const VOLTAGE_L1: ObisCode = ObisCode::new(1, 0, 32, 7, 0, 255);
    
    /// Instantaneous Voltage L2
    pub const VOLTAGE_L2: ObisCode = ObisCode::new(1, 0, 52, 7, 0, 255);
    
    /// Instantaneous Voltage L3
    pub const VOLTAGE_L3: ObisCode = ObisCode::new(1, 0, 72, 7, 0, 255);
    
    /// Instantaneous Current L1
    pub const CURRENT_L1: ObisCode = ObisCode::new(1, 0, 31, 7, 0, 255);
    
    /// Instantaneous Current L2
    pub const CURRENT_L2: ObisCode = ObisCode::new(1, 0, 51, 7, 0, 255);
    
    /// Instantaneous Current L3
    pub const CURRENT_L3: ObisCode = ObisCode::new(1, 0, 71, 7, 0, 255);
    
    /// Power Factor L1
    pub const POWER_FACTOR_L1: ObisCode = ObisCode::new(1, 0, 33, 7, 0, 255);
    
    /// Power Factor Total
    pub const POWER_FACTOR: ObisCode = ObisCode::new(1, 0, 13, 7, 0, 255);
    
    /// Frequency
    pub const FREQUENCY: ObisCode = ObisCode::new(1, 0, 14, 7, 0, 255);
    
    // =========================================================================
    // Demand Registers
    // =========================================================================
    
    /// Maximum Demand Active Power Import
    pub const MAX_DEMAND_IMPORT: ObisCode = ObisCode::new(1, 0, 1, 6, 0, 255);
    
    /// Maximum Demand Active Power Export
    pub const MAX_DEMAND_EXPORT: ObisCode = ObisCode::new(1, 0, 2, 6, 0, 255);
    
    // =========================================================================
    // Meter Information
    // =========================================================================
    
    /// Clock (date/time)
    pub const CLOCK: ObisCode = ObisCode::new(0, 0, 1, 0, 0, 255);
    
    /// Meter Serial Number
    pub const SERIAL_NUMBER: ObisCode = ObisCode::new(0, 0, 96, 1, 0, 255);
    
    /// Alias for SERIAL_NUMBER - Meter Serial
    pub const METER_SERIAL: ObisCode = ObisCode::new(0, 0, 96, 1, 0, 255);
    
    /// Meter Type
    pub const METER_TYPE: ObisCode = ObisCode::new(0, 0, 96, 1, 1, 255);
    
    /// Device ID / Logical Device Name
    pub const DEVICE_ID: ObisCode = ObisCode::new(0, 0, 42, 0, 0, 255);
    
    /// Firmware Version
    pub const FIRMWARE_VERSION: ObisCode = ObisCode::new(0, 0, 96, 1, 2, 255);
    
    /// Association LN (current association)
    pub const ASSOCIATION_LN: ObisCode = ObisCode::new(0, 0, 40, 0, 0, 255);
    
    // =========================================================================
    // Load Profile
    // =========================================================================
    
    /// Load Profile (15 minute intervals)
    pub const LOAD_PROFILE: ObisCode = ObisCode::new(1, 0, 99, 1, 0, 255);
    
    /// Daily Load Profile
    pub const DAILY_LOAD_PROFILE: ObisCode = ObisCode::new(1, 0, 99, 2, 0, 255);
    
    // =========================================================================
    // Disconnect Control
    // =========================================================================
    
    /// Disconnect Control
    pub const DISCONNECT_CONTROL: ObisCode = ObisCode::new(0, 0, 96, 3, 10, 255);
    
    // =========================================================================
    // Methods
    // =========================================================================
    
    /// Create a new OBIS code
    pub const fn new(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8) -> Self {
        Self { a, b, c, d, e, f }
    }
    
    /// Parse from string (format: "A-B:C.D.E.F" or "A.B.C.D.E.F")
    pub fn parse(s: &str) -> Result<Self> {
        s.parse()
    }
    
    /// Convert to 6-byte array
    pub fn to_bytes(&self) -> [u8; 6] {
        [self.a, self.b, self.c, self.d, self.e, self.f]
    }
    
    /// Create from 6-byte array
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 6 {
            return Err(DlmsError::InvalidObisCode("Too few bytes".to_string()));
        }
        Ok(Self {
            a: bytes[0],
            b: bytes[1],
            c: bytes[2],
            d: bytes[3],
            e: bytes[4],
            f: bytes[5],
        })
    }
    
    /// Get a human-readable description of this OBIS code
    pub fn description(&self) -> &'static str {
        match (self.a, self.c, self.d) {
            (1, 1, 8) => "Active Energy Import (+A)",
            (1, 2, 8) => "Active Energy Export (-A)",
            (1, 3, 8) => "Reactive Energy Import (+R)",
            (1, 4, 8) => "Reactive Energy Export (-R)",
            (1, 9, 8) => "Apparent Energy Import",
            (1, 10, 8) => "Apparent Energy Export",
            (1, 1, 7) => "Instantaneous Power Import",
            (1, 2, 7) => "Instantaneous Power Export",
            (1, 32, 7) => "Voltage L1",
            (1, 52, 7) => "Voltage L2",
            (1, 72, 7) => "Voltage L3",
            (1, 31, 7) => "Current L1",
            (1, 51, 7) => "Current L2",
            (1, 71, 7) => "Current L3",
            (1, 14, 7) => "Frequency",
            (0, 1, 0) if self.b == 0 => "Clock",
            (0, 96, 1) => "Meter Information",
            (1, 99, 1) => "Load Profile",
            (0, 96, 3) => "Disconnect Control",
            _ => "Unknown",
        }
    }
    
    /// Check if this is an energy register (cumulative)
    pub fn is_energy_register(&self) -> bool {
        self.a == 1 && self.d == 8
    }
    
    /// Check if this is an instantaneous value
    pub fn is_instantaneous(&self) -> bool {
        self.a == 1 && self.d == 7
    }
    
    /// Check if this is a demand register
    pub fn is_demand_register(&self) -> bool {
        self.a == 1 && self.d == 6
    }
    
    /// Get the tariff number (0 = total)
    pub fn tariff(&self) -> u8 {
        self.e
    }
}

impl fmt::Display for ObisCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}-{}:{}.{}.{}.{}",
            self.a, self.b, self.c, self.d, self.e, self.f
        )
    }
}

impl FromStr for ObisCode {
    type Err = DlmsError;
    
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        // Support both "A-B:C.D.E.F" and "A.B.C.D.E.F" formats
        let normalized = s.replace('-', ".").replace(':', ".");
        let parts: Vec<&str> = normalized.split('.').collect();
        
        if parts.len() != 6 {
            return Err(DlmsError::InvalidObisCode(format!(
                "Expected 6 parts, got {}: {}",
                parts.len(),
                s
            )));
        }
        
        let parse_part = |part: &str| -> std::result::Result<u8, DlmsError> {
            part.parse::<u8>()
                .map_err(|_| DlmsError::InvalidObisCode(format!("Invalid number: {}", part)))
        };
        
        Ok(Self {
            a: parse_part(parts[0])?,
            b: parse_part(parts[1])?,
            c: parse_part(parts[2])?,
            d: parse_part(parts[3])?,
            e: parse_part(parts[4])?,
            f: parse_part(parts[5])?,
        })
    }
}

/// OBIS code category based on media type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObisMedia {
    /// Abstract objects (A = 0)
    Abstract,
    /// Electricity (A = 1)
    Electricity,
    /// Heat cost allocator (A = 4)
    HeatCostAllocator,
    /// Cooling (A = 5)
    Cooling,
    /// Heat (A = 6)
    Heat,
    /// Gas (A = 7)
    Gas,
    /// Cold water (A = 8)
    ColdWater,
    /// Hot water (A = 9)
    HotWater,
}

impl From<u8> for ObisMedia {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Abstract,
            1 => Self::Electricity,
            4 => Self::HeatCostAllocator,
            5 => Self::Cooling,
            6 => Self::Heat,
            7 => Self::Gas,
            8 => Self::ColdWater,
            9 => Self::HotWater,
            _ => Self::Abstract,
        }
    }
}

/// Builder for constructing OBIS codes
#[derive(Debug, Default)]
pub struct ObisCodeBuilder {
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    e: u8,
    f: u8,
}

impl ObisCodeBuilder {
    /// Create a new builder for electricity metering
    pub fn electricity() -> Self {
        Self { a: 1, ..Default::default() }
    }
    
    /// Create a new builder for abstract objects
    pub fn abstract_object() -> Self {
        Self { a: 0, ..Default::default() }
    }
    
    /// Set the channel
    pub fn channel(mut self, channel: u8) -> Self {
        self.b = channel;
        self
    }
    
    /// Set for active energy import
    pub fn active_energy_import(mut self) -> Self {
        self.c = 1;
        self.d = 8;
        self
    }
    
    /// Set for active energy export
    pub fn active_energy_export(mut self) -> Self {
        self.c = 2;
        self.d = 8;
        self
    }
    
    /// Set for instantaneous voltage
    pub fn voltage(mut self, phase: u8) -> Self {
        self.c = match phase {
            1 => 32,
            2 => 52,
            3 => 72,
            _ => 32,
        };
        self.d = 7;
        self
    }
    
    /// Set for instantaneous current
    pub fn current(mut self, phase: u8) -> Self {
        self.c = match phase {
            1 => 31,
            2 => 51,
            3 => 71,
            _ => 31,
        };
        self.d = 7;
        self
    }
    
    /// Set tariff
    pub fn tariff(mut self, tariff: u8) -> Self {
        self.e = tariff;
        self
    }
    
    /// Set billing period
    pub fn billing_period(mut self, period: u8) -> Self {
        self.f = period;
        self
    }
    
    /// Build the OBIS code
    pub fn build(self) -> ObisCode {
        ObisCode {
            a: self.a,
            b: self.b,
            c: self.c,
            d: self.d,
            e: self.e,
            f: if self.f == 0 { 255 } else { self.f },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_obis_parse() {
        let obis: ObisCode = "1-0:1.8.0.255".parse().unwrap();
        assert_eq!(obis, ObisCode::ACTIVE_ENERGY_IMPORT);
    }
    
    #[test]
    fn test_obis_display() {
        let obis = ObisCode::ACTIVE_ENERGY_EXPORT;
        assert_eq!(obis.to_string(), "1-0:2.8.0.255");
    }
    
    #[test]
    fn test_obis_bytes() {
        let obis = ObisCode::VOLTAGE_L1;
        let bytes = obis.to_bytes();
        assert_eq!(bytes, [1, 0, 32, 7, 0, 255]);
        
        let parsed = ObisCode::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, obis);
    }
    
    #[test]
    fn test_obis_builder() {
        let obis = ObisCodeBuilder::electricity()
            .active_energy_import()
            .tariff(1)
            .build();
        assert_eq!(obis, ObisCode::ACTIVE_ENERGY_IMPORT_T1);
    }
    
    #[test]
    fn test_obis_categories() {
        assert!(ObisCode::ACTIVE_ENERGY_IMPORT.is_energy_register());
        assert!(ObisCode::VOLTAGE_L1.is_instantaneous());
        assert!(ObisCode::MAX_DEMAND_IMPORT.is_demand_register());
    }
}

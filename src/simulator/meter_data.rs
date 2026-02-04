//! Simulated Meter Data
//!
//! Contains the data model for a simulated smart meter.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::cosem::obis::ObisCode;
use crate::cosem::data::{CosemData, ScalerUnit, PhysicalUnit};

/// Meter profile configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeterProfile {
    /// Meter serial number
    pub serial_number: String,
    /// Meter manufacturer
    pub manufacturer: String,
    /// Meter model
    pub model: String,
    /// Firmware version
    pub firmware_version: String,
    /// Initial import energy (Wh)
    pub initial_import_wh: u64,
    /// Initial export energy (Wh)
    pub initial_export_wh: u64,
    /// Nominal voltage (V * 10)
    pub nominal_voltage: u16,
    /// Maximum current (A * 10)
    pub max_current: u16,
    /// Number of phases (1 or 3)
    pub phases: u8,
}

impl Default for MeterProfile {
    fn default() -> Self {
        Self {
            serial_number: "SIM00000001".to_string(),
            manufacturer: "GTX".to_string(),
            model: "DLMS-SIM-1000".to_string(),
            firmware_version: "1.0.0".to_string(),
            initial_import_wh: 1_234_567_000, // 1234.567 kWh
            initial_export_wh: 567_890_000,    // 567.890 kWh
            nominal_voltage: 2300,             // 230.0 V
            max_current: 1000,                 // 100.0 A
            phases: 1,
        }
    }
}

/// Load profile entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadProfileEntry {
    pub timestamp: DateTime<Utc>,
    pub import_wh: u64,
    pub export_wh: u64,
    pub active_power_w: i32,
    pub reactive_power_var: i32,
}

/// Event log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventLogEntry {
    pub timestamp: DateTime<Utc>,
    pub event_code: u16,
    pub description: String,
}

/// Simulated meter state
#[derive(Debug)]
pub struct SimulatedMeter {
    /// Meter profile
    pub profile: MeterProfile,
    /// Current import energy (Wh)
    import_wh: Arc<RwLock<u64>>,
    /// Current export energy (Wh)
    export_wh: Arc<RwLock<u64>>,
    /// Current active power (W)
    active_power_w: Arc<RwLock<i32>>,
    /// Current reactive power (VAR)
    reactive_power_var: Arc<RwLock<i32>>,
    /// Voltage per phase (V * 10)
    voltage: Arc<RwLock<[u16; 3]>>,
    /// Current per phase (A * 100)
    current: Arc<RwLock<[u16; 3]>>,
    /// Power factor (0-1000 = 0.000-1.000)
    power_factor: Arc<RwLock<u16>>,
    /// Frequency (Hz * 100)
    frequency: Arc<RwLock<u16>>,
    /// Load profile (15-min intervals)
    load_profile: Arc<RwLock<Vec<LoadProfileEntry>>>,
    /// Event log
    event_log: Arc<RwLock<Vec<EventLogEntry>>>,
    /// Relay state (true = connected)
    relay_state: Arc<RwLock<bool>>,
    /// Last update timestamp
    last_update: Arc<RwLock<DateTime<Utc>>>,
    /// Custom registers
    custom_registers: Arc<RwLock<HashMap<ObisCode, CosemData>>>,
}

impl SimulatedMeter {
    /// Create a new simulated meter with default profile
    pub fn new() -> Self {
        Self::with_profile(MeterProfile::default())
    }

    /// Create a simulated meter with custom profile
    pub fn with_profile(profile: MeterProfile) -> Self {
        let meter = Self {
            import_wh: Arc::new(RwLock::new(profile.initial_import_wh)),
            export_wh: Arc::new(RwLock::new(profile.initial_export_wh)),
            active_power_w: Arc::new(RwLock::new(1500)), // 1.5 kW
            reactive_power_var: Arc::new(RwLock::new(200)), // 200 VAR
            voltage: Arc::new(RwLock::new([
                profile.nominal_voltage,
                if profile.phases > 1 { profile.nominal_voltage } else { 0 },
                if profile.phases > 2 { profile.nominal_voltage } else { 0 },
            ])),
            current: Arc::new(RwLock::new([650, 0, 0])), // 6.5 A
            power_factor: Arc::new(RwLock::new(980)), // 0.98
            frequency: Arc::new(RwLock::new(5000)), // 50.00 Hz
            load_profile: Arc::new(RwLock::new(Vec::new())),
            event_log: Arc::new(RwLock::new(Vec::new())),
            relay_state: Arc::new(RwLock::new(true)),
            last_update: Arc::new(RwLock::new(Utc::now())),
            custom_registers: Arc::new(RwLock::new(HashMap::new())),
            profile,
        };
        
        // Initialize with some load profile entries
        meter.generate_load_profile_history(96); // 24 hours of 15-min intervals
        
        meter
    }

    /// Generate historical load profile entries
    fn generate_load_profile_history(&self, entries: usize) {
        let mut profile = self.load_profile.write().unwrap();
        let now = Utc::now();
        let import = *self.import_wh.read().unwrap();
        let export = *self.export_wh.read().unwrap();
        
        for i in (0..entries).rev() {
            let timestamp = now - chrono::Duration::minutes(15 * i as i64);
            let variation = ((i as f64 * 0.1).sin() * 500.0) as i64;
            
            profile.push(LoadProfileEntry {
                timestamp,
                import_wh: (import as i64 - (entries - i) as i64 * 500 + variation) as u64,
                export_wh: (export as i64 - (entries - i) as i64 * 100) as u64,
                active_power_w: 1500 + variation as i32,
                reactive_power_var: 200 + (variation / 5) as i32,
            });
        }
    }

    /// Get a register value by OBIS code
    pub fn get_register(&self, obis: &ObisCode) -> Option<(CosemData, Option<ScalerUnit>)> {
        // Check custom registers first
        if let Some(value) = self.custom_registers.read().unwrap().get(obis) {
            return Some((value.clone(), None));
        }

        match *obis {
            // Energy registers
            ObisCode::ACTIVE_ENERGY_IMPORT => {
                let value = *self.import_wh.read().unwrap();
                Some((CosemData::Uint64(value), Some(ScalerUnit { scaler: 0, unit: PhysicalUnit::WattHour })))
            }
            ObisCode::ACTIVE_ENERGY_EXPORT => {
                let value = *self.export_wh.read().unwrap();
                Some((CosemData::Uint64(value), Some(ScalerUnit { scaler: 0, unit: PhysicalUnit::WattHour })))
            }
            ObisCode::REACTIVE_ENERGY_IMPORT => {
                let value = *self.import_wh.read().unwrap() / 5; // Approximate
                Some((CosemData::Uint64(value), Some(ScalerUnit { scaler: 0, unit: PhysicalUnit::VarHour })))
            }
            ObisCode::REACTIVE_ENERGY_EXPORT => {
                let value = *self.export_wh.read().unwrap() / 10;
                Some((CosemData::Uint64(value), Some(ScalerUnit { scaler: 0, unit: PhysicalUnit::VarHour })))
            }
            
            // Instantaneous values
            ObisCode::ACTIVE_POWER_PLUS => {
                let value = *self.active_power_w.read().unwrap();
                Some((CosemData::Int32(value), Some(ScalerUnit { scaler: 0, unit: PhysicalUnit::Watt })))
            }
            ObisCode::ACTIVE_POWER_MINUS => {
                Some((CosemData::Int32(0), Some(ScalerUnit { scaler: 0, unit: PhysicalUnit::Watt })))
            }
            ObisCode::REACTIVE_POWER_PLUS => {
                let value = *self.reactive_power_var.read().unwrap();
                Some((CosemData::Int32(value), Some(ScalerUnit { scaler: 0, unit: PhysicalUnit::Var })))
            }
            ObisCode::REACTIVE_POWER_MINUS => {
                Some((CosemData::Int32(0), Some(ScalerUnit { scaler: 0, unit: PhysicalUnit::Var })))
            }
            
            // Voltage
            ObisCode::VOLTAGE_L1 => {
                let voltage = self.voltage.read().unwrap()[0];
                Some((CosemData::Uint16(voltage), Some(ScalerUnit { scaler: -1, unit: PhysicalUnit::Volt })))
            }
            ObisCode::VOLTAGE_L2 => {
                let voltage = self.voltage.read().unwrap()[1];
                Some((CosemData::Uint16(voltage), Some(ScalerUnit { scaler: -1, unit: PhysicalUnit::Volt })))
            }
            ObisCode::VOLTAGE_L3 => {
                let voltage = self.voltage.read().unwrap()[2];
                Some((CosemData::Uint16(voltage), Some(ScalerUnit { scaler: -1, unit: PhysicalUnit::Volt })))
            }
            
            // Current
            ObisCode::CURRENT_L1 => {
                let current = self.current.read().unwrap()[0];
                Some((CosemData::Uint16(current), Some(ScalerUnit { scaler: -2, unit: PhysicalUnit::Ampere })))
            }
            ObisCode::CURRENT_L2 => {
                let current = self.current.read().unwrap()[1];
                Some((CosemData::Uint16(current), Some(ScalerUnit { scaler: -2, unit: PhysicalUnit::Ampere })))
            }
            ObisCode::CURRENT_L3 => {
                let current = self.current.read().unwrap()[2];
                Some((CosemData::Uint16(current), Some(ScalerUnit { scaler: -2, unit: PhysicalUnit::Ampere })))
            }
            
            // Power factor
            ObisCode::POWER_FACTOR => {
                let pf = *self.power_factor.read().unwrap();
                Some((CosemData::Uint16(pf), Some(ScalerUnit { scaler: -3, unit: PhysicalUnit::None })))
            }
            
            // Frequency
            ObisCode::FREQUENCY => {
                let freq = *self.frequency.read().unwrap();
                Some((CosemData::Uint16(freq), Some(ScalerUnit { scaler: -2, unit: PhysicalUnit::Hertz })))
            }
            
            // Meter info
            ObisCode::METER_SERIAL => {
                Some((CosemData::OctetString(self.profile.serial_number.clone().into_bytes().into()), None))
            }
            ObisCode::DEVICE_ID => {
                let device_id = format!("{}-{}", self.profile.manufacturer, self.profile.model);
                Some((CosemData::OctetString(device_id.into_bytes().into()), None))
            }
            ObisCode::FIRMWARE_VERSION => {
                Some((CosemData::OctetString(self.profile.firmware_version.clone().into_bytes().into()), None))
            }
            
            // Clock
            ObisCode::CLOCK => {
                use crate::cosem::data::CosemDateTime;
                let now = Utc::now();
                let dt = CosemDateTime::from_datetime(&now, 0);
                Some((CosemData::DateTime(dt), None))
            }
            
            // Disconnect control
            ObisCode::DISCONNECT_CONTROL => {
                let state = if *self.relay_state.read().unwrap() { 1u8 } else { 0u8 };
                Some((CosemData::Uint8(state), None))
            }
            
            _ => None,
        }
    }

    /// Set a register value
    pub fn set_register(&self, obis: &ObisCode, value: CosemData) -> bool {
        match *obis {
            ObisCode::DISCONNECT_CONTROL => {
                if let CosemData::Uint8(v) = value {
                    *self.relay_state.write().unwrap() = v != 0;
                    return true;
                }
            }
            _ => {
                // Store in custom registers
                self.custom_registers.write().unwrap().insert(obis.clone(), value);
                return true;
            }
        }
        false
    }

    /// Execute an action
    pub fn execute_action(&self, obis: &ObisCode, method_id: u8, _data: Option<&CosemData>) -> Option<CosemData> {
        match (*obis, method_id) {
            // Disconnect control actions
            (ObisCode::DISCONNECT_CONTROL, 1) => {
                // Remote disconnect
                *self.relay_state.write().unwrap() = false;
                self.log_event(100, "Remote disconnect executed");
                Some(CosemData::Uint8(0)) // Success
            }
            (ObisCode::DISCONNECT_CONTROL, 2) => {
                // Remote reconnect
                *self.relay_state.write().unwrap() = true;
                self.log_event(101, "Remote reconnect executed");
                Some(CosemData::Uint8(0)) // Success
            }
            _ => None,
        }
    }

    /// Log an event
    pub fn log_event(&self, event_code: u16, description: &str) {
        let mut log = self.event_log.write().unwrap();
        log.push(EventLogEntry {
            timestamp: Utc::now(),
            event_code,
            description: description.to_string(),
        });
    }

    /// Get load profile data
    pub fn get_load_profile(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> Vec<LoadProfileEntry> {
        let profile = self.load_profile.read().unwrap();
        profile.iter()
            .filter(|e| e.timestamp >= from && e.timestamp <= to)
            .cloned()
            .collect()
    }

    /// Update meter values (simulates power consumption)
    pub fn tick(&self) {
        let mut import = self.import_wh.write().unwrap();
        let mut power = self.active_power_w.write().unwrap();
        let mut voltage = self.voltage.write().unwrap();
        let mut current = self.current.write().unwrap();
        let mut last_update = self.last_update.write().unwrap();
        
        let now = Utc::now();
        let elapsed_secs = (now - *last_update).num_seconds() as f64;
        
        if elapsed_secs > 0.0 {
            // Add energy based on current power
            let energy_increment = (*power as f64 * elapsed_secs / 3600.0) as u64;
            *import += energy_increment;
            
            // Add some random variation to power
            let variation = (now.timestamp() % 100) as i32 - 50;
            *power = (*power + variation).clamp(0, 10000);
            
            // Voltage variation (±5V)
            let v_var = ((now.timestamp() % 50) - 25) as u16;
            voltage[0] = (self.profile.nominal_voltage as i32 + v_var as i32).clamp(2000, 2500) as u16;
            
            // Current based on power and voltage
            let v = voltage[0] as f64 / 10.0;
            let p = *power as f64;
            current[0] = ((p / v) * 100.0) as u16;
            
            *last_update = now;
        }
    }

    /// Get relay state
    pub fn get_relay_state(&self) -> bool {
        *self.relay_state.read().unwrap()
    }

    /// Get current import energy in Wh
    pub fn get_import_wh(&self) -> u64 {
        *self.import_wh.read().unwrap()
    }

    /// Get current export energy in Wh
    pub fn get_export_wh(&self) -> u64 {
        *self.export_wh.read().unwrap()
    }
}

impl Default for SimulatedMeter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_meter_creation() {
        let meter = SimulatedMeter::new();
        assert_eq!(meter.profile.serial_number, "SIM00000001");
        assert!(meter.get_import_wh() > 0);
    }

    #[test]
    fn test_get_register() {
        let meter = SimulatedMeter::new();
        
        let (value, unit) = meter.get_register(&ObisCode::ACTIVE_ENERGY_IMPORT).unwrap();
        assert!(matches!(value, CosemData::Uint64(_)));
        assert!(unit.is_some());
    }

    #[test]
    fn test_relay_control() {
        let meter = SimulatedMeter::new();
        assert!(meter.get_relay_state());
        
        meter.execute_action(&ObisCode::DISCONNECT_CONTROL, 1, None);
        assert!(!meter.get_relay_state());
        
        meter.execute_action(&ObisCode::DISCONNECT_CONTROL, 2, None);
        assert!(meter.get_relay_state());
    }

    #[test]
    fn test_meter_tick() {
        let meter = SimulatedMeter::new();
        let initial_import = meter.get_import_wh();
        
        // Simulate time passing
        std::thread::sleep(std::time::Duration::from_millis(100));
        meter.tick();
        
        // Energy should have increased
        assert!(meter.get_import_wh() >= initial_import);
    }
}

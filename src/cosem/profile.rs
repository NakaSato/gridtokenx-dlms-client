//! Profile Generic Reading
//!
//! Implements reading of COSEM profile generic objects (load profiles, event logs).

use chrono::{DateTime, Utc};
use bytes::{Bytes, BytesMut, BufMut};
use serde::{Deserialize, Serialize};

use crate::error::{DlmsError, Result};
use crate::cosem::obis::ObisCode;
use crate::cosem::data::{CosemData, CosemDateTime};

/// Profile generic object
#[derive(Debug, Clone)]
pub struct ProfileGeneric {
    /// OBIS code of the profile
    pub obis: ObisCode,
    /// Capture objects (columns)
    pub capture_objects: Vec<CaptureObject>,
    /// Capture period in seconds (0 = event-driven)
    pub capture_period: u32,
    /// Sort method
    pub sort_method: SortMethod,
    /// Profile entries (buffer)
    pub entries: Vec<ProfileEntry>,
    /// Maximum number of entries
    pub max_entries: u32,
    /// Number of entries used
    pub entries_in_use: u32,
}

/// Capture object definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureObject {
    /// Class ID
    pub class_id: u16,
    /// OBIS code
    pub obis: ObisCode,
    /// Attribute index
    pub attribute_index: i8,
    /// Data index (0 for whole attribute)
    pub data_index: u16,
}

/// Sort method for profile entries
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortMethod {
    FifoFixed = 1,
    FifoSliding = 2,
    LifoFixed = 3,
    LifoSliding = 4,
    Largest = 5,
    Smallest = 6,
    Nearest = 7,
}

impl Default for SortMethod {
    fn default() -> Self {
        Self::FifoSliding
    }
}

impl TryFrom<u8> for SortMethod {
    type Error = DlmsError;
    
    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::FifoFixed),
            2 => Ok(Self::FifoSliding),
            3 => Ok(Self::LifoFixed),
            4 => Ok(Self::LifoSliding),
            5 => Ok(Self::Largest),
            6 => Ok(Self::Smallest),
            7 => Ok(Self::Nearest),
            _ => Err(DlmsError::ParseError(format!("Invalid sort method: {}", value))),
        }
    }
}

/// Profile entry (row of data)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileEntry {
    /// Values for each capture object
    pub values: Vec<CosemData>,
}

impl ProfileEntry {
    /// Create new profile entry
    pub fn new(values: Vec<CosemData>) -> Self {
        Self { values }
    }
    
    /// Get value by column index
    pub fn get(&self, index: usize) -> Option<&CosemData> {
        self.values.get(index)
    }
    
    /// Get timestamp from first column (if it's a DateTime)
    pub fn timestamp(&self) -> Option<DateTime<Utc>> {
        self.values.first().and_then(|v| {
            if let CosemData::DateTime(dt) = v {
                dt.to_datetime_utc()
            } else {
                None
            }
        })
    }
}

/// Selective access parameters for profile reading
#[derive(Debug, Clone)]
pub struct SelectiveAccess {
    /// Access selector type
    pub selector: AccessSelector,
    /// Parameters based on selector type
    pub parameters: SelectiveAccessParams,
}

/// Access selector type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessSelector {
    /// Read by range (time or entry)
    ByRange = 1,
    /// Read specific entries
    ByEntry = 2,
}

/// Selective access parameters
#[derive(Debug, Clone)]
pub enum SelectiveAccessParams {
    /// Range descriptor for time-based access
    Range {
        /// Start time
        from: DateTime<Utc>,
        /// End time
        to: DateTime<Utc>,
        /// Selected columns (empty = all)
        selected_columns: Vec<CaptureObject>,
    },
    /// Entry descriptor for index-based access
    Entry {
        /// Starting entry (1-based)
        from_entry: u32,
        /// Ending entry (0 = to latest)
        to_entry: u32,
        /// Starting column (1-based)
        from_column: u16,
        /// Ending column (0 = to last)
        to_column: u16,
    },
}

impl SelectiveAccess {
    /// Create time-range selective access
    pub fn by_time_range(from: DateTime<Utc>, to: DateTime<Utc>) -> Self {
        Self {
            selector: AccessSelector::ByRange,
            parameters: SelectiveAccessParams::Range {
                from,
                to,
                selected_columns: Vec::new(),
            },
        }
    }
    
    /// Create entry-range selective access
    pub fn by_entry_range(from_entry: u32, to_entry: u32) -> Self {
        Self {
            selector: AccessSelector::ByEntry,
            parameters: SelectiveAccessParams::Entry {
                from_entry,
                to_entry,
                from_column: 1,
                to_column: 0,
            },
        }
    }
    
    /// Get last N entries
    pub fn last_entries(count: u32) -> Self {
        Self::by_entry_range(1, count)
    }
    
    /// Encode to A-XDR format
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(64);
        
        buf.put_u8(self.selector as u8);
        
        match &self.parameters {
            SelectiveAccessParams::Range { from, to, selected_columns } => {
                // Structure with 4 elements: restricting_object, from, to, selected_values
                buf.put_u8(0x02); // Structure tag
                buf.put_u8(0x04); // 4 elements
                
                // Restricting object (clock object)
                buf.put_u8(0x02); // Structure
                buf.put_u8(0x04); // 4 elements
                buf.put_u8(0x12); // Uint16 - class_id
                buf.put_u16(8);   // Clock class
                buf.put_u8(0x09); // Octet string
                buf.put_u8(0x06); // 6 bytes
                buf.extend_from_slice(&ObisCode::CLOCK.to_bytes());
                buf.put_u8(0x0F); // Int8 - attribute
                buf.put_i8(2);    // value attribute
                buf.put_u8(0x12); // Uint16 - data_index
                buf.put_u16(0);
                
                // From time
                let from_dt = CosemDateTime::from_datetime(from, 0);
                buf.put_u8(0x09); // Octet string
                buf.put_u8(0x0C); // 12 bytes
                buf.extend_from_slice(&from_dt.encode());
                
                // To time
                let to_dt = CosemDateTime::from_datetime(to, 0);
                buf.put_u8(0x09); // Octet string
                buf.put_u8(0x0C); // 12 bytes
                buf.extend_from_slice(&to_dt.encode());
                
                // Selected columns (array)
                buf.put_u8(0x01); // Array tag
                buf.put_u8(selected_columns.len() as u8);
                for col in selected_columns {
                    buf.put_u8(0x02); // Structure
                    buf.put_u8(0x04); // 4 elements
                    buf.put_u8(0x12); // Uint16
                    buf.put_u16(col.class_id);
                    buf.put_u8(0x09); // Octet string
                    buf.put_u8(0x06);
                    buf.extend_from_slice(&col.obis.to_bytes());
                    buf.put_u8(0x0F); // Int8
                    buf.put_i8(col.attribute_index);
                    buf.put_u8(0x12); // Uint16
                    buf.put_u16(col.data_index);
                }
            }
            SelectiveAccessParams::Entry { from_entry, to_entry, from_column, to_column } => {
                // Structure with 4 elements: from_entry, to_entry, from_column, to_column
                buf.put_u8(0x02); // Structure tag
                buf.put_u8(0x04); // 4 elements
                buf.put_u8(0x06); // Uint32 - from_entry
                buf.put_u32(*from_entry);
                buf.put_u8(0x06); // Uint32 - to_entry
                buf.put_u32(*to_entry);
                buf.put_u8(0x12); // Uint16 - from_column
                buf.put_u16(*from_column);
                buf.put_u8(0x12); // Uint16 - to_column
                buf.put_u16(*to_column);
            }
        }
        
        buf.freeze()
    }
}

/// Common profile OBIS codes
pub mod profile_obis {
    use super::ObisCode;
    
    /// Load profile 1 (typically 15-minute intervals)
    pub const LOAD_PROFILE_1: ObisCode = ObisCode::new(1, 0, 99, 1, 0, 255);
    /// Load profile 2
    pub const LOAD_PROFILE_2: ObisCode = ObisCode::new(1, 0, 99, 2, 0, 255);
    /// Daily profile
    pub const DAILY_PROFILE: ObisCode = ObisCode::new(1, 0, 98, 1, 0, 255);
    /// Monthly profile  
    pub const MONTHLY_PROFILE: ObisCode = ObisCode::new(1, 0, 98, 2, 0, 255);
    /// Standard event log
    pub const EVENT_LOG: ObisCode = ObisCode::new(1, 0, 99, 98, 0, 255);
    /// Fraud detection log
    pub const FRAUD_LOG: ObisCode = ObisCode::new(1, 0, 99, 98, 1, 255);
    /// Power quality log
    pub const POWER_QUALITY_LOG: ObisCode = ObisCode::new(1, 0, 99, 98, 2, 255);
    /// Disconnect log
    pub const DISCONNECT_LOG: ObisCode = ObisCode::new(1, 0, 99, 98, 3, 255);
}

/// Load profile entry (parsed from generic profile)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadProfileEntry {
    /// Timestamp
    pub timestamp: DateTime<Utc>,
    /// Status flags
    pub status: u8,
    /// Active energy import (Wh)
    pub active_import_wh: Option<i64>,
    /// Active energy export (Wh)
    pub active_export_wh: Option<i64>,
    /// Reactive energy import (VARh)
    pub reactive_import_varh: Option<i64>,
    /// Reactive energy export (VARh)
    pub reactive_export_varh: Option<i64>,
    /// Average active power (W)
    pub avg_active_power_w: Option<i32>,
    /// Maximum demand (W)
    pub max_demand_w: Option<i32>,
}

/// Event log entry (parsed from generic profile)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventLogEntry {
    /// Timestamp
    pub timestamp: DateTime<Utc>,
    /// Event code
    pub event_code: u16,
    /// Event description
    pub description: String,
}

impl EventLogEntry {
    /// Get event description from standard event codes
    pub fn describe_event(code: u16) -> String {
        match code {
            0 => "Power up".to_string(),
            1 => "Power down".to_string(),
            2 => "Time changed (old time)".to_string(),
            3 => "Time changed (new time)".to_string(),
            4 => "Daylight saving time enabled".to_string(),
            5 => "Daylight saving time disabled".to_string(),
            6 => "Clock invalid".to_string(),
            7 => "Clock adjusted".to_string(),
            10 => "Battery low".to_string(),
            11 => "Battery replace".to_string(),
            12 => "Memory fault".to_string(),
            13 => "Program memory error".to_string(),
            14 => "RAM error".to_string(),
            15 => "NV memory error".to_string(),
            16 => "Watchdog reset".to_string(),
            17 => "Hardware error".to_string(),
            20 => "Voltage sag L1".to_string(),
            21 => "Voltage sag L2".to_string(),
            22 => "Voltage sag L3".to_string(),
            23 => "Voltage swell L1".to_string(),
            24 => "Voltage swell L2".to_string(),
            25 => "Voltage swell L3".to_string(),
            26 => "Voltage missing L1".to_string(),
            27 => "Voltage missing L2".to_string(),
            28 => "Voltage missing L3".to_string(),
            30 => "Phase sequence error".to_string(),
            40 => "Cover opened".to_string(),
            41 => "Cover closed".to_string(),
            42 => "Terminal cover opened".to_string(),
            43 => "Terminal cover closed".to_string(),
            44 => "Magnetic influence detected".to_string(),
            45 => "Magnetic influence ended".to_string(),
            50 => "Current reversal".to_string(),
            51 => "Current without voltage".to_string(),
            52 => "Neutral current high".to_string(),
            60 => "Remote disconnect".to_string(),
            61 => "Remote reconnect".to_string(),
            62 => "Local disconnect".to_string(),
            63 => "Local reconnect".to_string(),
            64 => "Limiter threshold exceeded".to_string(),
            65 => "Limiter threshold recovered".to_string(),
            70 => "Firmware updated".to_string(),
            80 => "Communication error".to_string(),
            81 => "Association attempt failed".to_string(),
            90 => "Tariff activated".to_string(),
            91 => "Passive tariff updated".to_string(),
            100 => "Demand reset".to_string(),
            101 => "Billing period reset".to_string(),
            110 => "Prepayment: credit added".to_string(),
            111 => "Prepayment: credit low".to_string(),
            112 => "Prepayment: credit exhausted".to_string(),
            _ => format!("Unknown event ({})", code),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_selective_access_by_entry() {
        let access = SelectiveAccess::last_entries(10);
        let encoded = access.encode();
        
        assert_eq!(encoded[0], 2); // ByEntry selector
        assert_eq!(encoded[1], 0x02); // Structure tag
    }

    #[test]
    fn test_event_description() {
        assert_eq!(EventLogEntry::describe_event(0), "Power up");
        assert_eq!(EventLogEntry::describe_event(60), "Remote disconnect");
    }

    #[test]
    fn test_sort_method() {
        let method = SortMethod::try_from(2).unwrap();
        assert_eq!(method, SortMethod::FifoSliding);
    }
}

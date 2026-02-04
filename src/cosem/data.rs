//! COSEM Data Types (A-XDR Encoding)
//!
//! Implements parsing and encoding of COSEM data types according to
//! IEC 62056-53 (A-XDR encoding rules).

use bytes::{BufMut, Bytes, BytesMut};
use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, NaiveTime, Timelike, Utc};
use serde::{Deserialize, Serialize};
use crate::error::{DlmsError, Result};
use crate::protocol::constants::data_type;

/// COSEM Data Value
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum CosemData {
    /// Null/empty value
    Null,
    /// Boolean
    Boolean(bool),
    /// Signed 8-bit integer
    Int8(i8),
    /// Signed 16-bit integer
    Int16(i16),
    /// Signed 32-bit integer
    Int32(i32),
    /// Signed 64-bit integer
    Int64(i64),
    /// Unsigned 8-bit integer
    Uint8(u8),
    /// Unsigned 16-bit integer
    Uint16(u16),
    /// Unsigned 32-bit integer
    Uint32(u32),
    /// Unsigned 64-bit integer
    Uint64(u64),
    /// 32-bit floating point
    Float32(f32),
    /// 64-bit floating point
    Float64(f64),
    /// Octet string (raw bytes)
    OctetString(Vec<u8>),
    /// Visible string (ASCII)
    VisibleString(String),
    /// UTF-8 string
    Utf8String(String),
    /// Bit string
    BitString(Vec<u8>),
    /// Enumeration
    Enum(u8),
    /// Array of values
    Array(Vec<CosemData>),
    /// Structure (heterogeneous tuple)
    Structure(Vec<CosemData>),
    /// Date-time
    DateTime(CosemDateTime),
    /// Date only
    Date(CosemDate),
    /// Time only
    Time(CosemTime),
    /// BCD encoded value
    Bcd(i8),
}

impl CosemData {
    /// Parse COSEM data from bytes
    pub fn parse(data: &[u8]) -> Result<(Self, usize)> {
        if data.is_empty() {
            return Err(DlmsError::InvalidDataFormat("Empty data".to_string()));
        }
        
        let tag = data[0];
        let mut pos = 1;
        
        match tag {
            data_type::NULL_DATA => Ok((CosemData::Null, pos)),
            
            data_type::BOOLEAN => {
                if data.len() < 2 {
                    return Err(DlmsError::InvalidDataFormat("Boolean truncated".to_string()));
                }
                Ok((CosemData::Boolean(data[pos] != 0), pos + 1))
            }
            
            data_type::INT8 => {
                if data.len() < 2 {
                    return Err(DlmsError::InvalidDataFormat("Int8 truncated".to_string()));
                }
                Ok((CosemData::Int8(data[pos] as i8), pos + 1))
            }
            
            data_type::INT16 => {
                if data.len() < 3 {
                    return Err(DlmsError::InvalidDataFormat("Int16 truncated".to_string()));
                }
                let val = i16::from_be_bytes([data[pos], data[pos + 1]]);
                Ok((CosemData::Int16(val), pos + 2))
            }
            
            data_type::INT32 => {
                if data.len() < 5 {
                    return Err(DlmsError::InvalidDataFormat("Int32 truncated".to_string()));
                }
                let val = i32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                Ok((CosemData::Int32(val), pos + 4))
            }
            
            data_type::INT64 => {
                if data.len() < 9 {
                    return Err(DlmsError::InvalidDataFormat("Int64 truncated".to_string()));
                }
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&data[pos..pos + 8]);
                Ok((CosemData::Int64(i64::from_be_bytes(bytes)), pos + 8))
            }
            
            data_type::UINT8 => {
                if data.len() < 2 {
                    return Err(DlmsError::InvalidDataFormat("Uint8 truncated".to_string()));
                }
                Ok((CosemData::Uint8(data[pos]), pos + 1))
            }
            
            data_type::UINT16 => {
                if data.len() < 3 {
                    return Err(DlmsError::InvalidDataFormat("Uint16 truncated".to_string()));
                }
                let val = u16::from_be_bytes([data[pos], data[pos + 1]]);
                Ok((CosemData::Uint16(val), pos + 2))
            }
            
            data_type::UINT32 => {
                if data.len() < 5 {
                    return Err(DlmsError::InvalidDataFormat("Uint32 truncated".to_string()));
                }
                let val = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                Ok((CosemData::Uint32(val), pos + 4))
            }
            
            data_type::UINT64 => {
                if data.len() < 9 {
                    return Err(DlmsError::InvalidDataFormat("Uint64 truncated".to_string()));
                }
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&data[pos..pos + 8]);
                Ok((CosemData::Uint64(u64::from_be_bytes(bytes)), pos + 8))
            }
            
            data_type::FLOAT32 => {
                if data.len() < 5 {
                    return Err(DlmsError::InvalidDataFormat("Float32 truncated".to_string()));
                }
                let mut bytes = [0u8; 4];
                bytes.copy_from_slice(&data[pos..pos + 4]);
                Ok((CosemData::Float32(f32::from_be_bytes(bytes)), pos + 4))
            }
            
            data_type::FLOAT64 => {
                if data.len() < 9 {
                    return Err(DlmsError::InvalidDataFormat("Float64 truncated".to_string()));
                }
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&data[pos..pos + 8]);
                Ok((CosemData::Float64(f64::from_be_bytes(bytes)), pos + 8))
            }
            
            data_type::OCTET_STRING => {
                let (len, len_bytes) = parse_length(&data[pos..])?;
                pos += len_bytes;
                if data.len() < pos + len {
                    return Err(DlmsError::InvalidDataFormat("Octet string truncated".to_string()));
                }
                Ok((CosemData::OctetString(data[pos..pos + len].to_vec()), pos + len))
            }
            
            data_type::VISIBLE_STRING => {
                let (len, len_bytes) = parse_length(&data[pos..])?;
                pos += len_bytes;
                if data.len() < pos + len {
                    return Err(DlmsError::InvalidDataFormat("Visible string truncated".to_string()));
                }
                let s = String::from_utf8_lossy(&data[pos..pos + len]).to_string();
                Ok((CosemData::VisibleString(s), pos + len))
            }
            
            data_type::UTF8_STRING => {
                let (len, len_bytes) = parse_length(&data[pos..])?;
                pos += len_bytes;
                if data.len() < pos + len {
                    return Err(DlmsError::InvalidDataFormat("UTF8 string truncated".to_string()));
                }
                let s = String::from_utf8_lossy(&data[pos..pos + len]).to_string();
                Ok((CosemData::Utf8String(s), pos + len))
            }
            
            data_type::BIT_STRING => {
                let (len, len_bytes) = parse_length(&data[pos..])?;
                pos += len_bytes;
                let byte_len = (len + 7) / 8;
                if data.len() < pos + byte_len {
                    return Err(DlmsError::InvalidDataFormat("Bit string truncated".to_string()));
                }
                Ok((CosemData::BitString(data[pos..pos + byte_len].to_vec()), pos + byte_len))
            }
            
            data_type::ENUM => {
                if data.len() < 2 {
                    return Err(DlmsError::InvalidDataFormat("Enum truncated".to_string()));
                }
                Ok((CosemData::Enum(data[pos]), pos + 1))
            }
            
            data_type::ARRAY => {
                let (count, len_bytes) = parse_length(&data[pos..])?;
                pos += len_bytes;
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let (item, consumed) = CosemData::parse(&data[pos..])?;
                    pos += consumed;
                    items.push(item);
                }
                Ok((CosemData::Array(items), pos))
            }
            
            data_type::STRUCTURE => {
                let (count, len_bytes) = parse_length(&data[pos..])?;
                pos += len_bytes;
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let (item, consumed) = CosemData::parse(&data[pos..])?;
                    pos += consumed;
                    items.push(item);
                }
                Ok((CosemData::Structure(items), pos))
            }
            
            data_type::DATE_TIME => {
                if data.len() < pos + 12 {
                    return Err(DlmsError::InvalidDataFormat("DateTime truncated".to_string()));
                }
                let dt = CosemDateTime::parse(&data[pos..pos + 12])?;
                Ok((CosemData::DateTime(dt), pos + 12))
            }
            
            data_type::DATE => {
                if data.len() < pos + 5 {
                    return Err(DlmsError::InvalidDataFormat("Date truncated".to_string()));
                }
                let d = CosemDate::parse(&data[pos..pos + 5])?;
                Ok((CosemData::Date(d), pos + 5))
            }
            
            data_type::TIME => {
                if data.len() < pos + 4 {
                    return Err(DlmsError::InvalidDataFormat("Time truncated".to_string()));
                }
                let t = CosemTime::parse(&data[pos..pos + 4])?;
                Ok((CosemData::Time(t), pos + 4))
            }
            
            data_type::BCD => {
                if data.len() < 2 {
                    return Err(DlmsError::InvalidDataFormat("BCD truncated".to_string()));
                }
                Ok((CosemData::Bcd(data[pos] as i8), pos + 1))
            }
            
            _ => Err(DlmsError::InvalidDataFormat(format!("Unknown data type: 0x{:02X}", tag))),
        }
    }
    
    /// Encode COSEM data to bytes
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(64);
        self.encode_into(&mut buf);
        buf.freeze()
    }
    
    /// Encode into a buffer
    fn encode_into(&self, buf: &mut BytesMut) {
        match self {
            CosemData::Null => {
                buf.put_u8(data_type::NULL_DATA);
            }
            CosemData::Boolean(v) => {
                buf.put_u8(data_type::BOOLEAN);
                buf.put_u8(if *v { 1 } else { 0 });
            }
            CosemData::Int8(v) => {
                buf.put_u8(data_type::INT8);
                buf.put_i8(*v);
            }
            CosemData::Int16(v) => {
                buf.put_u8(data_type::INT16);
                buf.put_i16(*v);
            }
            CosemData::Int32(v) => {
                buf.put_u8(data_type::INT32);
                buf.put_i32(*v);
            }
            CosemData::Int64(v) => {
                buf.put_u8(data_type::INT64);
                buf.put_i64(*v);
            }
            CosemData::Uint8(v) => {
                buf.put_u8(data_type::UINT8);
                buf.put_u8(*v);
            }
            CosemData::Uint16(v) => {
                buf.put_u8(data_type::UINT16);
                buf.put_u16(*v);
            }
            CosemData::Uint32(v) => {
                buf.put_u8(data_type::UINT32);
                buf.put_u32(*v);
            }
            CosemData::Uint64(v) => {
                buf.put_u8(data_type::UINT64);
                buf.put_u64(*v);
            }
            CosemData::Float32(v) => {
                buf.put_u8(data_type::FLOAT32);
                buf.put_f32(*v);
            }
            CosemData::Float64(v) => {
                buf.put_u8(data_type::FLOAT64);
                buf.put_f64(*v);
            }
            CosemData::OctetString(v) => {
                buf.put_u8(data_type::OCTET_STRING);
                encode_length(buf, v.len());
                buf.extend_from_slice(v);
            }
            CosemData::VisibleString(v) => {
                buf.put_u8(data_type::VISIBLE_STRING);
                encode_length(buf, v.len());
                buf.extend_from_slice(v.as_bytes());
            }
            CosemData::Utf8String(v) => {
                buf.put_u8(data_type::UTF8_STRING);
                encode_length(buf, v.len());
                buf.extend_from_slice(v.as_bytes());
            }
            CosemData::BitString(v) => {
                buf.put_u8(data_type::BIT_STRING);
                encode_length(buf, v.len() * 8);
                buf.extend_from_slice(v);
            }
            CosemData::Enum(v) => {
                buf.put_u8(data_type::ENUM);
                buf.put_u8(*v);
            }
            CosemData::Array(items) => {
                buf.put_u8(data_type::ARRAY);
                encode_length(buf, items.len());
                for item in items {
                    item.encode_into(buf);
                }
            }
            CosemData::Structure(items) => {
                buf.put_u8(data_type::STRUCTURE);
                encode_length(buf, items.len());
                for item in items {
                    item.encode_into(buf);
                }
            }
            CosemData::DateTime(dt) => {
                buf.put_u8(data_type::DATE_TIME);
                buf.extend_from_slice(&dt.encode());
            }
            CosemData::Date(d) => {
                buf.put_u8(data_type::DATE);
                buf.extend_from_slice(&d.encode());
            }
            CosemData::Time(t) => {
                buf.put_u8(data_type::TIME);
                buf.extend_from_slice(&t.encode());
            }
            CosemData::Bcd(v) => {
                buf.put_u8(data_type::BCD);
                buf.put_i8(*v);
            }
        }
    }
    
    /// Try to get as u32
    pub fn as_u32(&self) -> Option<u32> {
        match self {
            CosemData::Uint8(v) => Some(*v as u32),
            CosemData::Uint16(v) => Some(*v as u32),
            CosemData::Uint32(v) => Some(*v),
            CosemData::Int8(v) if *v >= 0 => Some(*v as u32),
            CosemData::Int16(v) if *v >= 0 => Some(*v as u32),
            CosemData::Int32(v) if *v >= 0 => Some(*v as u32),
            _ => None,
        }
    }
    
    /// Try to get as i64
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            CosemData::Int8(v) => Some(*v as i64),
            CosemData::Int16(v) => Some(*v as i64),
            CosemData::Int32(v) => Some(*v as i64),
            CosemData::Int64(v) => Some(*v),
            CosemData::Uint8(v) => Some(*v as i64),
            CosemData::Uint16(v) => Some(*v as i64),
            CosemData::Uint32(v) => Some(*v as i64),
            CosemData::Uint64(v) => i64::try_from(*v).ok(),
            _ => None,
        }
    }
    
    /// Try to get as f64
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            CosemData::Float32(v) => Some(*v as f64),
            CosemData::Float64(v) => Some(*v),
            other => other.as_i64().map(|v| v as f64),
        }
    }
    
    /// Try to get as string
    pub fn as_string(&self) -> Option<String> {
        match self {
            CosemData::VisibleString(s) => Some(s.clone()),
            CosemData::Utf8String(s) => Some(s.clone()),
            CosemData::OctetString(v) => String::from_utf8(v.clone()).ok(),
            _ => None,
        }
    }
    
    /// Try to get as bytes
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CosemData::OctetString(v) => Some(v),
            _ => None,
        }
    }
}

/// COSEM Date-Time (12 bytes)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosemDateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub day_of_week: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub hundredths: u8,
    pub deviation: i16,  // Minutes from UTC
    pub clock_status: u8,
}

impl CosemDateTime {
    /// Parse from 12 bytes
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 12 {
            return Err(DlmsError::InvalidDataFormat("DateTime too short".to_string()));
        }
        
        Ok(Self {
            year: u16::from_be_bytes([data[0], data[1]]),
            month: data[2],
            day: data[3],
            day_of_week: data[4],
            hour: data[5],
            minute: data[6],
            second: data[7],
            hundredths: data[8],
            deviation: i16::from_be_bytes([data[9], data[10]]),
            clock_status: data[11],
        })
    }
    
    /// Encode to 12 bytes
    pub fn encode(&self) -> [u8; 12] {
        let year_bytes = self.year.to_be_bytes();
        let dev_bytes = self.deviation.to_be_bytes();
        
        [
            year_bytes[0], year_bytes[1],
            self.month,
            self.day,
            self.day_of_week,
            self.hour,
            self.minute,
            self.second,
            self.hundredths,
            dev_bytes[0], dev_bytes[1],
            self.clock_status,
        ]
    }
    
    /// Convert to chrono DateTime (UTC)
    pub fn to_datetime_utc(&self) -> Option<DateTime<Utc>> {
        if self.year == 0xFFFF || self.month == 0xFF || self.day == 0xFF {
            return None;
        }
        
        let naive = NaiveDateTime::new(
            NaiveDate::from_ymd_opt(self.year as i32, self.month as u32, self.day as u32)?,
            NaiveTime::from_hms_milli_opt(
                self.hour as u32,
                self.minute as u32,
                self.second as u32,
                self.hundredths as u32 * 10,
            )?,
        );
        
        // Apply deviation
        let adjusted = if self.deviation != -32768 {
            naive - chrono::Duration::minutes(self.deviation as i64)
        } else {
            naive
        };
        
        Some(DateTime::from_naive_utc_and_offset(adjusted, Utc))
    }
    
    /// Create from chrono DateTime
    pub fn from_datetime<Tz: chrono::TimeZone>(dt: &DateTime<Tz>, deviation_minutes: i16) -> Self {
        let utc = dt.naive_utc() + chrono::Duration::minutes(deviation_minutes as i64);
        
        Self {
            year: utc.date().year() as u16,
            month: utc.date().month() as u8,
            day: utc.date().day() as u8,
            day_of_week: utc.date().weekday().num_days_from_monday() as u8 + 1,
            hour: utc.time().hour() as u8,
            minute: utc.time().minute() as u8,
            second: utc.time().second() as u8,
            hundredths: (utc.time().nanosecond() / 10_000_000) as u8,
            deviation: deviation_minutes,
            clock_status: 0,
        }
    }
}

/// COSEM Date (5 bytes)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosemDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub day_of_week: u8,
}

impl CosemDate {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 5 {
            return Err(DlmsError::InvalidDataFormat("Date too short".to_string()));
        }
        
        Ok(Self {
            year: u16::from_be_bytes([data[0], data[1]]),
            month: data[2],
            day: data[3],
            day_of_week: data[4],
        })
    }
    
    pub fn encode(&self) -> [u8; 5] {
        let year_bytes = self.year.to_be_bytes();
        [year_bytes[0], year_bytes[1], self.month, self.day, self.day_of_week]
    }
}

/// COSEM Time (4 bytes)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosemTime {
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub hundredths: u8,
}

impl CosemTime {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 4 {
            return Err(DlmsError::InvalidDataFormat("Time too short".to_string()));
        }
        
        Ok(Self {
            hour: data[0],
            minute: data[1],
            second: data[2],
            hundredths: data[3],
        })
    }
    
    pub fn encode(&self) -> [u8; 4] {
        [self.hour, self.minute, self.second, self.hundredths]
    }
}

/// Parse A-XDR length encoding
fn parse_length(data: &[u8]) -> Result<(usize, usize)> {
    if data.is_empty() {
        return Err(DlmsError::InvalidDataFormat("Missing length".to_string()));
    }
    
    if data[0] < 128 {
        Ok((data[0] as usize, 1))
    } else if data[0] == 0x81 {
        if data.len() < 2 {
            return Err(DlmsError::InvalidDataFormat("Length truncated".to_string()));
        }
        Ok((data[1] as usize, 2))
    } else if data[0] == 0x82 {
        if data.len() < 3 {
            return Err(DlmsError::InvalidDataFormat("Length truncated".to_string()));
        }
        Ok((((data[1] as usize) << 8) | (data[2] as usize), 3))
    } else {
        Err(DlmsError::InvalidDataFormat(format!("Invalid length byte: 0x{:02X}", data[0])))
    }
}

/// Encode length in A-XDR format
fn encode_length(buf: &mut BytesMut, len: usize) {
    if len < 128 {
        buf.put_u8(len as u8);
    } else if len < 256 {
        buf.put_u8(0x81);
        buf.put_u8(len as u8);
    } else {
        buf.put_u8(0x82);
        buf.put_u16(len as u16);
    }
}

/// Scaler/Unit structure for register values
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScalerUnit {
    /// Scaler (power of 10)
    pub scaler: i8,
    /// Physical unit
    pub unit: PhysicalUnit,
}

impl ScalerUnit {
    /// Parse from structure data
    pub fn parse(data: &CosemData) -> Option<Self> {
        if let CosemData::Structure(items) = data {
            if items.len() >= 2 {
                let scaler = match &items[0] {
                    CosemData::Int8(v) => *v,
                    _ => return None,
                };
                let unit = match &items[1] {
                    CosemData::Enum(v) => PhysicalUnit::from(*v),
                    _ => return None,
                };
                return Some(Self { scaler, unit });
            }
        }
        None
    }
    
    /// Apply scaler to a value
    pub fn apply(&self, value: f64) -> f64 {
        value * 10f64.powi(self.scaler as i32)
    }
}

/// Physical units (from DLMS Blue Book)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PhysicalUnit {
    None = 0,
    Year = 1,
    Month = 2,
    Week = 3,
    Day = 4,
    Hour = 5,
    Minute = 6,
    Second = 7,
    Degree = 8,
    DegreeCelsius = 9,
    Currency = 10,
    Meter = 11,
    MeterPerSecond = 12,
    CubicMeter = 13,
    CubicMeterCorrected = 14,
    CubicMeterPerHour = 15,
    CubicMeterPerHourCorrected = 16,
    CubicMeterPerDay = 17,
    CubicMeterPerDayCorrected = 18,
    Litre = 19,
    Kilogram = 20,
    Newton = 21,
    NewtonMeter = 22,
    Pascal = 23,
    Bar = 24,
    Joule = 25,
    JoulePerHour = 26,
    Watt = 27,
    VoltAmpere = 28,
    Var = 29,
    WattHour = 30,
    VoltAmpereHour = 31,
    VarHour = 32,
    Ampere = 33,
    Coulomb = 34,
    Volt = 35,
    VoltPerMeter = 36,
    Farad = 37,
    Ohm = 38,
    OhmMeter = 39,
    Weber = 40,
    Tesla = 41,
    AmperePerMeter = 42,
    Henry = 43,
    Hertz = 44,
    ActiveEnergy = 45,
    ReactiveEnergy = 46,
    ApparentEnergy = 47,
    VoltSquaredHour = 48,
    AmpereSquaredHour = 49,
    KilogramPerSecond = 50,
    Siemens = 51,
    Kelvin = 52,
    VoltSquared = 53,
    AmpereSquared = 54,
    Percentage = 55,
    AmpereHour = 56,
    Unknown = 255,
}

impl From<u8> for PhysicalUnit {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::None,
            1 => Self::Year,
            2 => Self::Month,
            3 => Self::Week,
            4 => Self::Day,
            5 => Self::Hour,
            6 => Self::Minute,
            7 => Self::Second,
            8 => Self::Degree,
            9 => Self::DegreeCelsius,
            10 => Self::Currency,
            11 => Self::Meter,
            12 => Self::MeterPerSecond,
            13 => Self::CubicMeter,
            27 => Self::Watt,
            28 => Self::VoltAmpere,
            29 => Self::Var,
            30 => Self::WattHour,
            31 => Self::VoltAmpereHour,
            32 => Self::VarHour,
            33 => Self::Ampere,
            35 => Self::Volt,
            44 => Self::Hertz,
            55 => Self::Percentage,
            _ => Self::Unknown,
        }
    }
}

impl PhysicalUnit {
    /// Get the symbol for this unit
    pub fn symbol(&self) -> &'static str {
        match self {
            Self::None => "",
            Self::Year => "year",
            Self::Month => "month",
            Self::Day => "day",
            Self::Hour => "h",
            Self::Minute => "min",
            Self::Second => "s",
            Self::Degree => "°",
            Self::DegreeCelsius => "°C",
            Self::Meter => "m",
            Self::CubicMeter => "m³",
            Self::Watt => "W",
            Self::VoltAmpere => "VA",
            Self::Var => "var",
            Self::WattHour => "Wh",
            Self::VoltAmpereHour => "VAh",
            Self::VarHour => "varh",
            Self::Ampere => "A",
            Self::Volt => "V",
            Self::Hertz => "Hz",
            Self::Percentage => "%",
            _ => "?",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_parse_uint32() {
        let data = [data_type::UINT32, 0x00, 0x01, 0x51, 0x80];
        let (value, consumed) = CosemData::parse(&data).unwrap();
        assert_eq!(value, CosemData::Uint32(86400));
        assert_eq!(consumed, 5);
    }
    
    #[test]
    fn test_parse_string() {
        let data = [data_type::VISIBLE_STRING, 5, b'H', b'e', b'l', b'l', b'o'];
        let (value, consumed) = CosemData::parse(&data).unwrap();
        assert_eq!(value, CosemData::VisibleString("Hello".to_string()));
        assert_eq!(consumed, 7);
    }
    
    #[test]
    fn test_parse_structure() {
        let data = [
            data_type::STRUCTURE, 2,
            data_type::INT8, 0xFD, // -3 scaler
            data_type::ENUM, 30,   // Wh unit
        ];
        let (value, consumed) = CosemData::parse(&data).unwrap();
        
        if let CosemData::Structure(items) = &value {
            assert_eq!(items.len(), 2);
            let scaler_unit = ScalerUnit::parse(&value).unwrap();
            assert_eq!(scaler_unit.scaler, -3);
            assert_eq!(scaler_unit.unit, PhysicalUnit::WattHour);
        } else {
            panic!("Expected structure");
        }
    }
    
    #[test]
    fn test_encode_decode() {
        let original = CosemData::Uint32(123456);
        let encoded = original.encode();
        let (decoded, _) = CosemData::parse(&encoded).unwrap();
        assert_eq!(original, decoded);
    }
}

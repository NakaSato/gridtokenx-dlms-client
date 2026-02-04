//! COSEM (Companion Specification for Energy Metering)
//!
//! This module implements the COSEM data model including:
//! - OBIS codes (Object Identification System)
//! - Interface classes (Register, Profile, etc.)
//! - Data types and parsing

pub mod obis;
pub mod data;
pub mod interface;
pub mod profile;

pub use obis::ObisCode;
pub use data::CosemData;
pub use interface::*;
pub use profile::{ProfileGeneric, SelectiveAccess, LoadProfileEntry, EventLogEntry};

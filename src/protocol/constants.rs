//! DLMS Protocol Constants

/// HDLC Frame delimiters and control bytes
pub mod hdlc {
    /// HDLC frame start/end flag (0x7E)
    pub const FLAG: u8 = 0x7E;
    
    /// Frame format type 3 (segmentation capable)
    pub const FORMAT_TYPE: u8 = 0xA0;
    
    /// SNRM command (Set Normal Response Mode)
    pub const SNRM: u8 = 0x93;
    
    /// UA response (Unnumbered Acknowledge)
    pub const UA: u8 = 0x73;
    
    /// DISC command (Disconnect)
    pub const DISC: u8 = 0x53;
    
    /// DM response (Disconnected Mode)
    pub const DM: u8 = 0x1F;
    
    /// I-frame mask (Information frame)
    pub const I_FRAME_MASK: u8 = 0x00;
    
    /// RR frame (Receive Ready)
    pub const RR: u8 = 0x01;
    
    /// RNR frame (Receive Not Ready)
    pub const RNR: u8 = 0x05;
    
    /// Poll/Final bit
    pub const PF_BIT: u8 = 0x10;
    
    /// Maximum information field length
    pub const MAX_INFO_LENGTH: usize = 128;
    
    /// Client address (broadcast)
    pub const CLIENT_ADDRESS_BROADCAST: u8 = 0xFF;
    
    /// Default server upper address
    pub const SERVER_UPPER_DEFAULT: u8 = 0x01;
    
    /// Default server lower address (logical device)
    pub const SERVER_LOWER_DEFAULT: u8 = 0x00;
}

/// DLMS TCP/UDP Wrapper constants
pub mod wrapper {
    /// Wrapper version
    pub const VERSION: u16 = 0x0001;
    
    /// Default source address
    pub const DEFAULT_SOURCE: u16 = 0x0001;
    
    /// Default destination address
    pub const DEFAULT_DESTINATION: u16 = 0x0001;
    
    /// Wrapper header size (version + source + dest + length)
    pub const HEADER_SIZE: usize = 8;
}

/// DLMS APDU tags
pub mod apdu {
    // Association
    pub const AARQ: u8 = 0x60;  // Association Request
    pub const AARE: u8 = 0x61;  // Association Response
    pub const RLRQ: u8 = 0x62;  // Release Request
    pub const RLRE: u8 = 0x63;  // Release Response
    
    // xDLMS GET
    pub const GET_REQUEST: u8 = 0xC0;
    pub const GET_RESPONSE: u8 = 0xC4;
    
    // xDLMS SET
    pub const SET_REQUEST: u8 = 0xC1;
    pub const SET_RESPONSE: u8 = 0xC5;
    
    // xDLMS ACTION
    pub const ACTION_REQUEST: u8 = 0xC3;
    pub const ACTION_RESPONSE: u8 = 0xC7;
    
    // Exception response
    pub const EXCEPTION_RESPONSE: u8 = 0xD8;
    
    // Global ciphering
    pub const GLO_GET_REQUEST: u8 = 0xC8;
    pub const GLO_GET_RESPONSE: u8 = 0xCC;
    pub const GLO_SET_REQUEST: u8 = 0xC9;
    pub const GLO_SET_RESPONSE: u8 = 0xCD;
    pub const GLO_ACTION_REQUEST: u8 = 0xCB;
    pub const GLO_ACTION_RESPONSE: u8 = 0xCF;
    
    // General ciphering
    pub const GENERAL_GLO_CIPHERING: u8 = 0xDB;
    pub const GENERAL_DED_CIPHERING: u8 = 0xDC;
    pub const GENERAL_CIPHERING: u8 = 0xDD;
    pub const GENERAL_SIGNING: u8 = 0xDF;
}

/// GET request types
pub mod get_type {
    pub const NORMAL: u8 = 0x01;
    pub const NEXT: u8 = 0x02;
    pub const WITH_LIST: u8 = 0x03;
}

/// SET request types
pub mod set_type {
    pub const NORMAL: u8 = 0x01;
    pub const FIRST_BLOCK: u8 = 0x02;
    pub const WITH_BLOCK: u8 = 0x03;
    pub const WITH_LIST: u8 = 0x04;
}

/// ACTION request types
pub mod action_type {
    pub const NORMAL: u8 = 0x01;
    pub const NEXT_BLOCK: u8 = 0x02;
    pub const WITH_LIST: u8 = 0x03;
    pub const WITH_FIRST_BLOCK: u8 = 0x04;
    pub const WITH_LIST_AND_FIRST_BLOCK: u8 = 0x05;
    pub const WITH_BLOCK: u8 = 0x06;
}

/// Association result codes
pub mod association_result {
    pub const ACCEPTED: u8 = 0;
    pub const REJECTED_PERMANENT: u8 = 1;
    pub const REJECTED_TRANSIENT: u8 = 2;
}

/// Data access result codes
pub mod data_access_result {
    pub const SUCCESS: u8 = 0;
    pub const HARDWARE_FAULT: u8 = 1;
    pub const TEMPORARY_FAILURE: u8 = 2;
    pub const READ_WRITE_DENIED: u8 = 3;
    pub const OBJECT_UNDEFINED: u8 = 4;
    pub const OBJECT_CLASS_INCONSISTENT: u8 = 5;
    pub const OBJECT_UNAVAILABLE: u8 = 6;
    pub const TYPE_UNMATCHED: u8 = 7;
    pub const SCOPE_OF_ACCESS_VIOLATED: u8 = 8;
    pub const DATA_BLOCK_UNAVAILABLE: u8 = 9;
    pub const LONG_GET_ABORTED: u8 = 10;
    pub const NO_LONG_GET_IN_PROGRESS: u8 = 11;
    pub const LONG_SET_ABORTED: u8 = 12;
    pub const NO_LONG_SET_IN_PROGRESS: u8 = 13;
    pub const DATA_BLOCK_NUMBER_INVALID: u8 = 14;
    pub const OTHER_REASON: u8 = 250;
}

/// DLMS APDU tags (alias for convenience)
pub mod dlms {
    pub use super::apdu::*;
}

/// Authentication mechanism names (OIDs)
pub mod auth_mechanism {
    /// No authentication
    pub const NONE: u8 = 0;
    /// Low Level Security (password)
    pub const LLS: u8 = 1;
    /// High Level Security (MD5)
    pub const HLS_MD5: u8 = 2;
    /// High Level Security (SHA1)
    pub const HLS_SHA1: u8 = 3;
    /// High Level Security (GMAC)
    pub const HLS_GMAC: u8 = 4;
    /// High Level Security (SHA256)
    pub const HLS_SHA256: u8 = 5;
    /// High Level Security (ECDSA)
    pub const HLS_ECDSA: u8 = 6;
}

/// Security suite identifiers
pub mod security_suite {
    /// AES-GCM-128
    pub const AES_GCM_128: u8 = 0;
    /// AES-GCM-256
    pub const AES_GCM_256: u8 = 1;
    /// ECDH-ECDSAAES-GCM-128
    pub const ECDH_ECDSA_AES_GCM_128: u8 = 2;
}

/// Conformance block bit positions
pub mod conformance {
    pub const GENERAL_PROTECTION: u32 = 0x80000000;
    pub const GENERAL_BLOCK_TRANSFER: u32 = 0x40000000;
    pub const READ: u32 = 0x00100000;
    pub const WRITE: u32 = 0x00080000;
    pub const UNCONFIRMED_WRITE: u32 = 0x00040000;
    pub const ATTRIBUTE0_SUPPORTED_WITH_SET: u32 = 0x00010000;
    pub const PRIORITY_MANAGEMENT: u32 = 0x00008000;
    pub const ATTRIBUTE0_SUPPORTED_WITH_GET: u32 = 0x00004000;
    pub const BLOCK_TRANSFER_WITH_GET: u32 = 0x00002000;
    pub const BLOCK_TRANSFER_WITH_SET: u32 = 0x00001000;
    pub const BLOCK_TRANSFER_WITH_ACTION: u32 = 0x00000800;
    pub const MULTIPLE_REFERENCES: u32 = 0x00000400;
    pub const INFORMATION_REPORT: u32 = 0x00000200;
    pub const DATA_NOTIFICATION: u32 = 0x00000100;
    pub const ACCESS: u32 = 0x00000080;
    pub const PARAMETERIZED_ACCESS: u32 = 0x00000040;
    pub const GET: u32 = 0x00000020;
    pub const SET: u32 = 0x00000010;
    pub const SELECTIVE_ACCESS: u32 = 0x00000008;
    pub const EVENT_NOTIFICATION: u32 = 0x00000004;
    pub const ACTION: u32 = 0x00000002;
    
    /// Default conformance for meter reading
    pub const DEFAULT_CLIENT: u32 = GET | SET | ACTION | BLOCK_TRANSFER_WITH_GET 
        | MULTIPLE_REFERENCES | SELECTIVE_ACCESS;
}

/// COSEM class IDs for common interface classes
pub mod class_id {
    pub const DATA: u16 = 1;
    pub const REGISTER: u16 = 3;
    pub const EXTENDED_REGISTER: u16 = 4;
    pub const DEMAND_REGISTER: u16 = 5;
    pub const REGISTER_ACTIVATION: u16 = 6;
    pub const PROFILE_GENERIC: u16 = 7;
    pub const CLOCK: u16 = 8;
    pub const SCRIPT_TABLE: u16 = 9;
    pub const SCHEDULE: u16 = 10;
    pub const SPECIAL_DAYS_TABLE: u16 = 11;
    pub const ASSOCIATION_SN: u16 = 12;
    pub const ASSOCIATION_LN: u16 = 15;
    pub const SAP_ASSIGNMENT: u16 = 17;
    pub const IMAGE_TRANSFER: u16 = 18;
    pub const IEC_LOCAL_PORT_SETUP: u16 = 19;
    pub const ACTIVITY_CALENDAR: u16 = 20;
    pub const REGISTER_MONITOR: u16 = 21;
    pub const SINGLE_ACTION_SCHEDULE: u16 = 22;
    pub const IEC_HDLC_SETUP: u16 = 23;
    pub const IEC_TWISTED_PAIR_SETUP: u16 = 24;
    pub const MODEM_CONFIGURATION: u16 = 27;
    pub const AUTO_ANSWER: u16 = 28;
    pub const AUTO_CONNECT: u16 = 29;
    pub const TCP_UDP_SETUP: u16 = 41;
    pub const IPV4_SETUP: u16 = 42;
    pub const ETHERNET_SETUP: u16 = 43;
    pub const PPP_SETUP: u16 = 44;
    pub const GPRS_MODEM_SETUP: u16 = 45;
    pub const SMTP_SETUP: u16 = 46;
    pub const GSM_DIAGNOSTIC: u16 = 47;
    pub const IPV6_SETUP: u16 = 48;
    pub const PUSH_SETUP: u16 = 40;
    pub const SECURITY_SETUP: u16 = 64;
    pub const DISCONNECT_CONTROL: u16 = 70;
    pub const LIMITER: u16 = 71;
    pub const M_BUS_CLIENT: u16 = 72;
    pub const WIRELESS_MODE_Q_CHANNEL: u16 = 73;
    pub const M_BUS_MASTER_PORT_SETUP: u16 = 74;
    pub const DLMS_COSEM_SERVER_M_BUS_PORT_SETUP: u16 = 76;
}

/// Data type tags (A-XDR encoding)
pub mod data_type {
    pub const NULL_DATA: u8 = 0;
    pub const ARRAY: u8 = 1;
    pub const STRUCTURE: u8 = 2;
    pub const BOOLEAN: u8 = 3;
    pub const BIT_STRING: u8 = 4;
    pub const INT32: u8 = 5;
    pub const UINT32: u8 = 6;
    pub const OCTET_STRING: u8 = 9;
    pub const VISIBLE_STRING: u8 = 10;
    pub const UTF8_STRING: u8 = 12;
    pub const BCD: u8 = 13;
    pub const INT8: u8 = 15;
    pub const INT16: u8 = 16;
    pub const UINT8: u8 = 17;
    pub const UINT16: u8 = 18;
    pub const COMPACT_ARRAY: u8 = 19;
    pub const INT64: u8 = 20;
    pub const UINT64: u8 = 21;
    pub const ENUM: u8 = 22;
    pub const FLOAT32: u8 = 23;
    pub const FLOAT64: u8 = 24;
    pub const DATE_TIME: u8 = 25;
    pub const DATE: u8 = 26;
    pub const TIME: u8 = 27;
    pub const DONT_CARE: u8 = 255;
}

/// Common port numbers
pub mod ports {
    /// Default DLMS TCP port
    pub const DLMS_TCP: u16 = 4059;
    /// Alternative DLMS port
    pub const DLMS_TCP_ALT: u16 = 4060;
    /// DLMS UDP port
    pub const DLMS_UDP: u16 = 4059;
}

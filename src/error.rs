//! DLMS/COSEM Error Types

use thiserror::Error;

/// Result type alias for DLMS operations
pub type Result<T> = std::result::Result<T, DlmsError>;

/// Comprehensive error type for DLMS operations
#[derive(Debug, Error)]
pub enum DlmsError {
    // Connection errors
    #[error("Connection failed: {0}")]
    ConnectionFailed(String),

    #[error("Connection timeout after {0}ms")]
    ConnectionTimeout(u64),

    #[error("Connection closed unexpectedly")]
    ConnectionClosed,

    // Protocol errors
    #[error("Invalid frame format: {0}")]
    InvalidFrame(String),

    #[error("Invalid HDLC frame: {0}")]
    HdlcError(String),

    #[error("Invalid APDU: {0}")]
    ApduError(String),

    #[error("Checksum mismatch: expected {expected:#06x}, got {actual:#06x}")]
    ChecksumMismatch { expected: u16, actual: u16 },

    #[error("Frame sequence error: expected {expected}, got {actual}")]
    SequenceError { expected: u8, actual: u8 },

    // Authentication errors
    #[error("Authentication failed: {0}")]
    AuthenticationFailed(String),

    #[error("Association rejected: result={result}, diagnostic={diagnostic}")]
    AssociationRejected { result: u8, diagnostic: u8 },

    #[error("Invalid authentication key")]
    InvalidAuthKey,

    #[error("Security policy violation: {0}")]
    SecurityViolation(String),

    // COSEM/Data errors
    #[error("Invalid OBIS code: {0}")]
    InvalidObisCode(String),

    #[error("Data access error: {0}")]
    DataAccessError(DataAccessResult),

    #[error("Access error code: {0}")]
    AccessError(u8),

    #[error("Type mismatch: expected {expected}, got {actual}")]
    TypeMismatch { expected: String, actual: String },

    #[error("Invalid data format: {0}")]
    InvalidDataFormat(String),

    #[error("Parse error: {0}")]
    ParseError(String),

    // Cryptographic errors
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),

    #[error("Invalid cipher text")]
    InvalidCipherText,

    #[error("Security error: {0}")]
    SecurityError(String),

    // Oracle/Signing errors
    #[error("Signing failed: {0}")]
    SigningFailed(String),

    #[error("Invalid signature")]
    InvalidSignature,

    #[error("Solana RPC error: {0}")]
    SolanaRpcError(String),

    // I/O errors
    #[error("I/O error: {0}")]
    IoError(#[from] std::io::Error),

    // Connection errors (alias for compatibility)
    #[error("Connection error: {0}")]
    ConnectionError(String),

    // Configuration errors
    #[error("Configuration error: {0}")]
    ConfigError(String),

    // Generic
    #[error("Protocol error: {0}")]
    ProtocolError(String),

    #[error("Internal error: {0}")]
    InternalError(String),
}

/// DLMS Data Access Result codes (from IEC 62056-53)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DataAccessResult {
    Success = 0,
    HardwareFault = 1,
    TemporaryFailure = 2,
    ReadWriteDenied = 3,
    ObjectUndefined = 4,
    ObjectClassInconsistent = 9,
    ObjectUnavailable = 11,
    TypeUnmatched = 12,
    ScopeOfAccessViolated = 13,
    DataBlockUnavailable = 14,
    LongGetAborted = 15,
    NoLongGetInProgress = 16,
    LongSetAborted = 17,
    NoLongSetInProgress = 18,
    DataBlockNumberInvalid = 19,
    OtherReason = 250,
    Unknown = 255,
}

impl std::fmt::Display for DataAccessResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            Self::Success => "Success",
            Self::HardwareFault => "Hardware fault",
            Self::TemporaryFailure => "Temporary failure",
            Self::ReadWriteDenied => "Read/write denied",
            Self::ObjectUndefined => "Object undefined",
            Self::ObjectClassInconsistent => "Object class inconsistent",
            Self::ObjectUnavailable => "Object unavailable",
            Self::TypeUnmatched => "Type unmatched",
            Self::ScopeOfAccessViolated => "Scope of access violated",
            Self::DataBlockUnavailable => "Data block unavailable",
            Self::LongGetAborted => "Long GET aborted",
            Self::NoLongGetInProgress => "No long GET in progress",
            Self::LongSetAborted => "Long SET aborted",
            Self::NoLongSetInProgress => "No long SET in progress",
            Self::DataBlockNumberInvalid => "Data block number invalid",
            Self::OtherReason => "Other reason",
            Self::Unknown => "Unknown error",
        };
        write!(f, "{}", msg)
    }
}

impl From<u8> for DataAccessResult {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Success,
            1 => Self::HardwareFault,
            2 => Self::TemporaryFailure,
            3 => Self::ReadWriteDenied,
            4 => Self::ObjectUndefined,
            9 => Self::ObjectClassInconsistent,
            11 => Self::ObjectUnavailable,
            12 => Self::TypeUnmatched,
            13 => Self::ScopeOfAccessViolated,
            14 => Self::DataBlockUnavailable,
            15 => Self::LongGetAborted,
            16 => Self::NoLongGetInProgress,
            17 => Self::LongSetAborted,
            18 => Self::NoLongSetInProgress,
            19 => Self::DataBlockNumberInvalid,
            250 => Self::OtherReason,
            _ => Self::Unknown,
        }
    }
}

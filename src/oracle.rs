//! Oracle Signer for Solana
//!
//! Signs meter readings for submission to the GridTokenX Oracle contract.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use solana_sdk::{
    pubkey::Pubkey,
    signature::{Keypair, Signature, Signer},
};
use sha2::{Sha256, Digest};
use crate::cosem::interface::EnergyReading;
use crate::error::{DlmsError, Result};

/// Oracle signer for Solana blockchain
pub struct OracleSigner {
    /// Solana keypair
    keypair: Keypair,
    /// Oracle program ID
    program_id: Pubkey,
    /// Oracle authority (PDA) - reserved for future use
    #[allow(dead_code)]
    oracle_authority: Option<Pubkey>,
}

impl OracleSigner {
    /// Create a new oracle signer from a keypair
    pub fn new(keypair: Keypair, program_id: Pubkey) -> Self {
        Self {
            keypair,
            program_id,
            oracle_authority: None,
        }
    }
    
    /// Create from a base58-encoded secret key
    pub fn from_base58(secret_key: &str, program_id: &str) -> Result<Self> {
        let bytes = bs58::decode(secret_key)
            .into_vec()
            .map_err(|e| DlmsError::ConfigError(format!("Invalid secret key: {}", e)))?;
        
        let keypair = Keypair::try_from(bytes.as_slice())
            .map_err(|e| DlmsError::ConfigError(format!("Invalid keypair: {}", e)))?;
        
        let program_id = program_id.parse::<Pubkey>()
            .map_err(|e| DlmsError::ConfigError(format!("Invalid program ID: {}", e)))?;
        
        Ok(Self::new(keypair, program_id))
    }
    
    /// Create from a JSON keypair file
    pub fn from_keypair_file(path: &str, program_id: &str) -> Result<Self> {
        let file_content = std::fs::read_to_string(path)
            .map_err(|e| DlmsError::ConfigError(format!("Failed to read keypair file: {}", e)))?;
        
        let bytes: Vec<u8> = serde_json::from_str(&file_content)
            .map_err(|e| DlmsError::ConfigError(format!("Invalid keypair JSON: {}", e)))?;
        
        let keypair = Keypair::try_from(bytes.as_slice())
            .map_err(|e| DlmsError::ConfigError(format!("Invalid keypair: {}", e)))?;
        
        let program_id = program_id.parse::<Pubkey>()
            .map_err(|e| DlmsError::ConfigError(format!("Invalid program ID: {}", e)))?;
        
        Ok(Self::new(keypair, program_id))
    }
    
    /// Get the public key of this signer
    pub fn pubkey(&self) -> Pubkey {
        self.keypair.pubkey()
    }
    
    /// Get the program ID
    pub fn program_id(&self) -> &Pubkey {
        &self.program_id
    }
    
    /// Sign an energy reading for oracle submission
    pub fn sign_reading(&self, reading: &EnergyReading) -> Result<SignedReading> {
        let message = OracleMessage::from_reading(reading);
        let message_bytes = message.to_bytes();
        
        // Hash the message
        let mut hasher = Sha256::new();
        hasher.update(&message_bytes);
        let hash = hasher.finalize();
        
        // Sign the hash
        let signature = self.keypair.sign_message(&hash);
        
        Ok(SignedReading {
            message,
            signature: signature.to_string(),
            signer: self.keypair.pubkey().to_string(),
            message_hash: hex::encode(hash),
        })
    }
    
    /// Create an oracle update instruction
    pub fn create_update_instruction(
        &self,
        reading: &SignedReading,
        oracle_account: &Pubkey,
    ) -> OracleInstruction {
        OracleInstruction {
            program_id: self.program_id,
            oracle_account: *oracle_account,
            authority: self.keypair.pubkey(),
            data: OracleInstructionData::UpdateReading {
                meter_id: reading.message.meter_id.clone(),
                import_wh: reading.message.import_wh,
                export_wh: reading.message.export_wh,
                timestamp: reading.message.timestamp,
            },
        }
    }
}

/// Message format for oracle readings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleMessage {
    /// Meter identifier
    pub meter_id: String,
    /// Import energy in Wh
    pub import_wh: u64,
    /// Export energy in Wh
    pub export_wh: u64,
    /// Unix timestamp (seconds)
    pub timestamp: i64,
    /// Message version
    pub version: u8,
}

impl OracleMessage {
    /// Create from an energy reading
    pub fn from_reading(reading: &EnergyReading) -> Self {
        Self {
            meter_id: reading.meter_id.clone(),
            import_wh: reading.import_wh,
            export_wh: reading.export_wh,
            timestamp: reading.timestamp.timestamp(),
            version: 1,
        }
    }
    
    /// Serialize to bytes for signing
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(64);
        
        // Version
        bytes.push(self.version);
        
        // Meter ID (length-prefixed)
        let meter_bytes = self.meter_id.as_bytes();
        bytes.push(meter_bytes.len() as u8);
        bytes.extend_from_slice(meter_bytes);
        
        // Import Wh (8 bytes, big-endian)
        bytes.extend_from_slice(&self.import_wh.to_be_bytes());
        
        // Export Wh (8 bytes, big-endian)
        bytes.extend_from_slice(&self.export_wh.to_be_bytes());
        
        // Timestamp (8 bytes, big-endian)
        bytes.extend_from_slice(&self.timestamp.to_be_bytes());
        
        bytes
    }
}

/// A signed reading ready for oracle submission
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedReading {
    /// The message that was signed
    pub message: OracleMessage,
    /// Base58-encoded signature
    pub signature: String,
    /// Base58-encoded signer public key
    pub signer: String,
    /// Hex-encoded SHA256 hash of the message
    pub message_hash: String,
}

impl SignedReading {
    /// Verify the signature
    pub fn verify(&self) -> Result<bool> {
        let signer = self.signer.parse::<Pubkey>()
            .map_err(|_| DlmsError::InvalidSignature)?;
        
        let signature: Signature = self.signature.parse()
            .map_err(|_| DlmsError::InvalidSignature)?;
        
        let hash = hex::decode(&self.message_hash)
            .map_err(|_| DlmsError::InvalidSignature)?;
        
        Ok(signature.verify(signer.as_ref(), &hash))
    }
    
    /// Convert to JSON for API submission
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| DlmsError::InternalError(e.to_string()))
    }
}

/// Oracle instruction for Solana
#[derive(Debug, Clone)]
pub struct OracleInstruction {
    /// Program ID
    pub program_id: Pubkey,
    /// Oracle state account
    pub oracle_account: Pubkey,
    /// Authority (signer)
    pub authority: Pubkey,
    /// Instruction data
    pub data: OracleInstructionData,
}

/// Oracle instruction variants
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OracleInstructionData {
    /// Initialize oracle
    Initialize {
        /// Meter ID this oracle tracks
        meter_id: String,
    },
    /// Update reading
    UpdateReading {
        /// Meter ID
        meter_id: String,
        /// Import Wh
        import_wh: u64,
        /// Export Wh
        export_wh: u64,
        /// Timestamp
        timestamp: i64,
    },
    /// Set authority
    SetAuthority {
        /// New authority pubkey
        new_authority: String,
    },
}

impl OracleInstructionData {
    /// Serialize instruction data
    pub fn serialize(&self) -> Vec<u8> {
        let mut data = Vec::new();
        
        match self {
            Self::Initialize { meter_id } => {
                data.push(0); // Discriminator
                let bytes = meter_id.as_bytes();
                data.push(bytes.len() as u8);
                data.extend_from_slice(bytes);
            }
            Self::UpdateReading { meter_id, import_wh, export_wh, timestamp } => {
                data.push(1); // Discriminator
                let bytes = meter_id.as_bytes();
                data.push(bytes.len() as u8);
                data.extend_from_slice(bytes);
                data.extend_from_slice(&import_wh.to_le_bytes());
                data.extend_from_slice(&export_wh.to_le_bytes());
                data.extend_from_slice(&timestamp.to_le_bytes());
            }
            Self::SetAuthority { new_authority } => {
                data.push(2); // Discriminator
                if let Ok(pubkey) = new_authority.parse::<Pubkey>() {
                    data.extend_from_slice(pubkey.as_ref());
                }
            }
        }
        
        data
    }
}

/// Batch of readings for bulk submission
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadingBatch {
    /// Batch ID
    pub batch_id: String,
    /// Readings in this batch
    pub readings: Vec<SignedReading>,
    /// Batch timestamp
    #[serde(with = "chrono::serde::ts_seconds")]
    pub timestamp: DateTime<Utc>,
    /// Merkle root of all reading hashes
    pub merkle_root: Option<String>,
}

impl ReadingBatch {
    /// Create a new batch
    pub fn new(readings: Vec<SignedReading>) -> Self {
        let batch_id = format!(
            "batch-{}-{}",
            Utc::now().timestamp(),
            readings.len()
        );
        
        Self {
            batch_id,
            readings,
            timestamp: Utc::now(),
            merkle_root: None,
        }
    }
    
    /// Compute and set the merkle root
    pub fn compute_merkle_root(&mut self) {
        if self.readings.is_empty() {
            return;
        }
        
        // Simple merkle tree implementation
        let mut hashes: Vec<[u8; 32]> = self.readings
            .iter()
            .map(|r| {
                let mut hasher = Sha256::new();
                hasher.update(&r.message_hash);
                let result = hasher.finalize();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&result);
                arr
            })
            .collect();
        
        while hashes.len() > 1 {
            let mut new_hashes = Vec::new();
            
            for chunk in hashes.chunks(2) {
                let mut hasher = Sha256::new();
                hasher.update(&chunk[0]);
                if chunk.len() > 1 {
                    hasher.update(&chunk[1]);
                } else {
                    hasher.update(&chunk[0]); // Duplicate last if odd
                }
                let result = hasher.finalize();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&result);
                new_hashes.push(arr);
            }
            
            hashes = new_hashes;
        }
        
        self.merkle_root = Some(hex::encode(hashes[0]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_oracle_message_serialization() {
        let msg = OracleMessage {
            meter_id: "METER001".to_string(),
            import_wh: 1000000,
            export_wh: 250000,
            timestamp: 1704067200,
            version: 1,
        };
        
        let bytes = msg.to_bytes();
        assert!(!bytes.is_empty());
        assert_eq!(bytes[0], 1); // version
    }
    
    #[test]
    fn test_signed_reading_json() {
        let reading = SignedReading {
            message: OracleMessage {
                meter_id: "TEST".to_string(),
                import_wh: 100,
                export_wh: 50,
                timestamp: 0,
                version: 1,
            },
            signature: "test_signature".to_string(),
            signer: "test_signer".to_string(),
            message_hash: "test_hash".to_string(),
        };
        
        let json = reading.to_json().unwrap();
        assert!(json.contains("TEST"));
    }
    
    #[test]
    fn test_reading_batch() {
        let readings = vec![
            SignedReading {
                message: OracleMessage {
                    meter_id: "M1".to_string(),
                    import_wh: 100,
                    export_wh: 0,
                    timestamp: 0,
                    version: 1,
                },
                signature: "sig1".to_string(),
                signer: "signer".to_string(),
                message_hash: "hash1".to_string(),
            },
            SignedReading {
                message: OracleMessage {
                    meter_id: "M2".to_string(),
                    import_wh: 200,
                    export_wh: 0,
                    timestamp: 0,
                    version: 1,
                },
                signature: "sig2".to_string(),
                signer: "signer".to_string(),
                message_hash: "hash2".to_string(),
            },
        ];
        
        let mut batch = ReadingBatch::new(readings);
        batch.compute_merkle_root();
        
        assert!(batch.merkle_root.is_some());
    }
}

//! AES-GCM-128 Cipher for DLMS
//!
//! Implements the ciphering mechanism used in DLMS HLS (High Level Security).

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes128Gcm, Nonce,
};
use bytes::{BufMut, Bytes, BytesMut};
use crate::error::{DlmsError, Result};

/// Security control byte flags
pub mod security_control {
    /// Authentication only
    pub const AUTHENTICATION: u8 = 0x10;
    /// Encryption only
    pub const ENCRYPTION: u8 = 0x20;
    /// Authentication and encryption
    pub const AUTH_ENCRYPTION: u8 = 0x30;
    /// Broadcast key
    pub const BROADCAST_KEY: u8 = 0x40;
    /// Compression
    pub const COMPRESSION: u8 = 0x80;
}

/// DLMS cipher for AES-GCM-128
#[derive(Clone)]
pub struct DlmsCipher {
    /// Block cipher key (16 bytes)
    block_cipher_key: [u8; 16],
    /// Authentication key (16 bytes)
    auth_key: [u8; 16],
    /// System title (8 bytes) - client identifier
    system_title: [u8; 8],
    /// Invocation counter (frame counter)
    invocation_counter: u32,
}

impl DlmsCipher {
    /// Create a new DLMS cipher
    pub fn new(
        block_cipher_key: [u8; 16],
        auth_key: [u8; 16],
        system_title: [u8; 8],
    ) -> Self {
        Self {
            block_cipher_key,
            auth_key,
            system_title,
            invocation_counter: 0,
        }
    }
    
    /// Create from hex strings
    pub fn from_hex(
        block_cipher_key: &str,
        auth_key: &str,
        system_title: &str,
    ) -> Result<Self> {
        let bck = hex_to_array::<16>(block_cipher_key)?;
        let ak = hex_to_array::<16>(auth_key)?;
        let st = hex_to_array::<8>(system_title)?;
        
        Ok(Self::new(bck, ak, st))
    }
    
    /// Set the invocation counter
    pub fn set_invocation_counter(&mut self, counter: u32) {
        self.invocation_counter = counter;
    }
    
    /// Get the system title
    pub fn system_title(&self) -> &[u8; 8] {
        &self.system_title
    }
    
    /// Build the IV (Initialization Vector) for AES-GCM
    /// IV = System Title (8 bytes) || Invocation Counter (4 bytes)
    fn build_iv(&self) -> [u8; 12] {
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(&self.system_title);
        iv[8..12].copy_from_slice(&self.invocation_counter.to_be_bytes());
        iv
    }
    
    /// Encrypt plaintext with authentication
    /// Returns: Security Control || Invocation Counter || Ciphertext || Auth Tag
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Bytes> {
        let cipher = Aes128Gcm::new_from_slice(&self.block_cipher_key)
            .map_err(|e| DlmsError::EncryptionFailed(e.to_string()))?;
        
        let iv = self.build_iv();
        let nonce = Nonce::from_slice(&iv);
        
        // Build AAD (Additional Authenticated Data)
        // AAD = Security Control || Auth Key
        let security_control = security_control::AUTH_ENCRYPTION;
        let mut aad = Vec::with_capacity(17);
        aad.push(security_control);
        aad.extend_from_slice(&self.auth_key);
        
        // Encrypt with AES-GCM
        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| DlmsError::EncryptionFailed(e.to_string()))?;
        
        // Build output
        let mut output = BytesMut::with_capacity(5 + ciphertext.len());
        output.put_u8(security_control);
        output.put_u32(self.invocation_counter);
        output.extend_from_slice(&ciphertext);
        
        // Increment counter for next message
        self.invocation_counter = self.invocation_counter.wrapping_add(1);
        
        Ok(output.freeze())
    }
    
    /// Decrypt ciphertext
    /// Input format: Security Control || Invocation Counter || Ciphertext || Auth Tag
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() < 5 + 16 {
            // Minimum: SC (1) + IC (4) + Tag (16)
            return Err(DlmsError::DecryptionFailed("Data too short".to_string()));
        }
        
        let security_control = data[0];
        let invocation_counter = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
        let ciphertext = &data[5..];
        
        // Build IV from the received invocation counter
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(&self.system_title);
        iv[8..12].copy_from_slice(&invocation_counter.to_be_bytes());
        let nonce = Nonce::from_slice(&iv);
        
        // Build AAD
        let mut aad = Vec::with_capacity(17);
        aad.push(security_control);
        aad.extend_from_slice(&self.auth_key);
        
        let cipher = Aes128Gcm::new_from_slice(&self.block_cipher_key)
            .map_err(|e| DlmsError::DecryptionFailed(e.to_string()))?;
        
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| DlmsError::DecryptionFailed("Authentication failed".to_string()))?;
        
        Ok(plaintext)
    }
    
    /// Generate GMAC tag for authentication only (no encryption)
    pub fn generate_gmac(&mut self, data: &[u8]) -> Result<Bytes> {
        let cipher = Aes128Gcm::new_from_slice(&self.block_cipher_key)
            .map_err(|e| DlmsError::EncryptionFailed(e.to_string()))?;
        
        let iv = self.build_iv();
        let nonce = Nonce::from_slice(&iv);
        
        // For GMAC, the plaintext is empty and the data goes into AAD
        let security_control = security_control::AUTHENTICATION;
        let mut aad = Vec::with_capacity(1 + 16 + data.len());
        aad.push(security_control);
        aad.extend_from_slice(&self.auth_key);
        aad.extend_from_slice(data);
        
        // Encrypt empty data to get just the auth tag
        let tag = cipher
            .encrypt(nonce, &[] as &[u8])
            .map_err(|e| DlmsError::EncryptionFailed(e.to_string()))?;
        
        // Build output: SC || IC || Tag
        let mut output = BytesMut::with_capacity(5 + tag.len());
        output.put_u8(security_control);
        output.put_u32(self.invocation_counter);
        output.extend_from_slice(&tag);
        
        self.invocation_counter = self.invocation_counter.wrapping_add(1);
        
        Ok(output.freeze())
    }
    
    /// Wrap an APDU with general-glo-ciphering
    pub fn cipher_apdu(&mut self, apdu: &[u8]) -> Result<Bytes> {
        let encrypted = self.encrypt(apdu)?;
        
        // Wrap in general-glo-ciphering format
        // Tag (DB) || Length || System-Title (Length || Data) || Ciphered-Content (Length || Data)
        let mut output = BytesMut::with_capacity(2 + 1 + 8 + 2 + encrypted.len());
        
        output.put_u8(0xDB); // general-glo-ciphering tag
        
        let inner_len = 1 + 8 + 2 + encrypted.len();
        if inner_len < 128 {
            output.put_u8(inner_len as u8);
        } else {
            output.put_u8(0x82);
            output.put_u16(inner_len as u16);
        }
        
        // System title
        output.put_u8(8);
        output.extend_from_slice(&self.system_title);
        
        // Ciphered content
        if encrypted.len() < 128 {
            output.put_u8(encrypted.len() as u8);
        } else {
            output.put_u8(0x82);
            output.put_u16(encrypted.len() as u16);
        }
        output.extend_from_slice(&encrypted);
        
        Ok(output.freeze())
    }
}

/// Convert hex string to fixed-size array
fn hex_to_array<const N: usize>(s: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(s.replace(" ", ""))
        .map_err(|e| DlmsError::ConfigError(format!("Invalid hex: {}", e)))?;
    
    if bytes.len() != N {
        return Err(DlmsError::ConfigError(format!(
            "Expected {} bytes, got {}",
            N,
            bytes.len()
        )));
    }
    
    let mut array = [0u8; N];
    array.copy_from_slice(&bytes);
    Ok(array)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_cipher_creation() {
        let cipher = DlmsCipher::from_hex(
            "000102030405060708090A0B0C0D0E0F",
            "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF",
            "4D4D4D0000BC614E",
        ).unwrap();
        
        assert_eq!(cipher.system_title, [0x4D, 0x4D, 0x4D, 0x00, 0x00, 0xBC, 0x61, 0x4E]);
    }
    
    #[test]
    fn test_encrypt_decrypt() {
        let mut cipher = DlmsCipher::from_hex(
            "000102030405060708090A0B0C0D0E0F",
            "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF",
            "4D4D4D0000BC614E",
        ).unwrap();
        
        let plaintext = b"Hello DLMS!";
        let encrypted = cipher.encrypt(plaintext).unwrap();
        
        let decrypted = cipher.decrypt(&encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }
    
    #[test]
    fn test_invocation_counter() {
        let mut cipher = DlmsCipher::from_hex(
            "000102030405060708090A0B0C0D0E0F",
            "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF",
            "4D4D4D0000BC614E",
        ).unwrap();
        
        cipher.set_invocation_counter(100);
        let _ = cipher.encrypt(b"test").unwrap();
        
        // Counter should increment
        assert_eq!(cipher.invocation_counter, 101);
    }
}

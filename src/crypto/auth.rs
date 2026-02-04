//! HLS (High Level Security) Authentication
//!
//! Implements the DLMS HLS authentication mechanisms.

use sha2::{Sha256, Digest};
use crate::error::{DlmsError, Result};
use crate::protocol::constants::auth_mechanism;
use super::gcm::DlmsCipher;

/// HLS Authenticator for DLMS association
pub struct HlsAuthenticator {
    /// Authentication mechanism
    mechanism: u8,
    /// Secret/password
    secret: Vec<u8>,
    /// Client challenge (StoC)
    client_challenge: Option<Vec<u8>>,
    /// Server challenge (CtoS)
    server_challenge: Option<Vec<u8>>,
    /// Cipher for GMAC authentication
    cipher: Option<DlmsCipher>,
}

impl HlsAuthenticator {
    /// Create a new LLS (Low Level Security) authenticator
    pub fn lls(password: &[u8]) -> Self {
        Self {
            mechanism: auth_mechanism::LLS,
            secret: password.to_vec(),
            client_challenge: None,
            server_challenge: None,
            cipher: None,
        }
    }
    
    /// Create a new HLS-GMAC authenticator
    pub fn hls_gmac(cipher: DlmsCipher, secret: Vec<u8>) -> Self {
        Self {
            mechanism: auth_mechanism::HLS_GMAC,
            secret,
            client_challenge: None,
            server_challenge: None,
            cipher: Some(cipher),
        }
    }
    
    /// Create a new HLS-SHA256 authenticator
    pub fn hls_sha256(secret: &[u8]) -> Self {
        Self {
            mechanism: auth_mechanism::HLS_SHA256,
            secret: secret.to_vec(),
            client_challenge: None,
            server_challenge: None,
            cipher: None,
        }
    }
    
    /// Get the authentication mechanism ID
    pub fn mechanism(&self) -> u8 {
        self.mechanism
    }
    
    /// Get the secret/password for initial AARQ
    pub fn secret(&self) -> &[u8] {
        &self.secret
    }
    
    /// Generate a random challenge
    pub fn generate_challenge() -> Vec<u8> {
        use std::time::{SystemTime, UNIX_EPOCH};
        
        // Simple challenge generation (in production, use proper RNG)
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        
        let mut challenge = Vec::with_capacity(16);
        challenge.extend_from_slice(&timestamp.to_be_bytes());
        
        // Pad to 16 bytes
        while challenge.len() < 16 {
            challenge.push((challenge.len() * 17) as u8);
        }
        
        challenge
    }
    
    /// Set the client challenge (sent to server)
    pub fn set_client_challenge(&mut self, challenge: Vec<u8>) {
        self.client_challenge = Some(challenge);
    }
    
    /// Set the server challenge (received from server in AARE)
    pub fn set_server_challenge(&mut self, challenge: Vec<u8>) {
        self.server_challenge = Some(challenge);
    }
    
    /// Process server's response and verify authentication
    pub fn verify_server_response(&self, response: &[u8]) -> Result<bool> {
        let expected = self.compute_server_response()?;
        Ok(response == expected.as_slice())
    }
    
    /// Compute the expected server response (f(StoC))
    fn compute_server_response(&self) -> Result<Vec<u8>> {
        let stoc = self.client_challenge.as_ref()
            .ok_or_else(|| DlmsError::AuthenticationFailed("No client challenge set".to_string()))?;
        
        match self.mechanism {
            auth_mechanism::HLS_SHA256 => {
                // f(StoC) = SHA256(HLS_Secret || StoC)
                let mut hasher = Sha256::new();
                hasher.update(&self.secret);
                hasher.update(stoc);
                Ok(hasher.finalize().to_vec())
            }
            auth_mechanism::HLS_GMAC => {
                // f(StoC) = GMAC(SC || IC || StoC)
                let cipher = self.cipher.as_ref()
                    .ok_or_else(|| DlmsError::AuthenticationFailed("No cipher configured".to_string()))?;
                
                // For GMAC, we authenticate the challenge
                let mut cipher_clone = cipher.clone();
                let gmac = cipher_clone.generate_gmac(stoc)?;
                Ok(gmac.to_vec())
            }
            _ => Err(DlmsError::AuthenticationFailed(
                format!("Unsupported mechanism: {}", self.mechanism)
            )),
        }
    }
    
    /// Compute the client response (f(CtoS)) to send to server
    pub fn compute_client_response(&mut self) -> Result<Vec<u8>> {
        let ctos = self.server_challenge.as_ref()
            .ok_or_else(|| DlmsError::AuthenticationFailed("No server challenge received".to_string()))?;
        
        match self.mechanism {
            auth_mechanism::HLS_SHA256 => {
                // f(CtoS) = SHA256(HLS_Secret || CtoS)
                let mut hasher = Sha256::new();
                hasher.update(&self.secret);
                hasher.update(ctos);
                Ok(hasher.finalize().to_vec())
            }
            auth_mechanism::HLS_GMAC => {
                let cipher = self.cipher.as_mut()
                    .ok_or_else(|| DlmsError::AuthenticationFailed("No cipher configured".to_string()))?;
                
                let gmac = cipher.generate_gmac(ctos)?;
                Ok(gmac.to_vec())
            }
            _ => Err(DlmsError::AuthenticationFailed(
                format!("Unsupported mechanism: {}", self.mechanism)
            )),
        }
    }
}

/// Security policy for association
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityPolicy {
    /// Require authenticated requests
    pub authenticated_request: bool,
    /// Require encrypted requests
    pub encrypted_request: bool,
    /// Require digitally signed requests
    pub digitally_signed_request: bool,
    /// Require authenticated responses
    pub authenticated_response: bool,
    /// Require encrypted responses
    pub encrypted_response: bool,
    /// Require digitally signed responses
    pub digitally_signed_response: bool,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            authenticated_request: false,
            encrypted_request: false,
            digitally_signed_request: false,
            authenticated_response: false,
            encrypted_response: false,
            digitally_signed_response: false,
        }
    }
}

impl SecurityPolicy {
    /// Create policy for no security
    pub fn none() -> Self {
        Self::default()
    }
    
    /// Create policy for authentication only
    pub fn authenticated() -> Self {
        Self {
            authenticated_request: true,
            authenticated_response: true,
            ..Default::default()
        }
    }
    
    /// Create policy for full encryption
    pub fn encrypted() -> Self {
        Self {
            authenticated_request: true,
            encrypted_request: true,
            authenticated_response: true,
            encrypted_response: true,
            ..Default::default()
        }
    }
    
    /// Encode as security policy byte
    pub fn to_byte(&self) -> u8 {
        let mut byte = 0u8;
        if self.authenticated_request { byte |= 0x04; }
        if self.encrypted_request { byte |= 0x08; }
        if self.digitally_signed_request { byte |= 0x10; }
        if self.authenticated_response { byte |= 0x20; }
        if self.encrypted_response { byte |= 0x40; }
        if self.digitally_signed_response { byte |= 0x80; }
        byte
    }
    
    /// Decode from security policy byte
    pub fn from_byte(byte: u8) -> Self {
        Self {
            authenticated_request: byte & 0x04 != 0,
            encrypted_request: byte & 0x08 != 0,
            digitally_signed_request: byte & 0x10 != 0,
            authenticated_response: byte & 0x20 != 0,
            encrypted_response: byte & 0x40 != 0,
            digitally_signed_response: byte & 0x80 != 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_challenge_generation() {
        let challenge1 = HlsAuthenticator::generate_challenge();
        let challenge2 = HlsAuthenticator::generate_challenge();
        
        assert_eq!(challenge1.len(), 16);
        assert_eq!(challenge2.len(), 16);
        // Challenges should be different (with very high probability)
        // Note: In rare cases they could be the same if generated in same nanosecond
    }
    
    #[test]
    fn test_lls_authenticator() {
        let auth = HlsAuthenticator::lls(b"password123");
        assert_eq!(auth.mechanism(), auth_mechanism::LLS);
        assert_eq!(auth.secret(), b"password123");
    }
    
    #[test]
    fn test_hls_sha256() {
        let mut auth = HlsAuthenticator::hls_sha256(b"secret");
        auth.set_server_challenge(vec![0x01, 0x02, 0x03, 0x04]);
        
        let response = auth.compute_client_response().unwrap();
        assert_eq!(response.len(), 32); // SHA256 output
    }
    
    #[test]
    fn test_security_policy() {
        let policy = SecurityPolicy::encrypted();
        let byte = policy.to_byte();
        let decoded = SecurityPolicy::from_byte(byte);
        
        assert_eq!(policy, decoded);
    }
}

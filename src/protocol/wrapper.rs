//! DLMS TCP/UDP Wrapper (IEC 62056-47)
//!
//! Implements the DLMS wrapper protocol for IP-based transport.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use crate::error::{DlmsError, Result};
use super::constants::wrapper;

/// Type alias for backward compatibility
pub type WrapperFrame = DlmsWrapper;

/// DLMS TCP/UDP Wrapper
#[derive(Debug, Clone)]
pub struct DlmsWrapper {
    /// Protocol version (always 0x0001)
    pub version: u16,
    /// Source address (client)
    pub source_address: u16,
    /// Destination address (server)
    pub destination_address: u16,
    /// Payload (APDU)
    pub data: Bytes,
}

impl DlmsWrapper {
    /// Create a new wrapper with default addresses
    pub fn new(source: u16, dest: u16, data: Bytes) -> Self {
        Self {
            version: wrapper::VERSION,
            source_address: source,
            destination_address: dest,
            data,
        }
    }

    /// Create a wrapper with default addresses from payload
    pub fn from_payload(payload: Vec<u8>) -> Self {
        Self {
            version: wrapper::VERSION,
            source_address: wrapper::DEFAULT_SOURCE,
            destination_address: wrapper::DEFAULT_DESTINATION,
            data: Bytes::from(payload),
        }
    }
    
    /// Create a wrapper with custom addresses
    pub fn with_addresses(source: u16, destination: u16, payload: Vec<u8>) -> Self {
        Self {
            version: wrapper::VERSION,
            source_address: source,
            destination_address: destination,
            data: Bytes::from(payload),
        }
    }
    
    /// Encode wrapper to bytes
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(wrapper::HEADER_SIZE + self.data.len());
        
        buf.put_u16(self.version);
        buf.put_u16(self.source_address);
        buf.put_u16(self.destination_address);
        buf.put_u16(self.data.len() as u16);
        buf.extend_from_slice(&self.data);
        
        buf.freeze()
    }
    
    /// Parse wrapper from bytes
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < wrapper::HEADER_SIZE {
            return Err(DlmsError::InvalidFrame(
                "Wrapper too short".to_string()
            ));
        }
        
        let mut buf = &data[..];
        
        let version = buf.get_u16();
        if version != wrapper::VERSION {
            return Err(DlmsError::InvalidFrame(
                format!("Invalid wrapper version: 0x{:04X}", version)
            ));
        }
        
        let source_address = buf.get_u16();
        let destination_address = buf.get_u16();
        let length = buf.get_u16() as usize;
        
        if buf.len() < length {
            return Err(DlmsError::InvalidFrame(
                format!("Wrapper payload truncated: expected {}, got {}", length, buf.len())
            ));
        }
        
        let payload = Bytes::copy_from_slice(&buf[..length]);
        
        Ok(Self {
            version,
            source_address,
            destination_address,
            data: payload,
        })
    }
    
    /// Get the total frame size
    pub fn frame_size(&self) -> usize {
        wrapper::HEADER_SIZE + self.data.len()
    }

    /// Legacy accessor for payload
    pub fn payload(&self) -> &[u8] {
        &self.data
    }
}

/// Frame accumulator for handling partial reads
#[derive(Debug, Default)]
pub struct WrapperAccumulator {
    buffer: BytesMut,
}

impl WrapperAccumulator {
    /// Create a new accumulator
    pub fn new() -> Self {
        Self {
            buffer: BytesMut::with_capacity(1024),
        }
    }
    
    /// Add data to the accumulator
    pub fn push(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }
    
    /// Try to extract a complete frame
    pub fn try_parse(&mut self) -> Option<DlmsWrapper> {
        if self.buffer.len() < wrapper::HEADER_SIZE {
            return None;
        }
        
        // Peek at the length
        let length = u16::from_be_bytes([self.buffer[6], self.buffer[7]]) as usize;
        let total_length = wrapper::HEADER_SIZE + length;
        
        if self.buffer.len() < total_length {
            return None;
        }
        
        // We have a complete frame
        let frame_data = self.buffer.split_to(total_length);
        DlmsWrapper::parse(&frame_data).ok()
    }
    
    /// Clear the accumulator
    pub fn clear(&mut self) {
        self.buffer.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_wrapper_encode_decode() {
        let payload = vec![0xC0, 0x01, 0x00]; // GET request
        let wrapper = DlmsWrapper::from_payload(payload.clone());
        
        let encoded = wrapper.encode();
        let decoded = DlmsWrapper::parse(&encoded).unwrap();
        
        assert_eq!(decoded.version, wrapper::VERSION);
        assert_eq!(decoded.payload(), payload.as_slice());
    }
    
    #[test]
    fn test_accumulator() {
        let mut acc = WrapperAccumulator::new();
        
        let wrapper = DlmsWrapper::from_payload(vec![0x01, 0x02, 0x03]);
        let encoded = wrapper.encode();
        
        // Feed partial data
        acc.push(&encoded[..4]);
        assert!(acc.try_parse().is_none());
        
        // Feed rest
        acc.push(&encoded[4..]);
        let result = acc.try_parse();
        assert!(result.is_some());
    }
}

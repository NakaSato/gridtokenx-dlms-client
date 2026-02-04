//! Block Transfer
//!
//! Implements GET/SET with block transfer for large data.

use bytes::{Bytes, BytesMut, BufMut, Buf};
use tracing::debug;

use crate::error::{DlmsError, Result};
use crate::protocol::constants::{dlms, data_access_result};

/// Block transfer state
#[derive(Debug, Clone)]
pub struct BlockTransferState {
    /// Current block number
    pub block_number: u32,
    /// Whether more blocks are expected
    pub more_blocks: bool,
    /// Accumulated data
    pub data: BytesMut,
    /// Total expected size (if known)
    pub expected_size: Option<usize>,
}

impl BlockTransferState {
    /// Create new block transfer state
    pub fn new() -> Self {
        Self {
            block_number: 0,
            more_blocks: true,
            data: BytesMut::with_capacity(4096),
            expected_size: None,
        }
    }
    
    /// Add block data
    pub fn add_block(&mut self, block_number: u32, data: &[u8], last_block: bool) -> Result<()> {
        if block_number != self.block_number + 1 && self.block_number != 0 {
            return Err(DlmsError::ProtocolError(
                format!("Block number mismatch: expected {}, got {}", self.block_number + 1, block_number)
            ));
        }
        
        self.block_number = block_number;
        self.more_blocks = !last_block;
        self.data.extend_from_slice(data);
        
        debug!("Block {}: {} bytes, last={}", block_number, data.len(), last_block);
        
        Ok(())
    }
    
    /// Check if transfer is complete
    pub fn is_complete(&self) -> bool {
        !self.more_blocks
    }
    
    /// Get accumulated data
    pub fn take_data(&mut self) -> Bytes {
        self.data.split().freeze()
    }
    
    /// Reset state for new transfer
    pub fn reset(&mut self) {
        self.block_number = 0;
        self.more_blocks = true;
        self.data.clear();
        self.expected_size = None;
    }
}

impl Default for BlockTransferState {
    fn default() -> Self {
        Self::new()
    }
}

/// GET-Request-Next for block transfer
#[derive(Debug, Clone)]
pub struct GetRequestNext {
    /// Invoke ID (same as original request)
    pub invoke_id: u8,
    /// Block number to request
    pub block_number: u32,
}

impl GetRequestNext {
    /// Create new GET-Request-Next
    pub fn new(invoke_id: u8, block_number: u32) -> Self {
        Self { invoke_id, block_number }
    }
    
    /// Encode to APDU
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(8);
        buf.put_u8(dlms::GET_REQUEST);
        buf.put_u8(2); // GET-Request-Next
        buf.put_u8(self.invoke_id);
        buf.put_u32(self.block_number);
        buf.freeze()
    }
}

/// GET-Response with data block
#[derive(Debug, Clone)]
pub struct GetResponseDataBlock {
    /// Invoke ID
    pub invoke_id: u8,
    /// Whether this is the last block
    pub last_block: bool,
    /// Block number
    pub block_number: u32,
    /// Result
    pub result: DataBlockResult,
}

/// Data block result
#[derive(Debug, Clone)]
pub enum DataBlockResult {
    /// Success with data
    Data(Bytes),
    /// Error
    Error(u8),
}

impl GetResponseDataBlock {
    /// Parse from APDU
    pub fn parse(apdu: &[u8]) -> Result<Self> {
        if apdu.len() < 8 {
            return Err(DlmsError::ParseError("GET-Response-DataBlock too short".to_string()));
        }
        
        if apdu[0] != dlms::GET_RESPONSE || apdu[1] != 2 {
            return Err(DlmsError::ParseError("Not a GET-Response-DataBlock".to_string()));
        }
        
        let invoke_id = apdu[2];
        let last_block = apdu[3] != 0;
        let block_number = u32::from_be_bytes([apdu[4], apdu[5], apdu[6], apdu[7]]);
        
        let result = if apdu.len() > 8 {
            let choice = apdu[8];
            if choice == 0 {
                // Raw data
                let data_len = if apdu.len() > 10 {
                    let len_byte = apdu[9];
                    if len_byte < 128 {
                        (len_byte as usize, 10)
                    } else if len_byte == 0x81 {
                        (apdu[10] as usize, 11)
                    } else if len_byte == 0x82 {
                        (u16::from_be_bytes([apdu[10], apdu[11]]) as usize, 12)
                    } else {
                        return Err(DlmsError::ParseError("Invalid length encoding".to_string()));
                    }
                } else {
                    (0, 9)
                };
                
                let (len, start) = data_len;
                if apdu.len() >= start + len {
                    DataBlockResult::Data(Bytes::copy_from_slice(&apdu[start..start + len]))
                } else {
                    DataBlockResult::Data(Bytes::copy_from_slice(&apdu[9..]))
                }
            } else {
                // Data-Access-Result (error)
                DataBlockResult::Error(apdu[9])
            }
        } else {
            DataBlockResult::Data(Bytes::new())
        };
        
        Ok(Self {
            invoke_id,
            last_block,
            block_number,
            result,
        })
    }
}

/// SET-Request-With-DataBlock for block transfer
#[derive(Debug, Clone)]
pub struct SetRequestDataBlock {
    /// Invoke ID
    pub invoke_id: u8,
    /// Whether this is the last block
    pub last_block: bool,
    /// Block number
    pub block_number: u32,
    /// Block data
    pub data: Bytes,
}

impl SetRequestDataBlock {
    /// Create new SET-Request-DataBlock
    pub fn new(invoke_id: u8, block_number: u32, data: Bytes, last_block: bool) -> Self {
        Self {
            invoke_id,
            last_block,
            block_number,
            data,
        }
    }
    
    /// Encode to APDU
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(16 + self.data.len());
        buf.put_u8(dlms::SET_REQUEST);
        buf.put_u8(2); // SET-Request-With-DataBlock
        buf.put_u8(self.invoke_id);
        buf.put_u8(if self.last_block { 1 } else { 0 });
        buf.put_u32(self.block_number);
        
        // Encode data with length prefix
        if self.data.len() < 128 {
            buf.put_u8(self.data.len() as u8);
        } else if self.data.len() < 256 {
            buf.put_u8(0x81);
            buf.put_u8(self.data.len() as u8);
        } else {
            buf.put_u8(0x82);
            buf.put_u16(self.data.len() as u16);
        }
        buf.extend_from_slice(&self.data);
        
        buf.freeze()
    }
}

/// Block transfer manager
#[derive(Debug)]
pub struct BlockTransferManager {
    /// Maximum block size
    pub max_block_size: usize,
    /// Current GET state
    get_state: BlockTransferState,
    /// Current SET state (outgoing)
    set_data: Option<BytesMut>,
    set_offset: usize,
}

impl BlockTransferManager {
    /// Create new manager with default block size
    pub fn new() -> Self {
        Self::with_block_size(512)
    }
    
    /// Create with specific block size
    pub fn with_block_size(max_block_size: usize) -> Self {
        Self {
            max_block_size,
            get_state: BlockTransferState::new(),
            set_data: None,
            set_offset: 0,
        }
    }
    
    /// Process GET response (returns true if more blocks needed)
    pub fn process_get_response(&mut self, response: &GetResponseDataBlock) -> Result<bool> {
        match &response.result {
            DataBlockResult::Data(data) => {
                self.get_state.add_block(response.block_number, data, response.last_block)?;
                Ok(!response.last_block)
            }
            DataBlockResult::Error(code) => {
                Err(DlmsError::AccessError(*code))
            }
        }
    }
    
    /// Get next GET-Request-Next
    pub fn get_next_request(&self, invoke_id: u8) -> GetRequestNext {
        GetRequestNext::new(invoke_id, self.get_state.block_number + 1)
    }
    
    /// Take accumulated GET data
    pub fn take_get_data(&mut self) -> Bytes {
        self.get_state.take_data()
    }
    
    /// Reset GET state
    pub fn reset_get(&mut self) {
        self.get_state.reset();
    }
    
    /// Start SET block transfer
    pub fn start_set(&mut self, data: Bytes) {
        let mut buf = BytesMut::from(data.as_ref());
        self.set_data = Some(buf);
        self.set_offset = 0;
    }
    
    /// Get next SET block (returns None if complete)
    pub fn next_set_block(&mut self, invoke_id: u8) -> Option<SetRequestDataBlock> {
        let data = self.set_data.as_ref()?;
        
        if self.set_offset >= data.len() {
            return None;
        }
        
        let remaining = data.len() - self.set_offset;
        let block_size = remaining.min(self.max_block_size);
        let block_data = Bytes::copy_from_slice(&data[self.set_offset..self.set_offset + block_size]);
        
        let block_number = (self.set_offset / self.max_block_size) as u32 + 1;
        let last_block = self.set_offset + block_size >= data.len();
        
        self.set_offset += block_size;
        
        Some(SetRequestDataBlock::new(invoke_id, block_number, block_data, last_block))
    }
    
    /// Check if SET is complete
    pub fn is_set_complete(&self) -> bool {
        match &self.set_data {
            Some(data) => self.set_offset >= data.len(),
            None => true,
        }
    }
    
    /// Reset SET state
    pub fn reset_set(&mut self) {
        self.set_data = None;
        self.set_offset = 0;
    }
}

impl Default for BlockTransferManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_block_transfer_state() {
        let mut state = BlockTransferState::new();
        
        state.add_block(1, b"Hello", false).unwrap();
        assert!(!state.is_complete());
        
        state.add_block(2, b" World", true).unwrap();
        assert!(state.is_complete());
        
        let data = state.take_data();
        assert_eq!(&data[..], b"Hello World");
    }

    #[test]
    fn test_get_request_next() {
        let request = GetRequestNext::new(1, 5);
        let encoded = request.encode();
        
        assert_eq!(encoded[0], dlms::GET_REQUEST);
        assert_eq!(encoded[1], 2); // GET-Request-Next
        assert_eq!(encoded[2], 1); // invoke_id
    }

    #[test]
    fn test_set_block_transfer() {
        let mut manager = BlockTransferManager::with_block_size(10);
        
        let data = Bytes::from_static(b"Hello World, this is a test message");
        manager.start_set(data);
        
        let block1 = manager.next_set_block(1).unwrap();
        assert_eq!(block1.block_number, 1);
        assert!(!block1.last_block);
        assert_eq!(block1.data.len(), 10);
        
        let block2 = manager.next_set_block(1).unwrap();
        assert_eq!(block2.block_number, 2);
        
        // Continue until complete
        while let Some(block) = manager.next_set_block(1) {
            if block.last_block {
                break;
            }
        }
        
        assert!(manager.is_set_complete());
    }
}

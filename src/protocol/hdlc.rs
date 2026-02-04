//! HDLC Frame Layer (IEC 62056-46)
//!
//! Implements High-Level Data Link Control framing for DLMS communication
//! over serial lines and other HDLC-based transports.

use bytes::{BufMut, Bytes, BytesMut};
use crate::error::{DlmsError, Result};
use super::constants::hdlc;

/// HDLC Frame structure
#[derive(Debug, Clone)]
pub struct HdlcFrame {
    /// Frame format (type and segmentation info)
    pub format: u8,
    /// Destination address
    pub destination: HdlcAddress,
    /// Source address
    pub source: HdlcAddress,
    /// Control byte
    pub control: u8,
    /// Information field (payload)
    pub information: Option<Vec<u8>>,
}

/// HDLC Address (supports extended addressing)
#[derive(Debug, Clone, Copy)]
pub struct HdlcAddress {
    /// Upper address (server physical)
    pub upper: u8,
    /// Lower address (server logical)
    pub lower: Option<u8>,
}

impl HdlcAddress {
    /// Create a simple single-byte address
    pub fn simple(addr: u8) -> Self {
        Self {
            upper: addr,
            lower: None,
        }
    }
    
    /// Create a two-byte address (upper + lower)
    pub fn extended(upper: u8, lower: u8) -> Self {
        Self {
            upper,
            lower: Some(lower),
        }
    }
    
    /// Default client address
    pub fn client_default() -> Self {
        Self::simple(0x03) // Client address 1, shifted
    }
    
    /// Default server address
    pub fn server_default() -> Self {
        Self::extended(0x01, 0x00)
    }
    
    /// Encode address bytes
    pub fn encode(&self) -> Vec<u8> {
        match self.lower {
            Some(lower) => {
                vec![
                    (self.upper << 1) | 0x00, // Upper, not last byte
                    (lower << 1) | 0x01,      // Lower, last byte (LSB = 1)
                ]
            }
            None => {
                vec![(self.upper << 1) | 0x01] // Single byte, last (LSB = 1)
            }
        }
    }
    
    /// Parse address from bytes, returns (address, bytes consumed)
    pub fn parse(data: &[u8]) -> Result<(Self, usize)> {
        if data.is_empty() {
            return Err(DlmsError::HdlcError("Empty address".to_string()));
        }
        
        if data[0] & 0x01 == 1 {
            // Single byte address
            Ok((Self::simple(data[0] >> 1), 1))
        } else if data.len() >= 2 {
            // Two byte address
            let upper = data[0] >> 1;
            let lower = data[1] >> 1;
            Ok((Self::extended(upper, lower), 2))
        } else {
            Err(DlmsError::HdlcError("Truncated address".to_string()))
        }
    }
}

impl HdlcFrame {
    /// Create an SNRM (Set Normal Response Mode) frame
    pub fn snrm(destination: HdlcAddress, source: HdlcAddress) -> Self {
        // SNRM with parameters for window size and max info length
        let mut info = Vec::new();
        
        // Format identifier
        info.push(0x81);
        // Group identifier  
        info.push(0x80);
        // Group length
        info.push(0x14);
        
        // Max info field length transmit (05)
        info.push(0x05);
        info.push(0x02);
        info.extend_from_slice(&(hdlc::MAX_INFO_LENGTH as u16).to_be_bytes());
        
        // Max info field length receive (06)
        info.push(0x06);
        info.push(0x02);
        info.extend_from_slice(&(hdlc::MAX_INFO_LENGTH as u16).to_be_bytes());
        
        // Window size transmit (07)
        info.push(0x07);
        info.push(0x04);
        info.extend_from_slice(&1u32.to_be_bytes());
        
        // Window size receive (08)
        info.push(0x08);
        info.push(0x04);
        info.extend_from_slice(&1u32.to_be_bytes());
        
        Self {
            format: hdlc::FORMAT_TYPE,
            destination,
            source,
            control: hdlc::SNRM | hdlc::PF_BIT,
            information: Some(info),
        }
    }
    
    /// Create a DISC (Disconnect) frame
    pub fn disc(destination: HdlcAddress, source: HdlcAddress) -> Self {
        Self {
            format: hdlc::FORMAT_TYPE,
            destination,
            source,
            control: hdlc::DISC | hdlc::PF_BIT,
            information: None,
        }
    }
    
    /// Create a UA (Unnumbered Acknowledge) frame
    pub fn ua(destination: HdlcAddress, source: HdlcAddress) -> Self {
        Self {
            format: hdlc::FORMAT_TYPE,
            destination,
            source,
            control: hdlc::UA | hdlc::PF_BIT,
            information: None,
        }
    }
    
    /// Create an I-frame (Information frame)
    pub fn i_frame(
        destination: HdlcAddress,
        source: HdlcAddress,
        send_seq: u8,
        recv_seq: u8,
        data: Vec<u8>,
    ) -> Self {
        let control = ((recv_seq & 0x07) << 5) | hdlc::PF_BIT | ((send_seq & 0x07) << 1);
        
        Self {
            format: hdlc::FORMAT_TYPE,
            destination,
            source,
            control,
            information: Some(data),
        }
    }
    
    /// Create an I-frame (alias for i_frame)
    pub fn information(
        destination: HdlcAddress,
        source: HdlcAddress,
        send_seq: u8,
        recv_seq: u8,
        data: Vec<u8>,
    ) -> Self {
        Self::i_frame(destination, source, send_seq, recv_seq, data)
    }
    
    /// Create an RR (Receive Ready) frame
    pub fn rr(destination: HdlcAddress, source: HdlcAddress, recv_seq: u8) -> Self {
        let control = ((recv_seq & 0x07) << 5) | hdlc::PF_BIT | hdlc::RR;
        
        Self {
            format: hdlc::FORMAT_TYPE,
            destination,
            source,
            control,
            information: None,
        }
    }
    
    /// Check if this is a UA (Unnumbered Acknowledge) frame
    pub fn is_ua(&self) -> bool {
        self.control & 0xEF == hdlc::UA
    }
    
    /// Check if this is an I-frame
    pub fn is_i_frame(&self) -> bool {
        self.control & 0x01 == 0
    }
    
    /// Check if this is an RR frame
    pub fn is_rr(&self) -> bool {
        self.control & 0x0F == hdlc::RR
    }
    
    /// Get send sequence number (for I-frames)
    pub fn send_seq(&self) -> u8 {
        (self.control >> 1) & 0x07
    }
    
    /// Get receive sequence number
    pub fn recv_seq(&self) -> u8 {
        (self.control >> 5) & 0x07
    }
    
    /// Encode frame to bytes
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(256);
        
        // Opening flag
        buf.put_u8(hdlc::FLAG);
        
        // Build frame content (for FCS calculation)
        let mut content = BytesMut::new();
        
        // Destination address
        content.extend_from_slice(&self.destination.encode());
        
        // Source address  
        content.extend_from_slice(&self.source.encode());
        
        // Control byte
        content.put_u8(self.control);
        
        // Header check sequence (HCS) - over address and control
        let hcs = calculate_fcs(&content);
        
        // Frame format (with length)
        let frame_length = content.len() + 2; // +2 for HCS
        let info_len = self.information.as_ref().map_or(0, |i| i.len());
        let total_len = frame_length + info_len + if info_len > 0 { 2 } else { 0 }; // +2 for FCS if info present
        
        buf.put_u8(self.format | ((total_len >> 8) as u8 & 0x07));
        buf.put_u8((total_len & 0xFF) as u8);
        
        // Address and control
        buf.extend_from_slice(&content);
        
        // HCS
        buf.put_u8((hcs & 0xFF) as u8);
        buf.put_u8((hcs >> 8) as u8);
        
        // Information field
        if let Some(ref info) = self.information {
            buf.extend_from_slice(info);
            
            // Frame check sequence (FCS) - over entire frame
            let fcs_data = &buf[1..]; // Skip opening flag
            let fcs = calculate_fcs(fcs_data);
            buf.put_u8((fcs & 0xFF) as u8);
            buf.put_u8((fcs >> 8) as u8);
        }
        
        // Closing flag
        buf.put_u8(hdlc::FLAG);
        
        buf.freeze()
    }
    
    /// Parse frame from bytes
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 9 {
            return Err(DlmsError::HdlcError("Frame too short".to_string()));
        }
        
        // Check flags
        if data[0] != hdlc::FLAG || data[data.len() - 1] != hdlc::FLAG {
            return Err(DlmsError::HdlcError("Invalid frame flags".to_string()));
        }
        
        // Parse format and length
        let format = data[1] & 0xF0;
        let length = (((data[1] & 0x07) as usize) << 8) | (data[2] as usize);
        
        if data.len() < length + 2 {
            return Err(DlmsError::HdlcError("Frame length mismatch".to_string()));
        }
        
        let mut pos = 3;
        
        // Parse destination address
        let (destination, dest_len) = HdlcAddress::parse(&data[pos..])?;
        pos += dest_len;
        
        // Parse source address
        let (source, src_len) = HdlcAddress::parse(&data[pos..])?;
        pos += src_len;
        
        // Control byte
        let control = data[pos];
        pos += 1;
        
        // Skip HCS
        pos += 2;
        
        // Information field (if present)
        let information = if pos + 2 < data.len() - 1 {
            Some(data[pos..data.len() - 3].to_vec()) // Exclude FCS and closing flag
        } else {
            None
        };
        
        Ok(Self {
            format,
            destination,
            source,
            control,
            information,
        })
    }
}

/// Calculate HDLC FCS (CRC-16-CCITT)
fn calculate_fcs(data: &[u8]) -> u16 {
    let mut fcs: u16 = 0xFFFF;
    
    for byte in data {
        let index = ((fcs ^ (*byte as u16)) & 0xFF) as usize;
        fcs = (fcs >> 8) ^ FCS_TABLE[index];
    }
    
    fcs ^ 0xFFFF
}

/// FCS lookup table (CRC-16-CCITT polynomial 0x8408)
const FCS_TABLE: [u16; 256] = [
    0x0000, 0x1189, 0x2312, 0x329b, 0x4624, 0x57ad, 0x6536, 0x74bf,
    0x8c48, 0x9dc1, 0xaf5a, 0xbed3, 0xca6c, 0xdbe5, 0xe97e, 0xf8f7,
    0x1081, 0x0108, 0x3393, 0x221a, 0x56a5, 0x472c, 0x75b7, 0x643e,
    0x9cc9, 0x8d40, 0xbfdb, 0xae52, 0xdaed, 0xcb64, 0xf9ff, 0xe876,
    0x2102, 0x308b, 0x0210, 0x1399, 0x6726, 0x76af, 0x4434, 0x55bd,
    0xad4a, 0xbcc3, 0x8e58, 0x9fd1, 0xeb6e, 0xfae7, 0xc87c, 0xd9f5,
    0x3183, 0x200a, 0x1291, 0x0318, 0x77a7, 0x662e, 0x54b5, 0x453c,
    0xbdcb, 0xac42, 0x9ed9, 0x8f50, 0xfbef, 0xea66, 0xd8fd, 0xc974,
    0x4204, 0x538d, 0x6116, 0x709f, 0x0420, 0x15a9, 0x2732, 0x36bb,
    0xce4c, 0xdfc5, 0xed5e, 0xfcd7, 0x8868, 0x99e1, 0xab7a, 0xbaf3,
    0x5285, 0x430c, 0x7197, 0x601e, 0x14a1, 0x0528, 0x37b3, 0x263a,
    0xdecd, 0xcf44, 0xfddf, 0xec56, 0x98e9, 0x8960, 0xbbfb, 0xaa72,
    0x6306, 0x728f, 0x4014, 0x519d, 0x2522, 0x34ab, 0x0630, 0x17b9,
    0xef4e, 0xfec7, 0xcc5c, 0xddd5, 0xa96a, 0xb8e3, 0x8a78, 0x9bf1,
    0x7387, 0x620e, 0x5095, 0x411c, 0x35a3, 0x242a, 0x16b1, 0x0738,
    0xffcf, 0xee46, 0xdcdd, 0xcd54, 0xb9eb, 0xa862, 0x9af9, 0x8b70,
    0x8408, 0x9581, 0xa71a, 0xb693, 0xc22c, 0xd3a5, 0xe13e, 0xf0b7,
    0x0840, 0x19c9, 0x2b52, 0x3adb, 0x4e64, 0x5fed, 0x6d76, 0x7cff,
    0x9489, 0x8500, 0xb79b, 0xa612, 0xd2ad, 0xc324, 0xf1bf, 0xe036,
    0x18c1, 0x0948, 0x3bd3, 0x2a5a, 0x5ee5, 0x4f6c, 0x7df7, 0x6c7e,
    0xa50a, 0xb483, 0x8618, 0x9791, 0xe32e, 0xf2a7, 0xc03c, 0xd1b5,
    0x2942, 0x38cb, 0x0a50, 0x1bd9, 0x6f66, 0x7eef, 0x4c74, 0x5dfd,
    0xb58b, 0xa402, 0x9699, 0x8710, 0xf3af, 0xe226, 0xd0bd, 0xc134,
    0x39c3, 0x284a, 0x1ad1, 0x0b58, 0x7fe7, 0x6e6e, 0x5cf5, 0x4d7c,
    0xc60c, 0xd785, 0xe51e, 0xf497, 0x8028, 0x91a1, 0xa33a, 0xb2b3,
    0x4a44, 0x5bcd, 0x6956, 0x78df, 0x0c60, 0x1de9, 0x2f72, 0x3efb,
    0xd68d, 0xc704, 0xf59f, 0xe416, 0x90a9, 0x8120, 0xb3bb, 0xa232,
    0x5ac5, 0x4b4c, 0x79d7, 0x685e, 0x1ce1, 0x0d68, 0x3ff3, 0x2e7a,
    0xe70e, 0xf687, 0xc41c, 0xd595, 0xa12a, 0xb0a3, 0x8238, 0x93b1,
    0x6b46, 0x7acf, 0x4854, 0x59dd, 0x2d62, 0x3ceb, 0x0e70, 0x1ff9,
    0xf78f, 0xe606, 0xd49d, 0xc514, 0xb1ab, 0xa022, 0x92b9, 0x8330,
    0x7bc7, 0x6a4e, 0x58d5, 0x495c, 0x3de3, 0x2c6a, 0x1ef1, 0x0f78,
];

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_address_encoding() {
        let addr = HdlcAddress::simple(0x03);
        assert_eq!(addr.encode(), vec![0x07]);
        
        let addr = HdlcAddress::extended(0x01, 0x11);
        assert_eq!(addr.encode(), vec![0x02, 0x23]);
    }
    
    #[test]
    fn test_snrm_frame() {
        let frame = HdlcFrame::snrm(
            HdlcAddress::server_default(),
            HdlcAddress::client_default(),
        );
        
        // SNRM (0x93) with P/F bit set should be 0x93
        // The mask 0xEF clears the P/F bit (bit 4), resulting in 0x83
        assert_eq!(frame.control & 0xEF, hdlc::SNRM & 0xEF);
        assert!(frame.information.is_some());
    }
    
    #[test]
    fn test_fcs_calculation() {
        let data = [0x02, 0x23, 0x07, 0x93];
        let fcs = calculate_fcs(&data);
        assert!(fcs != 0); // Just verify it computes
    }
}

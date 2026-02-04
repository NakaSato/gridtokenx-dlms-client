//! DLMS APDU (Application Protocol Data Unit) Types
//!
//! Implements the xDLMS services: GET, SET, ACTION and Association handling.

use bytes::{BufMut, Bytes, BytesMut};
use crate::error::{DlmsError, Result};
use crate::cosem::obis::ObisCode;
use super::constants::{apdu, get_type, set_type, action_type, auth_mechanism, conformance};

/// Represents a DLMS APDU
#[derive(Debug, Clone)]
pub enum Apdu {
    /// Association Request (AARQ)
    AssociationRequest(AssociationRequest),
    /// Association Response (AARE)
    AssociationResponse(AssociationResponse),
    /// Release Request (RLRQ)
    ReleaseRequest,
    /// Release Response (RLRE)
    ReleaseResponse,
    /// GET Request
    GetRequest(GetRequest),
    /// GET Response
    GetResponse(GetResponse),
    /// SET Request
    SetRequest(SetRequest),
    /// SET Response
    SetResponse(SetResponse),
    /// ACTION Request
    ActionRequest(ActionRequest),
    /// ACTION Response
    ActionResponse(ActionResponse),
    /// Exception Response
    ExceptionResponse(ExceptionResponse),
}

impl Apdu {
    /// Parse an APDU from bytes
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() {
            return Err(DlmsError::ApduError("Empty APDU".to_string()));
        }
        
        match data[0] {
            apdu::AARE => Ok(Apdu::AssociationResponse(AssociationResponse::parse(data)?)),
            apdu::RLRE => Ok(Apdu::ReleaseResponse),
            apdu::GET_RESPONSE => Ok(Apdu::GetResponse(GetResponse::parse(data)?)),
            apdu::SET_RESPONSE => Ok(Apdu::SetResponse(SetResponse::parse(data)?)),
            apdu::ACTION_RESPONSE => Ok(Apdu::ActionResponse(ActionResponse::parse(data)?)),
            apdu::EXCEPTION_RESPONSE => Ok(Apdu::ExceptionResponse(ExceptionResponse::parse(data)?)),
            tag => Err(DlmsError::ApduError(format!("Unknown APDU tag: 0x{:02X}", tag))),
        }
    }
    
    /// Encode APDU to bytes
    pub fn encode(&self) -> Bytes {
        match self {
            Apdu::AssociationRequest(req) => req.encode(),
            Apdu::ReleaseRequest => encode_release_request(),
            Apdu::GetRequest(req) => req.encode(),
            Apdu::SetRequest(req) => req.encode(),
            Apdu::ActionRequest(req) => req.encode(),
            _ => Bytes::new(), // Responses are received, not sent
        }
    }
}

/// Association Request (AARQ) - Used to establish connection
#[derive(Debug, Clone)]
pub struct AssociationRequest {
    /// Application context (LN or SN referencing)
    pub application_context: ApplicationContext,
    /// Authentication mechanism
    pub auth_mechanism: u8,
    /// Authentication value (password or challenge)
    pub auth_value: Option<Vec<u8>>,
    /// Client system title (8 bytes)
    pub system_title: Option<[u8; 8]>,
    /// Proposed conformance
    pub conformance: u32,
    /// Maximum PDU size
    pub max_pdu_size: u16,
    /// Dedicated key (for ciphering)
    pub dedicated_key: Option<Vec<u8>>,
}

impl Default for AssociationRequest {
    fn default() -> Self {
        Self {
            application_context: ApplicationContext::LogicalName,
            auth_mechanism: auth_mechanism::NONE,
            auth_value: None,
            system_title: None,
            conformance: conformance::DEFAULT_CLIENT,
            max_pdu_size: 0xFFFF,
            dedicated_key: None,
        }
    }
}

impl AssociationRequest {
    /// Create a new association request with Low Level Security
    pub fn with_lls(password: &[u8]) -> Self {
        Self {
            auth_mechanism: auth_mechanism::LLS,
            auth_value: Some(password.to_vec()),
            ..Default::default()
        }
    }
    
    /// Create a new association request with High Level Security (GMAC)
    pub fn with_hls_gmac(system_title: [u8; 8], challenge: Vec<u8>) -> Self {
        Self {
            auth_mechanism: auth_mechanism::HLS_GMAC,
            auth_value: Some(challenge),
            system_title: Some(system_title),
            ..Default::default()
        }
    }
    
    /// Encode the AARQ to bytes
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(128);
        
        // Build the inner content first
        let mut content = BytesMut::with_capacity(128);
        
        // Application context name [A1]
        let ctx_oid = self.application_context.oid();
        content.put_u8(0xA1); // context tag
        content.put_u8((ctx_oid.len() + 2) as u8);
        content.put_u8(0x06); // OID tag
        content.put_u8(ctx_oid.len() as u8);
        content.extend_from_slice(&ctx_oid);
        
        // Sender ACSE requirements [8A] - for authentication
        if self.auth_mechanism != auth_mechanism::NONE {
            content.put_u8(0x8A);
            content.put_u8(0x02);
            content.put_u8(0x07);
            content.put_u8(0x80);
        }
        
        // Mechanism name [8B]
        if self.auth_mechanism != auth_mechanism::NONE {
            let mech_oid = mechanism_oid(self.auth_mechanism);
            content.put_u8(0x8B);
            content.put_u8(mech_oid.len() as u8);
            content.extend_from_slice(&mech_oid);
        }
        
        // Calling authentication value [AC]
        if let Some(ref auth_val) = self.auth_value {
            content.put_u8(0xAC);
            content.put_u8((auth_val.len() + 2) as u8);
            content.put_u8(0x80); // context tag for graphicString
            content.put_u8(auth_val.len() as u8);
            content.extend_from_slice(auth_val);
        }
        
        // User information [BE] - contains InitiateRequest
        let initiate_req = self.encode_initiate_request();
        content.put_u8(0xBE);
        content.put_u8((initiate_req.len() + 2) as u8);
        content.put_u8(0x04); // OCTET STRING
        content.put_u8(initiate_req.len() as u8);
        content.extend_from_slice(&initiate_req);
        
        // Now wrap with AARQ tag
        buf.put_u8(apdu::AARQ);
        encode_length(&mut buf, content.len());
        buf.extend_from_slice(&content);
        
        buf.freeze()
    }
    
    fn encode_initiate_request(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(32);
        
        // InitiateRequest tag
        buf.put_u8(0x01);
        
        // Dedicated key (optional) - not included for simplicity
        buf.put_u8(0x00);
        
        // Response allowed
        buf.put_u8(0x00);
        
        // Proposed quality of service (optional)
        buf.put_u8(0x00);
        
        // Proposed DLMS version number
        buf.put_u8(0x06);
        
        // Proposed conformance (tagged)
        buf.put_u8(0x5F);
        buf.put_u8(0x1F); // conformance tag
        buf.put_u8(0x04); // length
        buf.put_u8(0x00); // unused bits in bit string
        buf.put_u8(((self.conformance >> 16) & 0xFF) as u8);
        buf.put_u8(((self.conformance >> 8) & 0xFF) as u8);
        buf.put_u8((self.conformance & 0xFF) as u8);
        
        // Client max receive PDU size
        buf.put_u16(self.max_pdu_size);
        
        buf.freeze()
    }
}

/// Association Response (AARE)
#[derive(Debug, Clone)]
pub struct AssociationResponse {
    /// Result (0 = accepted)
    pub result: u8,
    /// Result source diagnostic
    pub diagnostic: u8,
    /// Responding authentication value (for HLS)
    pub auth_value: Option<Vec<u8>>,
    /// Negotiated conformance
    pub conformance: u32,
    /// Server max PDU size
    pub max_pdu_size: u16,
    /// Server system title
    pub system_title: Option<[u8; 8]>,
}

impl AssociationResponse {
    /// Parse AARE from bytes
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data[0] != apdu::AARE {
            return Err(DlmsError::ApduError("Invalid AARE tag".to_string()));
        }
        
        let mut response = AssociationResponse {
            result: 0,
            diagnostic: 0,
            auth_value: None,
            conformance: 0,
            max_pdu_size: 0,
            system_title: None,
        };
        
        // Skip tag and length
        let (_, content) = parse_tag_length(&data[1..])?;
        let mut pos = 0;
        
        while pos < content.len() {
            let tag = content[pos];
            pos += 1;
            
            match tag {
                0xA2 => {
                    // Result
                    let (len, _) = parse_length(&content[pos..])?;
                    pos += len;
                    if pos + 3 <= content.len() {
                        response.result = content[pos + 2];
                        pos += 3;
                    }
                }
                0xA3 => {
                    // Result source diagnostic
                    let (len, inner_len) = parse_length(&content[pos..])?;
                    pos += len;
                    if pos + inner_len <= content.len() {
                        // Parse nested structure to get diagnostic
                        let diag_content = &content[pos..pos + inner_len];
                        if diag_content.len() >= 5 {
                            response.diagnostic = diag_content[4];
                        }
                        pos += inner_len;
                    }
                }
                0xAC => {
                    // Responding authentication value
                    let (len, inner_len) = parse_length(&content[pos..])?;
                    pos += len;
                    if pos + inner_len <= content.len() {
                        let auth_content = &content[pos..pos + inner_len];
                        if auth_content.len() >= 2 {
                            let auth_len = auth_content[1] as usize;
                            if auth_content.len() >= 2 + auth_len {
                                response.auth_value = Some(auth_content[2..2 + auth_len].to_vec());
                            }
                        }
                        pos += inner_len;
                    }
                }
                0xBE => {
                    // User information (contains InitiateResponse or ConfirmedServiceError)
                    let (len, inner_len) = parse_length(&content[pos..])?;
                    pos += len;
                    if pos + inner_len <= content.len() {
                        let user_info = &content[pos..pos + inner_len];
                        response.parse_user_information(user_info)?;
                        pos += inner_len;
                    }
                }
                _ => {
                    // Skip unknown tags
                    let (len, inner_len) = parse_length(&content[pos..])?;
                    pos += len + inner_len;
                }
            }
        }
        
        Ok(response)
    }
    
    fn parse_user_information(&mut self, data: &[u8]) -> Result<()> {
        // User-information is OCTET STRING containing InitiateResponse
        if data.len() < 4 {
            return Ok(());
        }
        
        // Skip OCTET STRING tag and length
        let pos = if data[0] == 0x04 {
            2
        } else {
            0
        };
        
        if pos >= data.len() {
            return Ok(());
        }
        
        // Check for InitiateResponse (tag 0x08)
        if data[pos] == 0x08 {
            let inner = &data[pos + 1..];
            if inner.len() >= 7 {
                // Parse conformance at offset
                // Format: negotiated-quality-of-service(opt), dlms-version, conformance, max-pdu
                let mut offset = 0;
                
                // Skip optional fields
                if inner[offset] != 0x5F {
                    offset += 1;
                }
                
                // Find conformance block (tag 0x5F 0x1F)
                while offset + 7 <= inner.len() {
                    if inner[offset] == 0x5F && inner[offset + 1] == 0x1F {
                        offset += 3; // Skip tag and length
                        self.conformance = ((inner[offset + 1] as u32) << 16)
                            | ((inner[offset + 2] as u32) << 8)
                            | (inner[offset + 3] as u32);
                        offset += 4;
                        
                        // Max PDU size
                        if offset + 2 <= inner.len() {
                            self.max_pdu_size = ((inner[offset] as u16) << 8) | (inner[offset + 1] as u16);
                        }
                        break;
                    }
                    offset += 1;
                }
            }
        }
        
        Ok(())
    }
    
    /// Check if association was accepted
    pub fn is_accepted(&self) -> bool {
        self.result == 0
    }
}

/// GET Request
#[derive(Debug, Clone)]
pub struct GetRequest {
    /// Request type (Normal, Next, WithList)
    pub request_type: u8,
    /// Invoke ID for matching response
    pub invoke_id: u8,
    /// COSEM class ID
    pub class_id: u16,
    /// Instance (OBIS code)
    pub obis: ObisCode,
    /// Attribute index
    pub attribute_id: u8,
    /// Selective access descriptor (optional)
    pub access_selection: Option<Vec<u8>>,
}

impl GetRequest {
    /// Create a GET request for a register value
    pub fn new(obis: ObisCode, class_id: u16, attribute_id: u8) -> Self {
        Self {
            request_type: get_type::NORMAL,
            invoke_id: 1,
            class_id,
            obis,
            attribute_id,
            access_selection: None,
        }
    }
    
    /// Create a GET request for register value (attribute 2)
    pub fn for_register(obis: ObisCode) -> Self {
        Self::new(obis, 3, 2) // Class 3 = Register, Attribute 2 = value
    }
    
    /// Encode to bytes
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(32);
        
        buf.put_u8(apdu::GET_REQUEST);
        buf.put_u8(self.request_type);
        buf.put_u8(self.invoke_id);
        
        match self.request_type {
            get_type::NORMAL => {
                // Cosem-Attribute-Descriptor
                buf.put_u16(self.class_id);
                buf.extend_from_slice(&self.obis.to_bytes());
                buf.put_u8(self.attribute_id);
                
                // Access selection (0 = absent)
                buf.put_u8(0x00);
            }
            get_type::NEXT => {
                // Block number would go here
                buf.put_u32(0);
            }
            _ => {}
        }
        
        buf.freeze()
    }
}

/// GET Response
#[derive(Debug, Clone)]
pub struct GetResponse {
    /// Response type
    pub response_type: u8,
    /// Invoke ID
    pub invoke_id: u8,
    /// Result (data or error)
    pub result: GetDataResult,
}

/// Result of a GET operation
#[derive(Debug, Clone)]
pub enum GetDataResult {
    /// Successful data retrieval
    Data(Vec<u8>),
    /// Data access error
    Error(u8),
    /// Block transfer data
    DataBlock {
        last_block: bool,
        block_number: u32,
        data: Vec<u8>,
    },
}

impl GetResponse {
    /// Parse GET response from bytes
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 4 || data[0] != apdu::GET_RESPONSE {
            return Err(DlmsError::ApduError("Invalid GET response".to_string()));
        }
        
        let response_type = data[1];
        let invoke_id = data[2];
        
        let result = match response_type {
            0x01 => {
                // Get-Response-Normal
                if data[3] == 0x00 {
                    // Data
                    GetDataResult::Data(data[4..].to_vec())
                } else {
                    // Data-Access-Result
                    GetDataResult::Error(data[4])
                }
            }
            0x02 => {
                // Get-Response-With-Datablock
                let last_block = data[3] != 0;
                let block_number = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                let result_tag = data[8];
                
                if result_tag == 0x00 {
                    let len = data[9] as usize; // Simplified - doesn't handle long lengths
                    GetDataResult::DataBlock {
                        last_block,
                        block_number,
                        data: data[10..10 + len].to_vec(),
                    }
                } else {
                    GetDataResult::Error(data[9])
                }
            }
            _ => {
                return Err(DlmsError::ApduError(format!(
                    "Unknown GET response type: 0x{:02X}",
                    response_type
                )));
            }
        };
        
        Ok(Self {
            response_type,
            invoke_id,
            result,
        })
    }
}

/// SET Request
#[derive(Debug, Clone)]
pub struct SetRequest {
    /// Request type
    pub request_type: u8,
    /// Invoke ID
    pub invoke_id: u8,
    /// COSEM class ID
    pub class_id: u16,
    /// OBIS code
    pub obis: ObisCode,
    /// Attribute index
    pub attribute_id: u8,
    /// Data to set
    pub data: Vec<u8>,
}

impl SetRequest {
    /// Create a new SET request
    pub fn new(obis: ObisCode, class_id: u16, attribute_id: u8, data: Vec<u8>) -> Self {
        Self {
            request_type: set_type::NORMAL,
            invoke_id: 1,
            class_id,
            obis,
            attribute_id,
            data,
        }
    }
    
    /// Encode to bytes
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(32 + self.data.len());
        
        buf.put_u8(apdu::SET_REQUEST);
        buf.put_u8(self.request_type);
        buf.put_u8(self.invoke_id);
        
        // Cosem-Attribute-Descriptor
        buf.put_u16(self.class_id);
        buf.extend_from_slice(&self.obis.to_bytes());
        buf.put_u8(self.attribute_id);
        
        // Access selection (0 = absent)
        buf.put_u8(0x00);
        
        // Data
        buf.extend_from_slice(&self.data);
        
        buf.freeze()
    }
}

/// SET Response
#[derive(Debug, Clone)]
pub struct SetResponse {
    /// Response type
    pub response_type: u8,
    /// Invoke ID
    pub invoke_id: u8,
    /// Result code (0 = success)
    pub result: u8,
}

impl SetResponse {
    /// Parse SET response
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 4 || data[0] != apdu::SET_RESPONSE {
            return Err(DlmsError::ApduError("Invalid SET response".to_string()));
        }
        
        Ok(Self {
            response_type: data[1],
            invoke_id: data[2],
            result: data[3],
        })
    }
    
    /// Check if SET was successful
    pub fn is_success(&self) -> bool {
        self.result == 0
    }
}

/// ACTION Request
#[derive(Debug, Clone)]
pub struct ActionRequest {
    /// Request type
    pub request_type: u8,
    /// Invoke ID
    pub invoke_id: u8,
    /// COSEM class ID
    pub class_id: u16,
    /// OBIS code
    pub obis: ObisCode,
    /// Method index
    pub method_id: u8,
    /// Method parameters (optional)
    pub parameters: Option<Vec<u8>>,
}

impl ActionRequest {
    /// Create a new ACTION request
    pub fn new(obis: ObisCode, class_id: u16, method_id: u8) -> Self {
        Self {
            request_type: action_type::NORMAL,
            invoke_id: 1,
            class_id,
            obis,
            method_id,
            parameters: None,
        }
    }
    
    /// Encode to bytes
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(32);
        
        buf.put_u8(apdu::ACTION_REQUEST);
        buf.put_u8(self.request_type);
        buf.put_u8(self.invoke_id);
        
        // Cosem-Method-Descriptor
        buf.put_u16(self.class_id);
        buf.extend_from_slice(&self.obis.to_bytes());
        buf.put_u8(self.method_id);
        
        // Method invocation parameters
        if let Some(ref params) = self.parameters {
            buf.put_u8(0x01); // present
            buf.extend_from_slice(params);
        } else {
            buf.put_u8(0x00); // absent
        }
        
        buf.freeze()
    }
}

/// ACTION Response
#[derive(Debug, Clone)]
pub struct ActionResponse {
    /// Response type
    pub response_type: u8,
    /// Invoke ID
    pub invoke_id: u8,
    /// Result code
    pub result: u8,
    /// Return data (optional)
    pub return_data: Option<Vec<u8>>,
}

impl ActionResponse {
    /// Parse ACTION response
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 4 || data[0] != apdu::ACTION_RESPONSE {
            return Err(DlmsError::ApduError("Invalid ACTION response".to_string()));
        }
        
        let return_data = if data.len() > 4 && data[4] == 0x01 {
            Some(data[5..].to_vec())
        } else {
            None
        };
        
        Ok(Self {
            response_type: data[1],
            invoke_id: data[2],
            result: data[3],
            return_data,
        })
    }
}

/// Exception Response
#[derive(Debug, Clone)]
pub struct ExceptionResponse {
    /// State error
    pub state_error: u8,
    /// Service error
    pub service_error: u8,
}

impl ExceptionResponse {
    /// Parse exception response
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 3 || data[0] != apdu::EXCEPTION_RESPONSE {
            return Err(DlmsError::ApduError("Invalid exception response".to_string()));
        }
        
        Ok(Self {
            state_error: data[1],
            service_error: data[2],
        })
    }
}

/// Application context (LN or SN referencing)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationContext {
    /// Logical Name referencing (preferred)
    LogicalName,
    /// Short Name referencing (legacy)
    ShortName,
    /// LN with ciphering
    LogicalNameWithCiphering,
    /// SN with ciphering
    ShortNameWithCiphering,
}

impl ApplicationContext {
    /// Get OID bytes for this context
    pub fn oid(&self) -> Vec<u8> {
        // Base OID: 2.16.756.5.8.1 (DLMS UA)
        match self {
            Self::LogicalName => vec![0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01],
            Self::ShortName => vec![0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x02],
            Self::LogicalNameWithCiphering => vec![0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x03],
            Self::ShortNameWithCiphering => vec![0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x04],
        }
    }
}

/// Get the mechanism OID for the authentication type
fn mechanism_oid(mechanism: u8) -> Vec<u8> {
    // Base: 2.16.756.5.8.2.{mechanism}
    vec![0x60, 0x85, 0x74, 0x05, 0x08, 0x02, mechanism]
}

/// Encode release request
fn encode_release_request() -> Bytes {
    let mut buf = BytesMut::with_capacity(8);
    buf.put_u8(apdu::RLRQ);
    buf.put_u8(0x03);
    buf.put_u8(0x80); // reason tag
    buf.put_u8(0x01);
    buf.put_u8(0x00); // normal
    buf.freeze()
}

/// Encode length in ASN.1 format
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

/// Parse tag and length, return (bytes consumed for length, content)
fn parse_tag_length(data: &[u8]) -> Result<(usize, &[u8])> {
    let (len_bytes, content_len) = parse_length(data)?;
    let total = len_bytes + content_len;
    if data.len() < total {
        return Err(DlmsError::ApduError("Truncated data".to_string()));
    }
    Ok((len_bytes, &data[len_bytes..total]))
}

/// Parse ASN.1 length, return (bytes consumed, length value)
fn parse_length(data: &[u8]) -> Result<(usize, usize)> {
    if data.is_empty() {
        return Err(DlmsError::ApduError("Missing length".to_string()));
    }
    
    let first = data[0];
    if first < 128 {
        Ok((1, first as usize))
    } else if first == 0x81 {
        if data.len() < 2 {
            return Err(DlmsError::ApduError("Truncated length".to_string()));
        }
        Ok((2, data[1] as usize))
    } else if first == 0x82 {
        if data.len() < 3 {
            return Err(DlmsError::ApduError("Truncated length".to_string()));
        }
        Ok((3, ((data[1] as usize) << 8) | (data[2] as usize)))
    } else {
        Err(DlmsError::ApduError(format!("Unsupported length encoding: 0x{:02X}", first)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_encode_get_request() {
        let obis = ObisCode::new(1, 0, 1, 8, 0, 255);
        let req = GetRequest::for_register(obis);
        let encoded = req.encode();
        
        assert_eq!(encoded[0], apdu::GET_REQUEST);
        assert_eq!(encoded[1], get_type::NORMAL);
    }
    
    #[test]
    fn test_association_request_default() {
        let req = AssociationRequest::default();
        let encoded = req.encode();
        
        assert_eq!(encoded[0], apdu::AARQ);
    }
}

# GridTokenX DLMS Client

A Rust implementation of the **DLMS/COSEM** protocol (IEC 62056) for the GridTokenX Smart Grid Oracle Bridge.

## Overview

This library enables communication with utility-grade smart meters using the DLMS/COSEM protocol, the global standard for enterprise energy metering. It's designed to:

1. **Read** energy data from smart meters (consumption, generation, voltage, current)
2. **Sign** readings cryptographically for Solana blockchain submission
3. **Support** both serial (HDLC) and TCP/IP (wrapper) transports
4. **Implement** High Level Security (HLS) with AES-GCM-128 encryption

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      GridTokenX DLMS Client                      │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────────┐   ┌──────────────┐   ┌──────────────────────┐ │
│  │   DlmsClient │   │ OracleSigner │   │   Solana Oracle      │ │
│  │              │──▶│              │──▶│   Program            │ │
│  │  (Protocol)  │   │  (Signing)   │   │                      │ │
│  └──────────────┘   └──────────────┘   └──────────────────────┘ │
│         │                                                        │
│         ▼                                                        │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │                    Protocol Stack                         │   │
│  │  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────────┐  │   │
│  │  │  APDU   │  │  COSEM  │  │  HDLC/  │  │  AES-GCM    │  │   │
│  │  │ (xDLMS) │  │  (OBIS) │  │ Wrapper │  │  (Crypto)   │  │   │
│  │  └─────────┘  └─────────┘  └─────────┘  └─────────────┘  │   │
│  └──────────────────────────────────────────────────────────┘   │
│                              │                                   │
│                              ▼                                   │
│                     ┌──────────────┐                            │
│                     │ Smart Meter  │                            │
│                     │   (Server)   │                            │
│                     └──────────────┘                            │
└─────────────────────────────────────────────────────────────────┘
```

## Features

- **Full DLMS Protocol Support**
  - HDLC framing (IEC 62056-46) for serial communication
  - TCP/UDP wrapper (IEC 62056-47) for IP-based meters
  - xDLMS services: GET, SET, ACTION
  
- **COSEM Data Model**
  - Complete OBIS code library for electricity metering
  - A-XDR data type encoding/decoding
  - Interface classes (Register, Profile, Clock, etc.)
  
- **Security**
  - Low Level Security (LLS) - password authentication
  - High Level Security (HLS) - AES-GCM-128 encryption
  - HLS mechanisms: GMAC, SHA256
  
- **Oracle Integration**
  - Ed25519 signing for Solana
  - Merkle tree batching for bulk submissions
  - JSON serialization for API integration

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
gridtokenx-dlms-client = { git = "https://github.com/gridtokenx/dlms-client" }
```

## Quick Start

### Reading Energy Data

```rust
use gridtokenx_dlms_client::{DlmsClient, ObisCode, TransportConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Connect to meter
    let config = TransportConfig::tcp("192.168.1.100", 4059);
    let mut client = DlmsClient::new(config).await?;
    
    client.connect().await?;
    client.associate_lls(b"password").await?;
    
    // Read active energy import (total kWh consumed)
    let reading = client.get_register(ObisCode::ACTIVE_ENERGY_IMPORT).await?;
    println!("Energy: {:.3} {}", 
        reading.scaled_value.unwrap_or(0.0), 
        reading.unit_symbol()
    );
    
    // Read solar export
    let export = client.get_register(ObisCode::ACTIVE_ENERGY_EXPORT).await?;
    println!("Export: {:.3} kWh", export.scaled_value.unwrap_or(0.0));
    
    client.disconnect().await?;
    Ok(())
}
```

### Signing for Oracle

```rust
use gridtokenx_dlms_client::{DlmsClient, OracleSigner, TransportConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = TransportConfig::tcp("192.168.1.100", 4059);
    let mut client = DlmsClient::new(config).await?;
    
    client.connect().await?;
    client.associate_public().await?;
    
    // Read energy
    let energy = client.read_energy().await?;
    
    // Sign for Solana
    let signer = OracleSigner::from_keypair_file(
        "/path/to/keypair.json",
        "YourOracleProgramId"
    )?;
    
    let signed = signer.sign_reading(&energy)?;
    println!("{}", signed.to_json()?);
    
    client.disconnect().await?;
    Ok(())
}
```

## CLI Usage

```bash
# Build
cargo build --release

# Read meter information
./target/release/dlms-client -H 192.168.1.100 info

# Read energy registers
./target/release/dlms-client -H 192.168.1.100 -P password energy

# Read instantaneous values
./target/release/dlms-client -H 192.168.1.100 instant

# Read specific OBIS code
./target/release/dlms-client -H 192.168.1.100 read "1-0:1.8.0.255"

# Get complete snapshot as JSON
./target/release/dlms-client -H 192.168.1.100 snapshot --json

# Sign reading for oracle
./target/release/dlms-client -H 192.168.1.100 \
    --keypair /path/to/keypair.json \
    --program-id YourProgramId \
    sign --output reading.json
```

## Common OBIS Codes

| OBIS Code | Description | Unit |
|-----------|-------------|------|
| 1-0:1.8.0.255 | Active Energy Import (Total) | Wh |
| 1-0:2.8.0.255 | Active Energy Export (Solar) | Wh |
| 1-0:1.7.0.255 | Instantaneous Power Import | W |
| 1-0:32.7.0.255 | Instantaneous Voltage L1 | V |
| 1-0:31.7.0.255 | Instantaneous Current L1 | A |
| 1-0:14.7.0.255 | Frequency | Hz |

## Security Modes

### Public Client (No Authentication)
```rust
client.associate_public().await?;
```

### Low Level Security (Password)
```rust
client.associate_lls(b"password123").await?;
```

### High Level Security (AES-GCM-128)
```rust
client.associate_hls_gmac(
    system_title,      // 8 bytes
    block_cipher_key,  // 16 bytes  
    auth_key,          // 16 bytes
).await?;
```

## Project Structure

```
src/
├── lib.rs              # Library entry point
├── main.rs             # CLI binary
├── client.rs           # High-level DLMS client
├── error.rs            # Error types
├── oracle.rs           # Solana signing
├── protocol/
│   ├── mod.rs
│   ├── apdu.rs         # DLMS APDUs (GET/SET/ACTION)
│   ├── hdlc.rs         # HDLC framing
│   ├── wrapper.rs      # TCP/UDP wrapper
│   └── constants.rs    # Protocol constants
├── cosem/
│   ├── mod.rs
│   ├── obis.rs         # OBIS codes
│   ├── data.rs         # A-XDR data types
│   └── interface.rs    # Interface classes
├── transport/
│   ├── mod.rs
│   ├── tcp.rs          # TCP transport
│   └── config.rs       # Configuration
└── crypto/
    ├── mod.rs
    ├── gcm.rs          # AES-GCM cipher
    └── auth.rs         # HLS authentication
```

## Testing

```bash
# Run unit tests
cargo test

# Run with a simulated meter (requires simulator)
cargo test --features simulator
```

## References

- [IEC 62056](https://www.iec.ch) - DLMS/COSEM Standards
- [DLMS User Association](https://www.dlms.com) - Official Documentation
- [Gurux DLMS](https://www.gurux.fi/Gurux.DLMS) - Reference Implementation

## License

MIT License - See [LICENSE](LICENSE) for details.

## Contributing

Contributions welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) first.

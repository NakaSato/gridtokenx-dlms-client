//! Multi-Meter Support
//!
//! Allows reading from multiple smart meters in parallel using async tasks.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use tracing::{debug, info, warn, error};

use crate::client::DlmsClient;
use crate::cosem::interface::{EnergyReading, MeterSnapshot};
use crate::error::{DlmsError, Result};
use crate::transport::TransportConfig;

/// Configuration for a single meter
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeterConfig {
    /// Unique identifier for this meter
    pub id: String,
    /// Hostname or IP address
    pub host: String,
    /// Port number
    pub port: u16,
    /// Optional password for LLS authentication
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Connection timeout in seconds
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Optional description
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_timeout() -> u64 {
    30
}

impl MeterConfig {
    /// Create a new meter configuration
    pub fn new(id: impl Into<String>, host: impl Into<String>, port: u16) -> Self {
        Self {
            id: id.into(),
            host: host.into(),
            port,
            password: None,
            timeout_secs: default_timeout(),
            description: None,
        }
    }
    
    /// Set password for LLS authentication
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }
    
    /// Set connection timeout
    pub fn with_timeout(mut self, timeout_secs: u64) -> Self {
        self.timeout_secs = timeout_secs;
        self
    }
    
    /// Set description
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

/// Result from reading a single meter
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeterResult {
    /// Meter ID from config
    pub meter_id: String,
    /// Whether the read was successful
    pub success: bool,
    /// Error message if failed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Meter snapshot if successful
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<MeterSnapshot>,
    /// Energy reading if successful
    #[serde(skip_serializing_if = "Option::is_none")]
    pub energy: Option<EnergyReading>,
    /// Time taken for this read (milliseconds)
    pub duration_ms: u64,
    /// Timestamp of this reading
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

/// Aggregate result from reading multiple meters
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiMeterResult {
    /// Individual meter results
    pub results: Vec<MeterResult>,
    /// Number of successful reads
    pub success_count: usize,
    /// Number of failed reads
    pub failure_count: usize,
    /// Total time taken (milliseconds)
    pub total_duration_ms: u64,
    /// Timestamp when reading started
    pub started_at: chrono::DateTime<chrono::Utc>,
    /// Timestamp when reading completed
    pub completed_at: chrono::DateTime<chrono::Utc>,
}

impl MultiMeterResult {
    /// Get only successful results
    pub fn successful(&self) -> impl Iterator<Item = &MeterResult> {
        self.results.iter().filter(|r| r.success)
    }
    
    /// Get only failed results
    pub fn failed(&self) -> impl Iterator<Item = &MeterResult> {
        self.results.iter().filter(|r| !r.success)
    }
    
    /// Get total energy import across all meters
    pub fn total_import_kwh(&self) -> f64 {
        self.results.iter()
            .filter_map(|r| r.energy.as_ref())
            .map(|e| e.import_kwh())
            .sum()
    }
    
    /// Get total energy export across all meters
    pub fn total_export_kwh(&self) -> f64 {
        self.results.iter()
            .filter_map(|r| r.energy.as_ref())
            .map(|e| e.export_kwh())
            .sum()
    }
    
    /// Get result by meter ID
    pub fn get(&self, meter_id: &str) -> Option<&MeterResult> {
        self.results.iter().find(|r| r.meter_id == meter_id)
    }
}

/// Multi-meter reader for parallel meter reading
pub struct MultiMeterReader {
    /// Meter configurations
    meters: Vec<MeterConfig>,
    /// Maximum concurrent connections
    max_concurrent: usize,
}

impl MultiMeterReader {
    /// Create a new multi-meter reader
    pub fn new() -> Self {
        Self {
            meters: Vec::new(),
            max_concurrent: 10,
        }
    }
    
    /// Add a meter configuration
    pub fn add_meter(&mut self, config: MeterConfig) {
        self.meters.push(config);
    }
    
    /// Add multiple meter configurations
    pub fn add_meters(&mut self, configs: impl IntoIterator<Item = MeterConfig>) {
        self.meters.extend(configs);
    }
    
    /// Set maximum concurrent connections
    pub fn with_max_concurrent(mut self, max: usize) -> Self {
        self.max_concurrent = max.max(1);
        self
    }
    
    /// Load meter configurations from a JSON file
    pub async fn load_from_file(path: &PathBuf) -> Result<Self> {
        let content = tokio::fs::read_to_string(path).await
            .map_err(|e| DlmsError::ConnectionFailed(format!("Failed to read file: {}", e)))?;
        
        let meters: Vec<MeterConfig> = serde_json::from_str(&content)
            .map_err(|e| DlmsError::InvalidDataFormat(format!("Invalid JSON: {}", e)))?;
        
        let mut reader = Self::new();
        reader.add_meters(meters);
        Ok(reader)
    }
    
    /// Save meter configurations to a JSON file
    pub async fn save_to_file(&self, path: &PathBuf) -> Result<()> {
        let content = serde_json::to_string_pretty(&self.meters)
            .map_err(|e| DlmsError::InvalidDataFormat(format!("Serialize error: {}", e)))?;
        
        tokio::fs::write(path, content).await
            .map_err(|e| DlmsError::ConnectionFailed(format!("Failed to write file: {}", e)))?;
        
        Ok(())
    }
    
    /// Read all meters in parallel
    pub async fn read_all(&self) -> MultiMeterResult {
        let started_at = chrono::Utc::now();
        let start_time = Instant::now();
        
        info!("Starting parallel read of {} meters (max concurrent: {})", 
              self.meters.len(), self.max_concurrent);
        
        let mut join_set = JoinSet::new();
        let mut results = Vec::with_capacity(self.meters.len());
        let mut pending_meters: Vec<_> = self.meters.iter().cloned().collect();
        
        // Process meters with concurrency limit
        while !pending_meters.is_empty() || !join_set.is_empty() {
            // Start new tasks up to the concurrency limit
            while join_set.len() < self.max_concurrent && !pending_meters.is_empty() {
                let config = pending_meters.remove(0);
                join_set.spawn(Self::read_single_meter(config));
            }
            
            // Wait for at least one task to complete
            if let Some(result) = join_set.join_next().await {
                match result {
                    Ok(meter_result) => results.push(meter_result),
                    Err(e) => {
                        error!("Task join error: {}", e);
                    }
                }
            }
        }
        
        let completed_at = chrono::Utc::now();
        let total_duration_ms = start_time.elapsed().as_millis() as u64;
        
        let success_count = results.iter().filter(|r| r.success).count();
        let failure_count = results.len() - success_count;
        
        info!("Parallel read completed: {}/{} successful in {}ms", 
              success_count, results.len(), total_duration_ms);
        
        MultiMeterResult {
            results,
            success_count,
            failure_count,
            total_duration_ms,
            started_at,
            completed_at,
        }
    }
    
    /// Read energy from all meters
    pub async fn read_all_energy(&self) -> MultiMeterResult {
        let started_at = chrono::Utc::now();
        let start_time = Instant::now();
        
        info!("Starting parallel energy read of {} meters", self.meters.len());
        
        let mut join_set = JoinSet::new();
        let mut results = Vec::with_capacity(self.meters.len());
        let mut pending_meters: Vec<_> = self.meters.iter().cloned().collect();
        
        while !pending_meters.is_empty() || !join_set.is_empty() {
            while join_set.len() < self.max_concurrent && !pending_meters.is_empty() {
                let config = pending_meters.remove(0);
                join_set.spawn(Self::read_meter_energy(config));
            }
            
            if let Some(result) = join_set.join_next().await {
                match result {
                    Ok(meter_result) => results.push(meter_result),
                    Err(e) => {
                        error!("Task join error: {}", e);
                    }
                }
            }
        }
        
        let completed_at = chrono::Utc::now();
        let total_duration_ms = start_time.elapsed().as_millis() as u64;
        
        let success_count = results.iter().filter(|r| r.success).count();
        let failure_count = results.len() - success_count;
        
        MultiMeterResult {
            results,
            success_count,
            failure_count,
            total_duration_ms,
            started_at,
            completed_at,
        }
    }
    
    /// Read a single meter (full snapshot)
    async fn read_single_meter(config: MeterConfig) -> MeterResult {
        let meter_id = config.id.clone();
        let start_time = Instant::now();
        
        debug!("Reading meter {}: {}:{}", config.id, config.host, config.port);
        
        let result = Self::connect_and_read(&config).await;
        
        let duration_ms = start_time.elapsed().as_millis() as u64;
        
        match result {
            Ok(snapshot) => {
                info!("Meter {} read successful in {}ms", meter_id, duration_ms);
                MeterResult {
                    meter_id,
                    success: true,
                    error: None,
                    snapshot: Some(snapshot.clone()),
                    energy: Some(snapshot.energy),
                    duration_ms,
                    timestamp: chrono::Utc::now(),
                }
            }
            Err(e) => {
                warn!("Meter {} read failed: {}", meter_id, e);
                MeterResult {
                    meter_id,
                    success: false,
                    error: Some(e.to_string()),
                    snapshot: None,
                    energy: None,
                    duration_ms,
                    timestamp: chrono::Utc::now(),
                }
            }
        }
    }
    
    /// Read a single meter (energy only)
    async fn read_meter_energy(config: MeterConfig) -> MeterResult {
        let meter_id = config.id.clone();
        let start_time = Instant::now();
        
        debug!("Reading energy from meter {}: {}:{}", config.id, config.host, config.port);
        
        let result = Self::connect_and_read_energy(&config).await;
        
        let duration_ms = start_time.elapsed().as_millis() as u64;
        
        match result {
            Ok(energy) => {
                info!("Meter {} energy read successful in {}ms", meter_id, duration_ms);
                MeterResult {
                    meter_id,
                    success: true,
                    error: None,
                    snapshot: None,
                    energy: Some(energy),
                    duration_ms,
                    timestamp: chrono::Utc::now(),
                }
            }
            Err(e) => {
                warn!("Meter {} energy read failed: {}", meter_id, e);
                MeterResult {
                    meter_id,
                    success: false,
                    error: Some(e.to_string()),
                    snapshot: None,
                    energy: None,
                    duration_ms,
                    timestamp: chrono::Utc::now(),
                }
            }
        }
    }
    
    /// Connect to meter and read full snapshot
    async fn connect_and_read(config: &MeterConfig) -> Result<MeterSnapshot> {
        let transport_config = TransportConfig::tcp(&config.host, config.port)
            .with_io_timeout(Duration::from_secs(config.timeout_secs));
        
        let mut client = DlmsClient::new(transport_config).await?;
        
        // Connect with timeout
        tokio::time::timeout(
            Duration::from_secs(config.timeout_secs),
            client.connect()
        ).await
            .map_err(|_| DlmsError::ConnectionTimeout(config.timeout_secs * 1000))??;
        
        // Authenticate
        if let Some(ref password) = config.password {
            client.associate_lls(password.as_bytes()).await?;
        } else {
            client.associate_public().await?;
        }
        
        // Read snapshot
        let snapshot = client.get_snapshot().await?;
        
        // Disconnect
        let _ = client.disconnect().await;
        
        Ok(snapshot)
    }
    
    /// Connect to meter and read only energy
    async fn connect_and_read_energy(config: &MeterConfig) -> Result<EnergyReading> {
        let transport_config = TransportConfig::tcp(&config.host, config.port)
            .with_io_timeout(Duration::from_secs(config.timeout_secs));
        
        let mut client = DlmsClient::new(transport_config).await?;
        
        // Connect with timeout
        tokio::time::timeout(
            Duration::from_secs(config.timeout_secs),
            client.connect()
        ).await
            .map_err(|_| DlmsError::ConnectionTimeout(config.timeout_secs * 1000))??;
        
        // Authenticate
        if let Some(ref password) = config.password {
            client.associate_lls(password.as_bytes()).await?;
        } else {
            client.associate_public().await?;
        }
        
        // Read energy
        let energy = client.read_energy().await?;
        
        // Disconnect
        let _ = client.disconnect().await;
        
        Ok(energy)
    }
    
    /// Get list of configured meters
    pub fn meters(&self) -> &[MeterConfig] {
        &self.meters
    }
    
    /// Get number of configured meters
    pub fn len(&self) -> usize {
        self.meters.len()
    }
    
    /// Check if no meters are configured
    pub fn is_empty(&self) -> bool {
        self.meters.is_empty()
    }
}

impl Default for MultiMeterReader {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_meter_config() {
        let config = MeterConfig::new("meter1", "192.168.1.100", 4059)
            .with_password("secret")
            .with_timeout(60)
            .with_description("Test meter");
        
        assert_eq!(config.id, "meter1");
        assert_eq!(config.host, "192.168.1.100");
        assert_eq!(config.port, 4059);
        assert_eq!(config.password, Some("secret".to_string()));
        assert_eq!(config.timeout_secs, 60);
        assert_eq!(config.description, Some("Test meter".to_string()));
    }
    
    #[test]
    fn test_multi_meter_reader() {
        let mut reader = MultiMeterReader::new();
        assert!(reader.is_empty());
        
        reader.add_meter(MeterConfig::new("m1", "10.0.0.1", 4059));
        reader.add_meter(MeterConfig::new("m2", "10.0.0.2", 4059));
        
        assert_eq!(reader.len(), 2);
        assert!(!reader.is_empty());
        
        let meters = reader.meters();
        assert_eq!(meters[0].id, "m1");
        assert_eq!(meters[1].id, "m2");
    }
    
    #[test]
    fn test_multi_meter_result() {
        let result1 = MeterResult {
            meter_id: "m1".to_string(),
            success: true,
            error: None,
            snapshot: None,
            energy: Some(EnergyReading::new(100_000, 10_000, "m1".to_string())),
            duration_ms: 100,
            timestamp: chrono::Utc::now(),
        };
        
        let result2 = MeterResult {
            meter_id: "m2".to_string(),
            success: false,
            error: Some("Connection failed".to_string()),
            snapshot: None,
            energy: None,
            duration_ms: 5000,
            timestamp: chrono::Utc::now(),
        };
        
        let multi = MultiMeterResult {
            results: vec![result1, result2],
            success_count: 1,
            failure_count: 1,
            total_duration_ms: 5100,
            started_at: chrono::Utc::now(),
            completed_at: chrono::Utc::now(),
        };
        
        assert_eq!(multi.successful().count(), 1);
        assert_eq!(multi.failed().count(), 1);
        assert!(multi.total_import_kwh() > 0.0);
        assert!(multi.get("m1").is_some());
        assert!(multi.get("m2").is_some());
        assert!(multi.get("m3").is_none());
    }
    
    #[test]
    fn test_config_serialization() {
        let config = MeterConfig::new("meter1", "192.168.1.100", 4059)
            .with_password("secret");
        
        let json = serde_json::to_string(&config).unwrap();
        let parsed: MeterConfig = serde_json::from_str(&json).unwrap();
        
        assert_eq!(parsed.id, config.id);
        assert_eq!(parsed.host, config.host);
        assert_eq!(parsed.port, config.port);
        assert_eq!(parsed.password, config.password);
    }
}

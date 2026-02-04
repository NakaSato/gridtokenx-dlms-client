//! Integration Tests for DLMS Client
//!
//! Tests the client against the simulator.

use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;
use tokio::time::sleep;

use gridtokenx_dlms_client::{
    DlmsClient, TransportConfig, ObisCode,
    SimulatorServer, SimulatorConfig,
    simulator::meter_data::{SimulatedMeter, MeterProfile},
};

// Counter for unique port allocation per test
static PORT_COUNTER: AtomicU16 = AtomicU16::new(0);

/// Test helper to start simulator on a unique port
async fn start_test_simulator() -> (SimulatorServer, u16) {
    // Get unique port by incrementing counter
    let offset = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let port = 14100 + offset;
    
    let config = SimulatorConfig {
        port,
        use_hdlc: false,
        lls_password: Some("testpass".to_string()),
        verbose: false,
        tick_interval_ms: 100,
        ..Default::default()
    };
    
    let profile = MeterProfile {
        serial_number: "TEST001".to_string(),
        initial_import_wh: 1_000_000,
        initial_export_wh: 500_000,
        ..Default::default()
    };
    
    let meter = SimulatedMeter::with_profile(profile);
    let server = SimulatorServer::with_meter(config, meter);
    
    (server, port)
}

#[tokio::test]
async fn test_client_connect_disconnect() {
    let (mut server, port) = start_test_simulator().await;
    
    // Start server in background
    let server_task = tokio::spawn(async move {
        let _ = server.start().await;
    });
    
    // Give server time to start
    sleep(Duration::from_millis(100)).await;
    
    // Connect client
    let config = TransportConfig::tcp("127.0.0.1", port);
    let client_result = DlmsClient::new(config).await;
    
    assert!(client_result.is_ok(), "Failed to create client");
    
    let mut client = client_result.unwrap();
    let connect_result = client.connect().await;
    
    assert!(connect_result.is_ok(), "Failed to connect: {:?}", connect_result.err());
    
    // Disconnect
    let disconnect_result = client.disconnect().await;
    assert!(disconnect_result.is_ok());
    
    server_task.abort();
}

#[tokio::test]
async fn test_public_association() {
    let (mut server, port) = start_test_simulator().await;
    
    let server_task = tokio::spawn(async move {
        let _ = server.start().await;
    });
    
    sleep(Duration::from_millis(100)).await;
    
    let config = TransportConfig::tcp("127.0.0.1", port);
    let mut client = DlmsClient::new(config).await.unwrap();
    
    client.connect().await.unwrap();
    
    let assoc_result = client.associate_public().await;
    assert!(assoc_result.is_ok(), "Public association failed: {:?}", assoc_result.err());
    
    client.disconnect().await.ok();
    server_task.abort();
}

#[tokio::test]
async fn test_lls_association() {
    let (mut server, port) = start_test_simulator().await;
    
    let server_task = tokio::spawn(async move {
        let _ = server.start().await;
    });
    
    sleep(Duration::from_millis(100)).await;
    
    let config = TransportConfig::tcp("127.0.0.1", port);
    let mut client = DlmsClient::new(config).await.unwrap();
    
    client.connect().await.unwrap();
    
    // Test with correct password
    let assoc_result = client.associate_lls(b"testpass").await;
    assert!(assoc_result.is_ok(), "LLS association failed: {:?}", assoc_result.err());
    
    client.disconnect().await.ok();
    server_task.abort();
}

#[tokio::test]
async fn test_read_energy_registers() {
    let (mut server, port) = start_test_simulator().await;
    
    let server_task = tokio::spawn(async move {
        let _ = server.start().await;
    });
    
    sleep(Duration::from_millis(100)).await;
    
    let config = TransportConfig::tcp("127.0.0.1", port);
    let mut client = DlmsClient::new(config).await.unwrap();
    
    client.connect().await.unwrap();
    client.associate_public().await.unwrap();
    
    // Read import energy
    let reading = client.get_register(ObisCode::ACTIVE_ENERGY_IMPORT).await;
    assert!(reading.is_ok(), "Failed to read import energy: {:?}", reading.err());
    
    let reading = reading.unwrap();
    println!("Import energy: {:?}", reading.value);
    
    // Read export energy
    let reading = client.get_register(ObisCode::ACTIVE_ENERGY_EXPORT).await;
    assert!(reading.is_ok(), "Failed to read export energy");
    
    client.disconnect().await.ok();
    server_task.abort();
}

#[tokio::test]
async fn test_read_instantaneous_values() {
    let (mut server, port) = start_test_simulator().await;
    
    let server_task = tokio::spawn(async move {
        let _ = server.start().await;
    });
    
    sleep(Duration::from_millis(100)).await;
    
    let config = TransportConfig::tcp("127.0.0.1", port);
    let mut client = DlmsClient::new(config).await.unwrap();
    
    client.connect().await.unwrap();
    client.associate_public().await.unwrap();
    
    // Read voltage
    let reading = client.get_register(ObisCode::VOLTAGE_L1).await;
    assert!(reading.is_ok(), "Failed to read voltage: {:?}", reading.err());
    
    // Read current
    let reading = client.get_register(ObisCode::CURRENT_L1).await;
    assert!(reading.is_ok(), "Failed to read current");
    
    // Read power
    let reading = client.get_register(ObisCode::ACTIVE_POWER_PLUS).await;
    assert!(reading.is_ok(), "Failed to read power");
    
    client.disconnect().await.ok();
    server_task.abort();
}

#[tokio::test]
async fn test_read_meter_info() {
    let (mut server, port) = start_test_simulator().await;
    
    let server_task = tokio::spawn(async move {
        let _ = server.start().await;
    });
    
    sleep(Duration::from_millis(100)).await;
    
    let config = TransportConfig::tcp("127.0.0.1", port);
    let mut client = DlmsClient::new(config).await.unwrap();
    
    client.connect().await.unwrap();
    client.associate_public().await.unwrap();
    
    // Read serial number
    let reading = client.get_register(ObisCode::METER_SERIAL).await;
    assert!(reading.is_ok(), "Failed to read serial: {:?}", reading.err());
    
    client.disconnect().await.ok();
    server_task.abort();
}

#[tokio::test]
async fn test_relay_control() {
    let (mut server, port) = start_test_simulator().await;
    let meter = server.meter();
    
    let server_task = tokio::spawn(async move {
        let _ = server.start().await;
    });
    
    sleep(Duration::from_millis(100)).await;
    
    // Verify initial relay state
    assert!(meter.get_relay_state(), "Initial relay state should be ON");
    
    let config = TransportConfig::tcp("127.0.0.1", port);
    let mut client = DlmsClient::new(config).await.unwrap();
    
    client.connect().await.unwrap();
    client.associate_public().await.unwrap();
    
    // Execute disconnect action (class 70 = disconnect control)
    let result = client.action(ObisCode::DISCONNECT_CONTROL, 70, 1, None).await;
    assert!(result.is_ok(), "Disconnect action failed: {:?}", result.err());
    
    // Verify relay is now off
    sleep(Duration::from_millis(50)).await;
    assert!(!meter.get_relay_state(), "Relay should be OFF after disconnect");
    
    // Execute reconnect action
    let result = client.action(ObisCode::DISCONNECT_CONTROL, 70, 2, None).await;
    assert!(result.is_ok(), "Reconnect action failed");
    
    // Verify relay is back on
    sleep(Duration::from_millis(50)).await;
    assert!(meter.get_relay_state(), "Relay should be ON after reconnect");
    
    client.disconnect().await.ok();
    server_task.abort();
}

//! DLMS Meter Simulator
//!
//! A simulated smart meter server for testing the DLMS client without real hardware.

pub mod server;
pub mod meter_data;

pub use server::{SimulatorServer, SimulatorConfig};
pub use meter_data::{SimulatedMeter, MeterProfile};

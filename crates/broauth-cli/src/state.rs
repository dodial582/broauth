use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::BroAuthError;
use crate::registration::StoredState;

/// Everything actually persisted to ~/.broauth/dev-state.json - a superset
/// of `StoredState` (which is exactly what `complete_registration`'s given
/// signature returns) plus the two additional pieces of state (`server_config`,
/// `device_seed`) that only exist because this demo has no real server
/// process or device-local secure storage to hold them separately.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevState {
    pub server_config: Vec<u8>,
    pub device_seed: [u8; 32],
    #[serde(flatten)]
    pub stored: StoredState,
}

fn state_file_path() -> Result<PathBuf, BroAuthError> {
    let home = std::env::var("HOME").map_err(|_| {
        BroAuthError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "HOME environment variable is not set",
        ))
    })?;
    Ok(PathBuf::from(home).join(".broauth").join("dev-state.json"))
}

pub fn load() -> Result<DevState, BroAuthError> {
    let path = state_file_path()?;
    let bytes = fs::read(&path)?;
    let state = serde_json::from_slice(&bytes)?;
    Ok(state)
}

pub fn exists() -> Result<bool, BroAuthError> {
    Ok(state_file_path()?.exists())
}

// DEV ONLY — replace with server HTTP in v0.2
pub fn save(state: &DevState) -> Result<(), BroAuthError> {
    let path = state_file_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(state)?;
    fs::write(&path, bytes)?;
    Ok(())
}

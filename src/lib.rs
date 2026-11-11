//! Verified local patches for explicitly supported Antigravity builds.

pub mod app;
pub mod cli_patch;
pub mod context;
pub mod discovery;
pub mod pclntab;
pub mod profile;
pub mod transaction;

pub use context::ContextSize;

#[derive(Debug)]
pub struct PatchResult {
    pub bytes: Vec<u8>,
    pub changes: Vec<String>,
}

pub fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

use alloc::vec::Vec;

use alloc::collections::BTreeMap;
use alloc::string::String;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Global {
    pub tx_version: u32,
    pub version_group_id: u32,
    pub consensus_branch_id: u32,
    pub fallback_lock_time: Option<u32>,
    pub expiry_height: u32,
    pub coin_type: u32,
    pub tx_modifiable: u8,
    pub proprietary: BTreeMap<String, Vec<u8>>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Zip32Derivation {
    pub seed_fingerprint: [u8; 32],
    pub derivation_path: Vec<u32>,
}

impl Zip32Derivation {
    pub fn to_derivation_path(&self) -> Vec<u32> {
        self.derivation_path.clone()
    }
}

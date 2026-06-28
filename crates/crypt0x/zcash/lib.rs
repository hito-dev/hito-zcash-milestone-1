//! Zcash transaction parsing and signing support.

#![no_std]

extern crate alloc;

pub mod encoding;
pub mod error;
pub mod orchard;
pub mod pczt;
pub mod primitives;
pub mod signer;
pub mod spec;
pub mod zip244;
pub mod zip32;

pub use error::{Error, Result};

pub mod zcash {
    pub use crate::{
        encoding, error, orchard, pczt, primitives, signer, spec, zip244, zip32, Error, Result,
    };
}

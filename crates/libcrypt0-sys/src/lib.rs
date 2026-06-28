// For now this is a dummy for running tests using `cargo test` in this crate
#![no_std]
#[allow(dead_code)]
mod ffi;
extern crate alloc;
pub(crate) const CRYPT0_OK: i32 = 0;
#[derive(Debug)]
pub enum CryptoError {
    InvalidSeed,
    DerivationError,
    AddressEncodeError,
    CryptoError,
    Base64DecodingError,
    Base64EncodingError,
}

pub mod bip32;
pub mod hex;
pub mod secp256k1;
pub mod sha;
pub mod blake2b;
pub mod base64;
pub mod rng;
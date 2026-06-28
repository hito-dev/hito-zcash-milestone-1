use alloc::string::String;
use alloc::vec::Vec;
use base64ct::{Base64, Encoding};
use crate::CryptoError;

const MAX_BASE64_LEN: usize = 8192;

pub fn decode(base64_data: &str) -> Result<Vec<u8>, CryptoError> {
    let mut buf = [0u8; MAX_BASE64_LEN * 2]; // Base64 expansion ratio
    //log_info!("Decoding base64 data: {}", base64_data);
    let encoded = Base64::decode(base64_data.as_bytes(), &mut buf)
        .map_err(|_| CryptoError::Base64DecodingError)?;
    //log_info!("Decoded base64 length: {}", encoded.len());
    Ok(encoded.to_vec())
}

pub fn encode(data: &[u8]) -> Result<String, CryptoError> {
    let mut buf = [0u8; MAX_BASE64_LEN * 2]; // Base64 expansion ratio
    let encoded = Base64::encode(data, &mut buf)
        .map_err(|_| CryptoError::Base64EncodingError)?;
    Ok(String::from(encoded))
}
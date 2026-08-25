use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::{BufMut, Bytes, BytesMut};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, KeyInit, TryKeyInit},
    DecapsulationKey512, DecapsulationKey768, EncapsulationKey512, EncapsulationKey768,
    MlKem512, MlKem768,
};
use thiserror::Error;

pub struct MlKemKeypair {
    pub private_key: String,
    pub public_key: String,
}

#[derive(Debug, Error)]
pub enum PqcError {
    #[error("invalid ML-KEM key encoding")]
    InvalidKeyEncoding,
    #[error("invalid ML-KEM key")]
    InvalidKey,
    #[error("missing ML-KEM ciphertext")]
    MissingCiphertext,
    #[error("ML-KEM ciphertext length mismatch: expected {expected}, got {actual}")]
    CiphertextLength { expected: usize, actual: usize },
    #[error("ML-KEM decapsulation failed")]
    Decapsulation,
}

pub fn generate_ml512_keypair() -> MlKemKeypair {
    let (private, public) = MlKem512::generate_keypair();
    MlKemKeypair {
        private_key: STANDARD.encode(private.to_bytes()),
        public_key: STANDARD.encode(public.to_bytes()),
    }
}

pub fn generate_ml768_keypair() -> MlKemKeypair {
    let (private, public) = MlKem768::generate_keypair();
    MlKemKeypair {
        private_key: STANDARD.encode(private.to_bytes()),
        public_key: STANDARD.encode(public.to_bytes()),
    }
}

fn decode_key(encoded: &str) -> Result<Vec<u8>, PqcError> {
    STANDARD
        .decode(encoded)
        .map_err(|_| PqcError::InvalidKeyEncoding)
}

pub fn encapsulate_ml512(public_key_b64: &str) -> Result<(Bytes, Bytes), PqcError> {
    let encoded = decode_key(public_key_b64)?;
    let key = EncapsulationKey512::new_from_slice(&encoded).map_err(|_| PqcError::InvalidKey)?;
    let (ciphertext, shared) = key.encapsulate();
    Ok((Bytes::copy_from_slice(&ciphertext), Bytes::copy_from_slice(&shared)))
}

pub fn encapsulate_ml768(public_key_b64: &str) -> Result<(Bytes, Bytes), PqcError> {
    let encoded = decode_key(public_key_b64)?;
    let key = EncapsulationKey768::new_from_slice(&encoded).map_err(|_| PqcError::InvalidKey)?;
    let (ciphertext, shared) = key.encapsulate();
    Ok((Bytes::copy_from_slice(&ciphertext), Bytes::copy_from_slice(&shared)))
}

pub fn decapsulate_ml512(private_key_b64: &str, ciphertext: &[u8]) -> Result<Bytes, PqcError> {
    let encoded = decode_key(private_key_b64)?;
    let key = DecapsulationKey512::new_from_slice(&encoded).map_err(|_| PqcError::InvalidKey)?;
    let shared = key
        .decapsulate_slice(ciphertext)
        .map_err(|_| PqcError::Decapsulation)?;
    Ok(Bytes::copy_from_slice(&shared))
}

pub fn decapsulate_ml768(private_key_b64: &str, ciphertext: &[u8]) -> Result<Bytes, PqcError> {
    let encoded = decode_key(private_key_b64)?;
    let key = DecapsulationKey768::new_from_slice(&encoded).map_err(|_| PqcError::InvalidKey)?;
    let shared = key
        .decapsulate_slice(ciphertext)
        .map_err(|_| PqcError::Decapsulation)?;
    Ok(Bytes::copy_from_slice(&shared))
}

pub fn encode_extension(ciphertext: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(2 + ciphertext.len());
    out.put_u16_le(ciphertext.len() as u16);
    out.extend_from_slice(ciphertext);
    out.freeze()
}

pub fn ciphertext_from_extension(extension: &Bytes, expected: usize) -> Result<Bytes, PqcError> {
    if extension.len() < 2 {
        return Err(PqcError::MissingCiphertext);
    }
    let declared = u16::from_le_bytes([extension[0], extension[1]]) as usize;
    if declared != expected {
        return Err(PqcError::CiphertextLength {
            expected,
            actual: declared,
        });
    }
    if extension.len() < 2 + declared {
        return Err(PqcError::CiphertextLength {
            expected,
            actual: extension.len().saturating_sub(2),
        });
    }
    Ok(extension.slice(2..2 + declared))
}

pub const MLKEM_PRIVATE_SEED_LEN: usize = 64;
pub const MLKEM512_PUBLIC_KEY_LEN: usize = 800;
pub const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
pub const MLKEM512_CIPHERTEXT_LEN: usize = 768;
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem512_roundtrip() {
        let pair = generate_ml512_keypair();
        let private = STANDARD.decode(&pair.private_key).unwrap();
        let public = STANDARD.decode(&pair.public_key).unwrap();
        assert_eq!(private.len(), MLKEM_PRIVATE_SEED_LEN);
        assert_eq!(public.len(), MLKEM512_PUBLIC_KEY_LEN);

        let (ciphertext, sender_secret) = encapsulate_ml512(&pair.public_key).unwrap();
        assert_eq!(ciphertext.len(), MLKEM512_CIPHERTEXT_LEN);
        let receiver_secret = decapsulate_ml512(&pair.private_key, &ciphertext).unwrap();
        assert_eq!(sender_secret, receiver_secret);
    }

    #[test]
    fn mlkem768_roundtrip() {
        let pair = generate_ml768_keypair();
        let private = STANDARD.decode(&pair.private_key).unwrap();
        let public = STANDARD.decode(&pair.public_key).unwrap();
        assert_eq!(private.len(), MLKEM_PRIVATE_SEED_LEN);
        assert_eq!(public.len(), MLKEM768_PUBLIC_KEY_LEN);

        let (ciphertext, sender_secret) = encapsulate_ml768(&pair.public_key).unwrap();
        assert_eq!(ciphertext.len(), MLKEM768_CIPHERTEXT_LEN);
        let receiver_secret = decapsulate_ml768(&pair.private_key, &ciphertext).unwrap();
        assert_eq!(sender_secret, receiver_secret);
    }

    #[test]
    fn extension_is_only_length_and_ciphertext() {
        let ciphertext = vec![7u8; MLKEM512_CIPHERTEXT_LEN];
        let encoded = encode_extension(&ciphertext);
        assert_eq!(encoded.len(), 2 + MLKEM512_CIPHERTEXT_LEN);
        assert_eq!(u16::from_le_bytes([encoded[0], encoded[1]]) as usize, MLKEM512_CIPHERTEXT_LEN);
        assert_eq!(ciphertext_from_extension(&encoded, MLKEM512_CIPHERTEXT_LEN).unwrap().as_ref(), ciphertext.as_slice());
    }
}
// ======================
// Will be hybrid forever
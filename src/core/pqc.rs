//! ML-KEM (FIPS 203) hybrid extension for the Noise IK handshake.
//!
//! Prototype feature (`pqc`, on by default). The initiator encapsulates to the
//! responder's static ML-KEM public key and sends the ciphertext in the
//! initiation `extension` field (`u16 LE length || ciphertext`). Since 1.0.1:
//!
//!   * the ciphertext is mixed into the handshake hash (label [`PQC_HASH_LABEL`])
//!     *before* the timestamp is encrypted, so the initiator's AEAD tag
//!     authenticates it;
//!   * it is covered by MAC1/MAC2;
//!   * the responder decapsulates only after the timestamp AEAD verified, and
//!     commits the replay timestamp only after decapsulation succeeded;
//!   * the 32-byte shared secret is mixed into the chaining key after the
//!     timestamp, so the response AEAD and the transport keys depend on X25519
//!     *and* ML-KEM (hybrid). The response therefore also confirms the KEM key.
//!
//! What it protects: transport keys against "harvest now, decrypt later" by a
//! future quantum adversary. What it does not change: peer authentication and
//! identity hiding of the static key stay classical (X25519), as in WireGuard.
//!
//! The wire binding is not compatible with the 1.0.0 PQC prototype. Classic
//! WireGuard/AmneziaWG peers are unaffected (empty extension, identical MACs).

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::{BufMut, Bytes, BytesMut};
use ml_kem::{
    DecapsulationKey512, DecapsulationKey768, EncapsulationKey512, EncapsulationKey768, MlKem512,
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, KeyInit, TryKeyInit},
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub struct MlKemKeypair {
    pub private_key: String,
    pub public_key: String,
}

impl Drop for MlKemKeypair {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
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

/// Domain label mixed into the handshake hash together with the ciphertext.
/// Single definition lives in `noise` (feature-independent); re-exported here.
pub use crate::core::noise::PQC_LABEL as PQC_HASH_LABEL;

pub const MLKEM_PRIVATE_SEED_LEN: usize = 64;
pub const MLKEM512_PUBLIC_KEY_LEN: usize = 800;
pub const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
pub const MLKEM512_CIPHERTEXT_LEN: usize = 768;
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

/// 32-byte ML-KEM shared secret, wiped on drop.
pub type SharedSecret = Zeroizing<[u8; 32]>;

fn to_secret(mut shared: ml_kem::SharedKey) -> SharedSecret {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&shared);
    shared.as_mut_slice().zeroize();
    out
}

fn decode_secret(encoded: &str) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    STANDARD
        .decode(encoded.trim())
        .map(Zeroizing::new)
        .map_err(|_| PqcError::InvalidKeyEncoding)
}

fn decode_public(encoded: &str) -> Result<Vec<u8>, PqcError> {
    STANDARD
        .decode(encoded.trim())
        .map_err(|_| PqcError::InvalidKeyEncoding)
}

// ---------------------------------------------------------------------------
// Parsed, cached keys (parsed once at Node/Peer creation, not per handshake)
// ---------------------------------------------------------------------------

/// Local interface ML-KEM private key (responder side).
pub enum PqcDecapsulator {
    Ml512(DecapsulationKey512),
    Ml768(DecapsulationKey768),
}

impl PqcDecapsulator {
    pub fn from_keys(ml512: Option<&str>, ml768: Option<&str>) -> Result<Option<Self>, PqcError> {
        match (ml512, ml768) {
            (Some(_), Some(_)) => Err(PqcError::InvalidKey),
            (Some(k), None) => {
                let raw = decode_secret(k)?;
                if raw.len() != MLKEM_PRIVATE_SEED_LEN {
                    return Err(PqcError::InvalidKey);
                }
                DecapsulationKey512::new_from_slice(&raw)
                    .map(|k| Some(Self::Ml512(k)))
                    .map_err(|_| PqcError::InvalidKey)
            }
            (None, Some(k)) => {
                let raw = decode_secret(k)?;
                if raw.len() != MLKEM_PRIVATE_SEED_LEN {
                    return Err(PqcError::InvalidKey);
                }
                DecapsulationKey768::new_from_slice(&raw)
                    .map(|k| Some(Self::Ml768(k)))
                    .map_err(|_| PqcError::InvalidKey)
            }
            (None, None) => Ok(None),
        }
    }

    pub fn ciphertext_len(&self) -> usize {
        match self {
            Self::Ml512(_) => MLKEM512_CIPHERTEXT_LEN,
            Self::Ml768(_) => MLKEM768_CIPHERTEXT_LEN,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Ml512(_) => "ML-KEM-512",
            Self::Ml768(_) => "ML-KEM-768",
        }
    }

    /// Bytes this variant adds to a handshake initiation (length prefix + ciphertext).
    pub fn extension_len(&self) -> usize {
        extension_len(self.ciphertext_len())
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, PqcError> {
        if ciphertext.len() != self.ciphertext_len() {
            return Err(PqcError::CiphertextLength {
                expected: self.ciphertext_len(),
                actual: ciphertext.len(),
            });
        }
        let shared = match self {
            Self::Ml512(k) => k.decapsulate_slice(ciphertext),
            Self::Ml768(k) => k.decapsulate_slice(ciphertext),
        }
        .map_err(|_| PqcError::Decapsulation)?;
        Ok(to_secret(shared))
    }
}

/// Remote peer ML-KEM public key (initiator side).
pub enum PqcEncapsulator {
    Ml512(EncapsulationKey512),
    Ml768(EncapsulationKey768),
}

impl PqcEncapsulator {
    pub fn from_keys(ml512: Option<&str>, ml768: Option<&str>) -> Result<Option<Self>, PqcError> {
        match (ml512, ml768) {
            (Some(_), Some(_)) => Err(PqcError::InvalidKey),
            (Some(k), None) => {
                let raw = decode_public(k)?;
                EncapsulationKey512::new_from_slice(&raw)
                    .map(|k| Some(Self::Ml512(k)))
                    .map_err(|_| PqcError::InvalidKey)
            }
            (None, Some(k)) => {
                let raw = decode_public(k)?;
                EncapsulationKey768::new_from_slice(&raw)
                    .map(|k| Some(Self::Ml768(k)))
                    .map_err(|_| PqcError::InvalidKey)
            }
            (None, None) => Ok(None),
        }
    }

    pub fn ciphertext_len(&self) -> usize {
        match self {
            Self::Ml512(_) => MLKEM512_CIPHERTEXT_LEN,
            Self::Ml768(_) => MLKEM768_CIPHERTEXT_LEN,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Ml512(_) => "ML-KEM-512",
            Self::Ml768(_) => "ML-KEM-768",
        }
    }

    /// Bytes this variant adds to a handshake initiation (length prefix + ciphertext).
    pub fn extension_len(&self) -> usize {
        extension_len(self.ciphertext_len())
    }

    pub fn encapsulate(&self) -> (Bytes, SharedSecret) {
        match self {
            Self::Ml512(k) => {
                let (ct, shared) = k.encapsulate();
                (Bytes::copy_from_slice(&ct), to_secret(shared))
            }
            Self::Ml768(k) => {
                let (ct, shared) = k.encapsulate();
                (Bytes::copy_from_slice(&ct), to_secret(shared))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Key generation and legacy string API (kept for CLI/binding compatibility)
//
// The `encapsulate_*` / `decapsulate_*` helpers parse the key on every call and
// return the shared secret as plain `Bytes` (not wiped on drop). The handshake
// does not use them; new code should use `PqcEncapsulator`/`PqcDecapsulator`.
// ---------------------------------------------------------------------------

pub fn generate_ml512_keypair() -> MlKemKeypair {
    let (private, public) = MlKem512::generate_keypair();
    let seed = Zeroizing::new(private.to_bytes());
    MlKemKeypair {
        private_key: STANDARD.encode(seed.as_slice()),
        public_key: STANDARD.encode(public.to_bytes()),
    }
}

pub fn generate_ml768_keypair() -> MlKemKeypair {
    let (private, public) = MlKem768::generate_keypair();
    let seed = Zeroizing::new(private.to_bytes());
    MlKemKeypair {
        private_key: STANDARD.encode(seed.as_slice()),
        public_key: STANDARD.encode(public.to_bytes()),
    }
}

pub fn encapsulate_ml512(public_key_b64: &str) -> Result<(Bytes, Bytes), PqcError> {
    let key =
        PqcEncapsulator::from_keys(Some(public_key_b64), None)?.ok_or(PqcError::InvalidKey)?;
    let (ct, shared) = key.encapsulate();
    Ok((ct, Bytes::copy_from_slice(shared.as_slice())))
}

pub fn encapsulate_ml768(public_key_b64: &str) -> Result<(Bytes, Bytes), PqcError> {
    let key =
        PqcEncapsulator::from_keys(None, Some(public_key_b64))?.ok_or(PqcError::InvalidKey)?;
    let (ct, shared) = key.encapsulate();
    Ok((ct, Bytes::copy_from_slice(shared.as_slice())))
}

pub fn decapsulate_ml512(private_key_b64: &str, ciphertext: &[u8]) -> Result<Bytes, PqcError> {
    let key =
        PqcDecapsulator::from_keys(Some(private_key_b64), None)?.ok_or(PqcError::InvalidKey)?;
    Ok(Bytes::copy_from_slice(
        key.decapsulate(ciphertext)?.as_slice(),
    ))
}

pub fn decapsulate_ml768(private_key_b64: &str, ciphertext: &[u8]) -> Result<Bytes, PqcError> {
    let key =
        PqcDecapsulator::from_keys(None, Some(private_key_b64))?.ok_or(PqcError::InvalidKey)?;
    Ok(Bytes::copy_from_slice(
        key.decapsulate(ciphertext)?.as_slice(),
    ))
}

// ---------------------------------------------------------------------------
// Extension framing: u16 LE length + ciphertext
// ---------------------------------------------------------------------------

/// Size of the framed extension for a ciphertext of `ciphertext_len` bytes.
pub const fn extension_len(ciphertext_len: usize) -> usize {
    2 + ciphertext_len
}

pub fn encode_extension(ciphertext: &[u8]) -> Bytes {
    debug_assert!(ciphertext.len() <= u16::MAX as usize);
    let mut out = BytesMut::with_capacity(extension_len(ciphertext.len()));
    out.put_u16_le(ciphertext.len() as u16);
    out.extend_from_slice(ciphertext);
    out.freeze()
}

/// Extracts the ciphertext. The extension must be exactly `2 + expected` bytes:
/// trailing data would be outside the authenticated ciphertext.
pub fn ciphertext_from_extension(extension: &Bytes, expected: usize) -> Result<Bytes, PqcError> {
    if extension.len() < 2 {
        return Err(PqcError::MissingCiphertext);
    }
    let declared = u16::from_le_bytes([extension[0], extension[1]]) as usize;
    if declared != expected || extension.len() != extension_len(declared) {
        return Err(PqcError::CiphertextLength {
            expected,
            actual: extension.len().saturating_sub(2),
        });
    }
    Ok(extension.slice(2..2 + declared))
}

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
    fn mlkem768_roundtrip_cached_keys() {
        let pair = generate_ml768_keypair();
        let enc = PqcEncapsulator::from_keys(None, Some(&pair.public_key))
            .unwrap()
            .unwrap();
        let dec = PqcDecapsulator::from_keys(None, Some(&pair.private_key))
            .unwrap()
            .unwrap();
        let (ct, a) = enc.encapsulate();
        assert_eq!(ct.len(), MLKEM768_CIPHERTEXT_LEN);
        assert_eq!(*dec.decapsulate(&ct).unwrap(), *a);
    }

    #[test]
    fn tampered_ciphertext_yields_different_secret() {
        // FIPS 203 implicit rejection: no error, but an unrelated secret.
        let pair = generate_ml512_keypair();
        let enc = PqcEncapsulator::from_keys(Some(&pair.public_key), None)
            .unwrap()
            .unwrap();
        let dec = PqcDecapsulator::from_keys(Some(&pair.private_key), None)
            .unwrap()
            .unwrap();
        let (ct, a) = enc.encapsulate();
        let mut bad = ct.to_vec();
        bad[10] ^= 1;
        assert_ne!(*dec.decapsulate(&bad).unwrap(), *a);
    }

    #[test]
    fn mixed_kem_sizes_are_rejected() {
        let p512 = generate_ml512_keypair();
        assert!(PqcEncapsulator::from_keys(None, Some(&p512.public_key)).is_err());
        assert!(
            PqcEncapsulator::from_keys(Some(&p512.public_key), Some(&p512.public_key)).is_err()
        );
    }

    #[test]
    fn extension_is_exactly_length_and_ciphertext() {
        let ciphertext = vec![7u8; MLKEM512_CIPHERTEXT_LEN];
        let encoded = encode_extension(&ciphertext);
        assert_eq!(encoded.len(), 2 + MLKEM512_CIPHERTEXT_LEN);
        assert_eq!(
            ciphertext_from_extension(&encoded, MLKEM512_CIPHERTEXT_LEN)
                .unwrap()
                .as_ref(),
            ciphertext.as_slice()
        );
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(
            ciphertext_from_extension(&Bytes::from(trailing), MLKEM512_CIPHERTEXT_LEN).is_err()
        );
        assert!(ciphertext_from_extension(&encoded, MLKEM768_CIPHERTEXT_LEN).is_err());
    }

    #[test]
    fn extension_rejects_short_and_mislabelled_input() {
        assert!(matches!(
            ciphertext_from_extension(&Bytes::new(), MLKEM512_CIPHERTEXT_LEN),
            Err(PqcError::MissingCiphertext)
        ));
        assert!(
            ciphertext_from_extension(&Bytes::from_static(&[0]), MLKEM512_CIPHERTEXT_LEN).is_err()
        );
        // Correct total length, but the length prefix lies.
        let mut lying = encode_extension(&[1u8; MLKEM512_CIPHERTEXT_LEN]).to_vec();
        lying[0] ^= 1;
        assert!(ciphertext_from_extension(&Bytes::from(lying), MLKEM512_CIPHERTEXT_LEN).is_err());
    }

    #[test]
    fn invalid_keys_are_rejected() {
        // Wrong seed length, garbage base64, both variants at once.
        let short = STANDARD.encode([0u8; 32]);
        assert!(PqcDecapsulator::from_keys(Some(&short), None).is_err());
        assert!(PqcDecapsulator::from_keys(None, Some("not base64!")).is_err());
        let seed = STANDARD.encode([0u8; MLKEM_PRIVATE_SEED_LEN]);
        assert!(PqcDecapsulator::from_keys(Some(&seed), Some(&seed)).is_err());
        assert!(PqcDecapsulator::from_keys(None, None).unwrap().is_none());
        // FIPS 203 modulus check: coefficients >= q (0xFFF) must be refused.
        let bad_public = STANDARD.encode([0xFFu8; MLKEM512_PUBLIC_KEY_LEN]);
        assert!(PqcEncapsulator::from_keys(Some(&bad_public), None).is_err());
    }

    #[test]
    fn extension_sizes_match_documented_initiation_sizes() {
        // 148-byte WireGuard initiation + extension (README: 918 / 1238 bytes).
        let p512 = generate_ml512_keypair();
        let p768 = generate_ml768_keypair();
        let e512 = PqcEncapsulator::from_keys(Some(&p512.public_key), None)
            .unwrap()
            .unwrap();
        let e768 = PqcEncapsulator::from_keys(None, Some(&p768.public_key))
            .unwrap()
            .unwrap();
        assert_eq!(148 + e512.extension_len(), 918);
        assert_eq!(148 + e768.extension_len(), 1238);
        assert_eq!(PQC_HASH_LABEL, b"ML-KEM");
    }

    /// Known-answer test: IETF LAMPS example keys (seed = 0x00..0x3f).
    /// The public key derived from the 64-byte seed must match the published
    /// SubjectPublicKeyInfo, proving our seed format is the standard d||z seed.
    fn kat_public_from_pem(pem: &str, len: usize) -> Vec<u8> {
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD.decode(body).unwrap();
        der[der.len() - len..].to_vec()
    }

    fn kat_seed_b64() -> String {
        let seed: Vec<u8> = (0u8..64).collect();
        STANDARD.encode(seed)
    }

    #[test]
    fn kat_ml512_seed_to_public() {
        let expected = kat_public_from_pem(
            include_str!("../../tests/pqc_vectors/ML-KEM-512.pub"),
            MLKEM512_PUBLIC_KEY_LEN,
        );
        let dec = PqcDecapsulator::from_keys(Some(&kat_seed_b64()), None)
            .unwrap()
            .unwrap();
        let PqcDecapsulator::Ml512(k) = dec else {
            unreachable!()
        };
        assert_eq!(
            k.encapsulation_key().to_bytes().as_slice(),
            expected.as_slice()
        );
    }

    #[test]
    fn kat_ml768_seed_to_public() {
        let expected = kat_public_from_pem(
            include_str!("../../tests/pqc_vectors/ML-KEM-768.pub"),
            MLKEM768_PUBLIC_KEY_LEN,
        );
        let dec = PqcDecapsulator::from_keys(None, Some(&kat_seed_b64()))
            .unwrap()
            .unwrap();
        let PqcDecapsulator::Ml768(k) = dec else {
            unreachable!()
        };
        assert_eq!(
            k.encapsulation_key().to_bytes().as_slice(),
            expected.as_slice()
        );
    }
}

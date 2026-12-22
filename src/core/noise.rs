// WireGuard NoiseIK handshake and cookie primitives.

use bytes::Bytes;
use parking_lot::RwLock;
use rand::RngCore;
use rand::rngs::OsRng;
use std::sync::atomic::{AtomicI64, AtomicU64};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::core::cryptography::*;
use crate::core::message::*;
use crate::core::peer::{KeyPair, ReplayFilter};
use crate::core::utils::{IDENTIFIER, LABEL_COOKIE, PROTOCOL_NAME, constant_time_equals};

/// Domain label for the ML-KEM ciphertext in the handshake hash (feature-independent
/// so non-PQC builds keep identical code paths). Part of the wire protocol: changing
/// it breaks PQC interoperability. Re-exported as `pqc::PQC_HASH_LABEL`.
pub const PQC_LABEL: &[u8] = b"ML-KEM";

#[derive(Clone)]
pub struct HandshakeSecrets {
    pub chaining_key: Bytes,
    pub hash: Bytes,
    pub ephemeral_private: Key,
    pub remote_ephemeral: Option<Key>,
    pub remote_static: Key,
    pub local_index: u32,
    pub remote_index: u32,
}

#[derive(Clone)]
pub struct Noise {
    pub(crate) local_static_private: Key,
    pub(crate) local_static_public: Key,
    pub(crate) remote_static_public: Key,
    pub(crate) preshared_key: Option<Key>,
    initial_chaining_key: Bytes,
    initial_hash: Bytes,
}

impl Noise {
    /// Hybrid PQC: the ML-KEM shared secret enters the chaining key after the
    /// timestamp, so final transport keys depend on X25519 and ML-KEM.
    /// (The ciphertext itself is bound into the hash before the timestamp AEAD,
    /// see `create_handshake_initiation`.)
    pub fn mix_pqc_secret(chaining_key: &Bytes, shared_secret: &[u8]) -> Bytes {
        kdf1(chaining_key, shared_secret)
    }

    /// Hash update binding the ML-KEM ciphertext into the transcript.
    pub fn mix_pqc_ciphertext(hash_state: &[u8], ciphertext: &[u8]) -> Bytes {
        hash(&[hash_state, PQC_LABEL, ciphertext])
    }

    pub fn new(
        local_static_private: Key,
        remote_static_public: Key,
        preshared_key: Option<Key>,
    ) -> Self {
        let local_static_public = private_to_public_key(&local_static_private);
        let initial_chaining_key = hash(&[PROTOCOL_NAME]);
        let mut initial_hash = hash(&[&initial_chaining_key[..], IDENTIFIER]);
        initial_hash = hash(&[&initial_hash[..], &remote_static_public.0]);

        Self {
            local_static_private,
            local_static_public,
            remote_static_public,
            preshared_key,
            initial_chaining_key: Bytes::from(initial_chaining_key),
            initial_hash: Bytes::from(initial_hash),
        }
    }

    /// `pqc_ciphertext`: ML-KEM ciphertext (already encapsulated) that is
    /// authenticated by the timestamp AEAD. The caller mixes the shared secret
    /// with `mix_pqc_secret` and puts the framed ciphertext into `extension`.
    pub fn create_handshake_initiation(
        &self,
        sender_index: u32,
        pqc_ciphertext: Option<&[u8]>,
    ) -> Option<(HandshakeInitiationMessage, HandshakeSecrets)> {
        let mut ck = self.initial_chaining_key.clone();
        let mut hs = self.initial_hash.clone();

        let (ephemeral_private, ephemeral_public) = generate_keypair();

        hs = hash(&[&hs[..], &ephemeral_public.0]);
        ck = kdf1(&ck, &ephemeral_public.0);

        let shared_secret1 = x25519(&ephemeral_private, &self.remote_static_public);
        let (ck_new, key1) = kdf2(&ck, &shared_secret1);
        ck = ck_new;
        let encrypted_static =
            chacha20_poly1305_encrypt(&key1, 0, &self.local_static_public.0, &hs)?;
        hs = hash(&[&hs[..], &encrypted_static]);

        let shared_secret2 = x25519(&self.local_static_private, &self.remote_static_public);
        let (ck_new, key2) = kdf2(&ck, &shared_secret2);
        ck = ck_new;
        if let Some(ciphertext) = pqc_ciphertext {
            hs = Self::mix_pqc_ciphertext(&hs, ciphertext);
        }
        let timestamp = tai64n();
        let encrypted_timestamp = chacha20_poly1305_encrypt(&key2, 0, &timestamp, &hs)?;
        hs = hash(&[&hs[..], &encrypted_timestamp]);

        let msg = HandshakeInitiationMessage {
            sender_index,
            unencrypted_ephemeral: ephemeral_public,
            encrypted_static: Bytes::from(encrypted_static),
            encrypted_timestamp: Bytes::from(encrypted_timestamp),
            mac1: Bytes::from(vec![0; 16]),
            mac2: Bytes::from(vec![0; 16]),
            extension: Bytes::new(),
            wire_header: 1,
        };

        let secrets = HandshakeSecrets {
            chaining_key: ck,
            hash: hs,
            ephemeral_private,
            remote_ephemeral: None,
            remote_static: self.remote_static_public.clone(),
            local_index: sender_index,
            remote_index: 0,
        };

        Some((msg, secrets))
    }

    pub fn consume_handshake_response(
        &self,
        secrets: &HandshakeSecrets,
        response: &HandshakeResponseMessage,
    ) -> Option<KeyPair> {
        let mut ck = secrets.chaining_key.clone();
        let mut hs = secrets.hash.clone();

        hs = hash(&[&hs[..], &response.unencrypted_ephemeral.0]);
        ck = kdf1(&ck, &response.unencrypted_ephemeral.0);

        let shared_secret1 = x25519(&secrets.ephemeral_private, &response.unencrypted_ephemeral);
        ck = kdf1(&ck, &shared_secret1);

        let shared_secret2 = x25519(&self.local_static_private, &response.unencrypted_ephemeral);
        ck = kdf1(&ck, &shared_secret2);

        let psk_bytes = self
            .preshared_key
            .as_ref()
            .map(|k| k.0.clone())
            .unwrap_or(Bytes::from(vec![0; 32]));
        let (ck3, tau, k) = kdf3(&ck, &psk_bytes);
        ck = ck3;
        hs = hash(&[&hs[..], &tau.0]);

        let _decrypted_nothing =
            chacha20_poly1305_decrypt(&k, 0, &response.encrypted_nothing, &hs)?;

        let (send_key_bytes, receive_key) = kdf2(&ck, &Bytes::new());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;

        Some(KeyPair {
            send_key: Key(send_key_bytes),
            recv_key: receive_key,
            remote_index: response.sender_index,
            local_index: secrets.local_index,
            created_at: now,
            tx_nonce: AtomicU64::new(0),
            rx_replay_filter: ReplayFilter::new(),
            last_packet_sent_timestamp: AtomicI64::new(0),
        })
    }

    pub fn create_handshake_response(
        &self,
        secrets: &HandshakeSecrets,
    ) -> Option<(HandshakeResponseMessage, KeyPair)> {
        let mut ck = secrets.chaining_key.clone();
        let mut hs = secrets.hash.clone();

        let (ephemeral_private, ephemeral_public) = generate_keypair();
        hs = hash(&[&hs[..], &ephemeral_public.0]);
        ck = kdf1(&ck, &ephemeral_public.0);

        let remote_ephemeral = secrets.remote_ephemeral.as_ref()?;
        let shared_secret1 = x25519(&ephemeral_private, remote_ephemeral);
        ck = kdf1(&ck, &shared_secret1);

        let shared_secret2 = x25519(&ephemeral_private, &secrets.remote_static);
        ck = kdf1(&ck, &shared_secret2);

        let psk_bytes = self
            .preshared_key
            .as_ref()
            .map(|k| k.0.clone())
            .unwrap_or(Bytes::from(vec![0; 32]));
        let (ck3, tau, k) = kdf3(&ck, &psk_bytes);
        ck = ck3;
        hs = hash(&[&hs[..], &tau.0]);

        let encrypted_nothing = chacha20_poly1305_encrypt(&k, 0, &[], &hs)?;
        let _final_handshake_hash = hash(&[&hs[..], &encrypted_nothing]);

        let msg = HandshakeResponseMessage {
            sender_index: secrets.local_index,
            receiver_index: secrets.remote_index,
            unencrypted_ephemeral: ephemeral_public,
            encrypted_nothing: Bytes::from(encrypted_nothing),
            mac1: Bytes::from(vec![0; 16]),
            mac2: Bytes::from(vec![0; 16]),
            wire_header: 2,
        };

        let (recv_key_bytes, send_key) = kdf2(&ck, &Bytes::new());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;

        let key_pair = KeyPair {
            send_key,
            recv_key: Key(recv_key_bytes),
            remote_index: secrets.remote_index,
            local_index: secrets.local_index,
            created_at: now,
            tx_nonce: AtomicU64::new(0),
            rx_replay_filter: ReplayFilter::new(),
            last_packet_sent_timestamp: AtomicI64::new(0),
        };

        Some((msg, key_pair))
    }
}

const COOKIE_REFRESH: Duration = Duration::from_secs(120);

struct CheckerSecret {
    secret: [u8; 32],
    set_at: Option<Instant>,
}

pub struct CookieChecker {
    mac1_key: Bytes,
    encryption_key: Key,
    secret: RwLock<CheckerSecret>,
}

impl CookieChecker {
    pub fn new(local_static_public: Key) -> Self {
        Self {
            mac1_key: hash(&[crate::core::utils::LABEL_MAC1, &local_static_public.0]),
            encryption_key: Key(hash(&[LABEL_COOKIE, &local_static_public.0])),
            secret: RwLock::new(CheckerSecret {
                secret: [0; 32],
                set_at: None,
            }),
        }
    }

    fn ensure_secret(&self) {
        let expired = self
            .secret
            .read()
            .set_at
            .map_or(true, |t| t.elapsed() > COOKIE_REFRESH);
        if !expired {
            return;
        }
        let mut state = self.secret.write();
        if state.set_at.map_or(true, |t| t.elapsed() > COOKIE_REFRESH) {
            OsRng.fill_bytes(&mut state.secret);
            state.set_at = Some(Instant::now());
        }
    }

    pub fn check_mac1_initiation(&self, msg: &HandshakeInitiationMessage) -> bool {
        constant_time_equals(&msg.compute_mac1(&self.mac1_key), &msg.mac1)
    }

    pub fn check_mac1_response(&self, msg: &HandshakeResponseMessage) -> bool {
        constant_time_equals(&msg.compute_mac1(&self.mac1_key), &msg.mac1)
    }

    pub fn check_mac2_initiation(&self, msg: &HandshakeInitiationMessage, source: &[u8]) -> bool {
        let state = self.secret.read();
        if state.set_at.map_or(true, |t| t.elapsed() > COOKIE_REFRESH) {
            return false;
        }
        let cookie = mac(&state.secret, &[source]);
        constant_time_equals(&msg.compute_mac2(&cookie), &msg.mac2)
    }

    pub fn check_mac2_response(&self, msg: &HandshakeResponseMessage, source: &[u8]) -> bool {
        let state = self.secret.read();
        if state.set_at.map_or(true, |t| t.elapsed() > COOKIE_REFRESH) {
            return false;
        }
        let cookie = mac(&state.secret, &[source]);
        constant_time_equals(&msg.compute_mac2(&cookie), &msg.mac2)
    }

    pub fn create_reply(
        &self,
        receiver_index: u32,
        mac1: &[u8],
        source: &[u8],
    ) -> Option<CookieReplyMessage> {
        self.ensure_secret();
        let state = self.secret.read();
        let cookie = mac(&state.secret, &[source]);
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let encrypted_cookie =
            xchacha20_poly1305_encrypt(&self.encryption_key, &nonce, &cookie, mac1)?;
        Some(CookieReplyMessage {
            receiver_index,
            nonce: Bytes::copy_from_slice(&nonce),
            encrypted_cookie,
            wire_header: 3,
        })
    }
}

struct GeneratorState {
    cookie: Option<Bytes>,
    cookie_set: Option<Instant>,
    last_mac1: Option<Bytes>,
}

pub struct CookieGenerator {
    mac1_key: Bytes,
    encryption_key: Key,
    state: RwLock<GeneratorState>,
}

impl CookieGenerator {
    pub fn new(remote_static_public: Key) -> Self {
        Self {
            mac1_key: hash(&[crate::core::utils::LABEL_MAC1, &remote_static_public.0]),
            encryption_key: Key(hash(&[LABEL_COOKIE, &remote_static_public.0])),
            state: RwLock::new(GeneratorState {
                cookie: None,
                cookie_set: None,
                last_mac1: None,
            }),
        }
    }

    fn valid_cookie(state: &GeneratorState) -> Option<&Bytes> {
        match (&state.cookie, state.cookie_set) {
            (Some(cookie), Some(set)) if set.elapsed() <= COOKIE_REFRESH => Some(cookie),
            _ => None,
        }
    }

    pub fn add_macs_initiation(&self, msg: &mut HandshakeInitiationMessage) {
        msg.mac1 = msg.compute_mac1(&self.mac1_key);
        let mut state = self.state.write();
        state.last_mac1 = Some(msg.mac1.clone());
        msg.mac2 = Self::valid_cookie(&state)
            .map(|cookie| msg.compute_mac2(cookie))
            .unwrap_or_else(|| Bytes::copy_from_slice(&[0u8; 16]));
    }

    pub fn add_macs_response(&self, msg: &mut HandshakeResponseMessage) {
        msg.mac1 = msg.compute_mac1(&self.mac1_key);
        let mut state = self.state.write();
        state.last_mac1 = Some(msg.mac1.clone());
        msg.mac2 = Self::valid_cookie(&state)
            .map(|cookie| msg.compute_mac2(cookie))
            .unwrap_or_else(|| Bytes::copy_from_slice(&[0u8; 16]));
    }

    pub fn consume_reply(&self, msg: &CookieReplyMessage) -> bool {
        let mut state = self.state.write();
        let Some(last_mac1) = state.last_mac1.as_ref() else {
            return false;
        };
        let Some(cookie) = xchacha20_poly1305_decrypt(
            &self.encryption_key,
            &msg.nonce,
            &msg.encrypted_cookie,
            last_mac1,
        ) else {
            return false;
        };
        if cookie.len() != 16 {
            return false;
        }
        state.cookie = Some(cookie);
        state.cookie_set = Some(Instant::now());
        true
    }
}

#[cfg(test)]
mod pqc_binding_tests {
    //! Transcript binding of the ML-KEM ciphertext, independent of the `pqc`
    //! feature: the responder must only accept the exact ciphertext the
    //! initiator authenticated, and both sides must derive identical keys.
    use super::*;

    struct Responder {
        ck: Bytes,
        hs: Bytes,
        key2: Key,
        enc_ts: Bytes,
    }

    /// Responder steps up to (but excluding) the timestamp AEAD.
    fn responder_prefix(
        responder_private: &Key,
        initiator_public: &Key,
        msg: &HandshakeInitiationMessage,
    ) -> Responder {
        let responder_public = private_to_public_key(responder_private);
        let mut ck = hash(&[PROTOCOL_NAME]);
        let mut hs = hash(&[&ck[..], IDENTIFIER]);
        hs = hash(&[&hs[..], &responder_public.0]);
        hs = hash(&[&hs[..], &msg.unencrypted_ephemeral.0]);
        ck = kdf1(&ck, &msg.unencrypted_ephemeral.0);
        let (ck1, key1) = kdf2(&ck, &x25519(responder_private, &msg.unencrypted_ephemeral));
        let static_plain = chacha20_poly1305_decrypt(&key1, 0, &msg.encrypted_static, &hs)
            .expect("static decrypts");
        assert_eq!(&static_plain[..], &initiator_public.0[..]);
        hs = hash(&[&hs[..], &msg.encrypted_static]);
        let (ck2, key2) = kdf2(&ck1, &x25519(responder_private, initiator_public));
        Responder {
            ck: ck2,
            hs,
            key2,
            enc_ts: msg.encrypted_timestamp.clone(),
        }
    }

    fn pair() -> (Key, Key, Noise) {
        let (i_priv, i_pub) = generate_keypair();
        let (r_priv, r_pub) = generate_keypair();
        let initiator = Noise::new(i_priv, r_pub, None);
        (r_priv, i_pub, initiator)
    }

    #[test]
    fn ciphertext_is_authenticated_by_timestamp_aead() {
        let (r_priv, i_pub, initiator) = pair();
        let ct = vec![0x5Au8; 768];
        let (msg, _) = initiator.create_handshake_initiation(7, Some(&ct)).unwrap();
        let r = responder_prefix(&r_priv, &i_pub, &msg);

        let good = Noise::mix_pqc_ciphertext(&r.hs, &ct);
        assert!(chacha20_poly1305_decrypt(&r.key2, 0, &r.enc_ts, &good).is_some());

        let mut tampered = ct.clone();
        tampered[100] ^= 0x80;
        let bad = Noise::mix_pqc_ciphertext(&r.hs, &tampered);
        assert!(chacha20_poly1305_decrypt(&r.key2, 0, &r.enc_ts, &bad).is_none());

        // Stripping the ciphertext (downgrade to classic) must fail as well.
        assert!(chacha20_poly1305_decrypt(&r.key2, 0, &r.enc_ts, &r.hs).is_none());
    }

    #[test]
    fn classic_initiation_does_not_verify_as_hybrid() {
        let (r_priv, i_pub, initiator) = pair();
        let (msg, _) = initiator.create_handshake_initiation(9, None).unwrap();
        let r = responder_prefix(&r_priv, &i_pub, &msg);
        assert!(chacha20_poly1305_decrypt(&r.key2, 0, &r.enc_ts, &r.hs).is_some());
        let forged = Noise::mix_pqc_ciphertext(&r.hs, &[0u8; 768]);
        assert!(chacha20_poly1305_decrypt(&r.key2, 0, &r.enc_ts, &forged).is_none());
    }

    #[test]
    fn both_sides_derive_the_same_hybrid_chaining_key() {
        let (r_priv, i_pub, initiator) = pair();
        let ct = vec![1u8; 1088];
        let shared = [0x42u8; 32];
        let (msg, secrets) = initiator.create_handshake_initiation(3, Some(&ct)).unwrap();
        let initiator_ck = Noise::mix_pqc_secret(&secrets.chaining_key, &shared);

        let r = responder_prefix(&r_priv, &i_pub, &msg);
        let hs = Noise::mix_pqc_ciphertext(&r.hs, &ct);
        chacha20_poly1305_decrypt(&r.key2, 0, &r.enc_ts, &hs).unwrap();
        let responder_ck = Noise::mix_pqc_secret(&r.ck, &shared);
        assert_eq!(initiator_ck, responder_ck);
        assert_eq!(secrets.hash, hash(&[&hs[..], &r.enc_ts]));

        // A different KEM secret yields a different chaining key (hybrid).
        assert_ne!(initiator_ck, Noise::mix_pqc_secret(&r.ck, &[0x43u8; 32]));
        assert_ne!(initiator_ck, secrets.chaining_key);
    }
}

// HandshakeState carries intermediate Noise state for the node→peer handoff.
pub struct HandshakeState {
    pub chaining_key: Bytes,
    pub hash: Bytes,
}

impl HandshakeState {
    pub fn new(initial_chaining: Bytes, initial_hash: Bytes) -> Self {
        Self {
            chaining_key: initial_chaining,
            hash: initial_hash,
        }
    }
    pub fn mix_hash(&mut self, data: &[u8]) {
        self.hash = hash(&[&self.hash[..], data]);
    }
}

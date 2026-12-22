use crate::cryptography::{Key, mac};
use bytes::{BufMut, Bytes, BytesMut};

#[derive(Clone)]
pub enum Message {
    HandshakeInitiation(HandshakeInitiationMessage),
    HandshakeResponse(HandshakeResponseMessage),
    CookieReply(CookieReplyMessage),
    Data(DataMessage),
}

impl Message {
    pub fn from_bytes(bytes: Bytes) -> Option<Self> {
        if bytes.len() < 4 {
            return None;
        }
        let type_id = u32::from_le_bytes(bytes[..4].try_into().ok()?);
        match type_id {
            1 if bytes.len() >= 148 => Some(Self::HandshakeInitiation(
                HandshakeInitiationMessage::from_bytes(bytes)?,
            )),
            2 if bytes.len() == 92 => Some(Self::HandshakeResponse(
                HandshakeResponseMessage::from_bytes(bytes)?,
            )),
            3 if bytes.len() == 64 => {
                Some(Self::CookieReply(CookieReplyMessage::from_bytes(bytes)?))
            }
            4 if bytes.len() >= 32 => Some(Self::Data(DataMessage::from_bytes(bytes)?)),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct HandshakeInitiationMessage {
    pub sender_index: u32,
    pub unencrypted_ephemeral: Key,
    pub encrypted_static: Bytes,
    pub encrypted_timestamp: Bytes,
    pub mac1: Bytes,
    pub mac2: Bytes,
    pub extension: Bytes,
    pub wire_header: u32,
}

impl HandshakeInitiationMessage {
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(148 + self.extension.len());
        buf.put_u32_le(self.wire_header);
        buf.put_u32_le(self.sender_index);
        buf.put_slice(&self.unencrypted_ephemeral.0);
        buf.put_slice(&self.encrypted_static);
        buf.put_slice(&self.encrypted_timestamp);
        buf.put_slice(&self.mac1);
        buf.put_slice(&self.mac2);
        buf.put_slice(&self.extension);
        buf.freeze()
    }

    pub fn compute_mac1(&self, key: &[u8]) -> Bytes {
        let header = self.wire_header.to_le_bytes();
        let sender = self.sender_index.to_le_bytes();
        mac(
            key,
            &[
                &header,
                &sender,
                &self.unencrypted_ephemeral.0,
                &self.encrypted_static,
                &self.encrypted_timestamp,
                // PQC extension is covered too; empty for standard WG/AWG, so
                // the MAC stays byte-identical for non-PQC peers.
                &self.extension,
            ],
        )
    }

    pub fn compute_mac2(&self, cookie: &[u8]) -> Bytes {
        let header = self.wire_header.to_le_bytes();
        let sender = self.sender_index.to_le_bytes();
        mac(
            cookie,
            &[
                &header,
                &sender,
                &self.unencrypted_ephemeral.0,
                &self.encrypted_static,
                &self.encrypted_timestamp,
                &self.extension,
                &self.mac1,
            ],
        )
    }

    pub fn from_bytes(bytes: Bytes) -> Option<Self> {
        if bytes.len() < 148 {
            return None;
        }
        Some(Self {
            wire_header: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            sender_index: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            unencrypted_ephemeral: Key(bytes.slice(8..40)),
            encrypted_static: bytes.slice(40..88),
            encrypted_timestamp: bytes.slice(88..116),
            mac1: bytes.slice(116..132),
            mac2: bytes.slice(132..148),
            extension: bytes.slice(148..),
        })
    }
}

#[derive(Clone)]
pub struct HandshakeResponseMessage {
    pub sender_index: u32,
    pub receiver_index: u32,
    pub unencrypted_ephemeral: Key,
    pub encrypted_nothing: Bytes,
    pub mac1: Bytes,
    pub mac2: Bytes,
    pub wire_header: u32,
}

impl HandshakeResponseMessage {
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(92);
        buf.put_u32_le(self.wire_header);
        buf.put_u32_le(self.sender_index);
        buf.put_u32_le(self.receiver_index);
        buf.put_slice(&self.unencrypted_ephemeral.0);
        buf.put_slice(&self.encrypted_nothing);
        buf.put_slice(&self.mac1);
        buf.put_slice(&self.mac2);
        buf.freeze()
    }

    pub fn compute_mac1(&self, key: &[u8]) -> Bytes {
        let header = self.wire_header.to_le_bytes();
        let sender = self.sender_index.to_le_bytes();
        let receiver = self.receiver_index.to_le_bytes();
        mac(
            key,
            &[
                &header,
                &sender,
                &receiver,
                &self.unencrypted_ephemeral.0,
                &self.encrypted_nothing,
            ],
        )
    }

    pub fn compute_mac2(&self, cookie: &[u8]) -> Bytes {
        let header = self.wire_header.to_le_bytes();
        let sender = self.sender_index.to_le_bytes();
        let receiver = self.receiver_index.to_le_bytes();
        mac(
            cookie,
            &[
                &header,
                &sender,
                &receiver,
                &self.unencrypted_ephemeral.0,
                &self.encrypted_nothing,
                &self.mac1,
            ],
        )
    }

    pub fn from_bytes(bytes: Bytes) -> Option<Self> {
        if bytes.len() != 92 {
            return None;
        }
        Some(Self {
            wire_header: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            sender_index: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            receiver_index: u32::from_le_bytes(bytes[8..12].try_into().ok()?),
            unencrypted_ephemeral: Key(bytes.slice(12..44)),
            encrypted_nothing: bytes.slice(44..60),
            mac1: bytes.slice(60..76),
            mac2: bytes.slice(76..92),
        })
    }
}

#[derive(Clone)]
pub struct CookieReplyMessage {
    pub receiver_index: u32,
    pub nonce: Bytes,
    pub encrypted_cookie: Bytes,
    pub wire_header: u32,
}

impl CookieReplyMessage {
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(64);
        buf.put_u32_le(self.wire_header);
        buf.put_u32_le(self.receiver_index);
        buf.put_slice(&self.nonce);
        buf.put_slice(&self.encrypted_cookie);
        buf.freeze()
    }

    pub fn from_bytes(bytes: Bytes) -> Option<Self> {
        if bytes.len() != 64 {
            return None;
        }
        Some(Self {
            wire_header: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            receiver_index: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            nonce: bytes.slice(8..32),
            encrypted_cookie: bytes.slice(32..64),
        })
    }
}

#[derive(Clone)]
pub struct DataMessage {
    pub receiver_index: u32,
    pub counter: u64,
    pub encrypted_data: Bytes,
    pub wire_header: u32,
}

impl DataMessage {
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(16 + self.encrypted_data.len());
        buf.put_u32_le(self.wire_header);
        buf.put_u32_le(self.receiver_index);
        buf.put_u64_le(self.counter);
        buf.put_slice(&self.encrypted_data);
        buf.freeze()
    }

    pub fn from_bytes(bytes: Bytes) -> Option<Self> {
        if bytes.len() < 32 {
            return None;
        }
        Some(Self {
            wire_header: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            receiver_index: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            counter: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            encrypted_data: bytes.slice(16..),
        })
    }
}

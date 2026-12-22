// Allowed-IP routing table.

use ipnet::IpNet;
use parking_lot::RwLock;
use patricia_tree::PatriciaMap;
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn try_from_string(s: &str) -> Result<Self, String> {
        let net: IpNet = s.parse().map_err(|_| format!("invalid CIDR: {s}"))?;
        Ok(Cidr {
            address: net.addr(),
            prefix: net.prefix_len(),
        })
    }

    pub fn from_string(s: &str) -> Self {
        Self::try_from_string(s).expect("Invalid CIDR format")
    }

    pub fn to_bit_string(&self) -> String {
        String::from_utf8(self.to_bit_key()).expect("bit key is ASCII")
    }

    fn to_bit_key(&self) -> Vec<u8> {
        let mut key = Vec::with_capacity(self.prefix as usize);
        match self.address {
            IpAddr::V4(ip) => append_bits(&mut key, &ip.octets(), self.prefix),
            IpAddr::V6(ip) => append_bits(&mut key, &ip.octets(), self.prefix),
        }
        key
    }
}

fn append_bits(out: &mut Vec<u8>, bytes: &[u8], prefix: u8) {
    let mut remaining = prefix as usize;
    for byte in bytes {
        for bit in (0..8).rev() {
            if remaining == 0 {
                return;
            }
            out.push(if byte & (1 << bit) == 0 { b'0' } else { b'1' });
            remaining -= 1;
        }
    }
}

fn write_bits(out: &mut [u8; 128], bytes: &[u8]) -> usize {
    let mut index = 0;
    for byte in bytes {
        for bit in (0..8).rev() {
            out[index] = if byte & (1 << bit) == 0 { b'0' } else { b'1' };
            index += 1;
        }
    }
    index
}

pub struct RoutingTable<T> {
    ipv4: RwLock<PatriciaMap<T>>,
    ipv6: RwLock<PatriciaMap<T>>,
}

impl<T: Clone> RoutingTable<T> {
    pub fn new() -> Self {
        Self {
            ipv4: RwLock::new(PatriciaMap::new()),
            ipv6: RwLock::new(PatriciaMap::new()),
        }
    }

    pub fn insert(&self, cidr: &Cidr, value: T) {
        let key = cidr.to_bit_key();
        let mut guard = if cidr.address.is_ipv4() {
            self.ipv4.write()
        } else {
            self.ipv6.write()
        };
        guard.insert(key, value);
    }

    pub fn remove(&self, cidr: &Cidr) {
        let key = cidr.to_bit_key();
        let mut guard = if cidr.address.is_ipv4() {
            self.ipv4.write()
        } else {
            self.ipv6.write()
        };
        guard.remove(&key);
    }

    pub fn find_best_match(&self, addr: IpAddr) -> Option<T> {
        let mut key = [0u8; 128];
        let key_len = match addr {
            IpAddr::V4(ip) => write_bits(&mut key, &ip.octets()),
            IpAddr::V6(ip) => write_bits(&mut key, &ip.octets()),
        };

        let guard = if addr.is_ipv4() {
            self.ipv4.read()
        } else {
            self.ipv6.read()
        };

        guard
            .get_longest_common_prefix(&key[..key_len])
            .map(|(_k, v)| v.clone())
    }

    pub fn clear(&self) {
        self.ipv4.write().clear();
        self.ipv6.write().clear();
    }

    pub fn size(&self) -> usize {
        self.ipv4.read().len() + self.ipv6.read().len()
    }
}

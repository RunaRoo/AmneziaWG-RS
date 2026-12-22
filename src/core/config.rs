use crate::routing::Cidr;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::str::FromStr;

#[derive(Clone, Debug, PartialEq)]
pub struct InterfaceConfig {
    pub private_key: String,
    pub addresses: Vec<Cidr>,
    pub listen_port: Option<u16>,
    pub dns_servers: Vec<IpAddr>,
    pub post_up: Vec<String>,
    pub post_down: Vec<String>,
    pub mtu: u32,

    pub awg_jc: u32,
    pub awg_jmin: u32,
    pub awg_jmax: u32,
    pub awg_s1: u32,
    pub awg_s2: u32,
    pub awg_s3: u32,
    pub awg_s4: u32,
    pub awg_h1: String,
    pub awg_h2: String,
    pub awg_h3: String,
    pub awg_h4: String,
    pub awg_i1: String,
    pub awg_i2: String,
    pub awg_i3: String,
    pub awg_i4: String,
    pub awg_i5: String,

    pub header_protection_key: Option<String>,
    pub content_padding_addition: String,
    pub rekey_after_time: String,
    pub rekey_timeout: String,
    pub reject_after_time: String,
    pub keepalive_timeout: String,
    pub max_handshake_attempts: String,
    pub infinite_handshakes: bool,
    pub random_trailers: bool,
    pub disable_cookies: bool,

    pub mlkem512_private_key: Option<String>,
    pub mlkem768_private_key: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PeerConfig {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub allowed_ips: Vec<Cidr>,
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive: Option<u32>,
    pub persistent_keepalive_range: Option<String>,
    pub mlkem512_public_key: Option<String>,
    pub mlkem768_public_key: Option<String>,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn first<'a>(props: &'a HashMap<String, Vec<String>>, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| props.get(*name)?.first().map(String::as_str))
}

fn parse_u32(
    props: &HashMap<String, Vec<String>>,
    names: &[&str],
    default: u32,
) -> io::Result<u32> {
    match first(props, names) {
        Some(value) => value
            .parse::<u32>()
            .map_err(|_| invalid(format!("{} must be an unsigned integer", names[0]))),
        None => Ok(default),
    }
}

fn parse_bool(
    props: &HashMap<String, Vec<String>>,
    names: &[&str],
    default: bool,
) -> io::Result<bool> {
    match first(props, names) {
        Some(value) => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "1" | "on" => Ok(true),
            "false" | "no" | "0" | "off" => Ok(false),
            _ => Err(invalid(format!("{} must be true or false", names[0]))),
        },
        None => Ok(default),
    }
}

fn validate_range(name: &str, value: &str) -> io::Result<()> {
    let (min, max) = if let Some((a, b)) = value.split_once('-') {
        let min = a
            .trim()
            .parse::<u64>()
            .map_err(|_| invalid(format!("{name} has an invalid minimum")))?;
        let max = b
            .trim()
            .parse::<u64>()
            .map_err(|_| invalid(format!("{name} has an invalid maximum")))?;
        (min, max)
    } else {
        let v = value
            .trim()
            .parse::<u64>()
            .map_err(|_| invalid(format!("{name} must be N or MIN-MAX")))?;
        (v, v)
    };
    if min > max {
        return Err(invalid(format!("{name} minimum cannot exceed maximum")));
    }
    Ok(())
}

fn validate_base64_len(name: &str, value: &str, expected: usize) -> io::Result<()> {
    let decoded = STANDARD
        .decode(value.trim())
        .map_err(|_| invalid(format!("{name} must be valid Base64")))?;
    if decoded.len() != expected {
        return Err(invalid(format!(
            "{name} must decode to {expected} bytes, got {}",
            decoded.len()
        )));
    }
    if decoded.iter().all(|b| *b == 0) {
        return Err(invalid(format!("{name} cannot be all-zero")));
    }
    Ok(())
}

fn parse_cidrs(values: Option<&Vec<String>>) -> io::Result<Vec<Cidr>> {
    let mut out = Vec::new();
    if let Some(values) = values {
        for raw in values.iter().flat_map(|s| s.split(',')) {
            let raw = raw.trim();
            let net: ipnet::IpNet = raw
                .parse()
                .map_err(|_| invalid(format!("invalid CIDR: {raw}")))?;
            out.push(Cidr {
                address: net.addr(),
                prefix: net.prefix_len(),
            });
        }
    }
    Ok(out)
}

fn parse_endpoint(s: &str) -> Option<SocketAddr> {
    if let Ok(addr) = SocketAddr::from_str(s) {
        return Some(addr);
    }
    s.to_socket_addrs().ok().and_then(|mut iter| iter.next())
}

pub fn parse(file_path: &Path) -> io::Result<(InterfaceConfig, Vec<PeerConfig>)> {
    let file = File::open(file_path)?;
    parse_reader(BufReader::new(file))
}

pub fn parse_text(text: &str) -> io::Result<(InterfaceConfig, Vec<PeerConfig>)> {
    parse_reader(io::Cursor::new(text.as_bytes()))
}

fn parse_reader(reader: impl BufRead) -> io::Result<(InterfaceConfig, Vec<PeerConfig>)> {
    let lines = reader.lines();
    let mut interface_props: HashMap<String, Vec<String>> = HashMap::new();
    let mut peer_props_list: Vec<HashMap<String, Vec<String>>> = Vec::new();
    let mut section: Option<usize> = None;

    for line in lines {
        let line = line?.trim().to_string();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.eq_ignore_ascii_case("[interface]") {
            section = Some(usize::MAX);
            continue;
        }
        if line.eq_ignore_ascii_case("[peer]") {
            peer_props_list.push(HashMap::new());
            section = Some(peer_props_list.len() - 1);
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let value = raw_value.trim().to_string();
        match section {
            Some(usize::MAX) => interface_props.entry(key).or_default().push(value),
            Some(idx) => peer_props_list[idx].entry(key).or_default().push(value),
            None => {
                return Err(invalid(
                    "configuration value appears before [Interface] or [Peer]",
                ));
            }
        }
    }

    let private_key = first(&interface_props, &["privatekey"])
        .map(str::to_owned)
        .ok_or_else(|| invalid("Missing Interface.PrivateKey"))?;
    validate_base64_len("Interface.PrivateKey", &private_key, 32)?;

    let dns_servers = match interface_props.get("dns") {
        Some(values) => values
            .iter()
            .flat_map(|value| value.split(','))
            .map(|value| {
                value
                    .trim()
                    .parse::<IpAddr>()
                    .map_err(|_| invalid(format!("invalid DNS address: {value}")))
            })
            .collect::<io::Result<Vec<_>>>()?,
        None => Vec::new(),
    };

    let awg_jmin = parse_u32(&interface_props, &["jmin", "awgjmin"], 0)?;
    let awg_jmax = parse_u32(&interface_props, &["jmax", "awgjmax"], 0)?;
    if awg_jmin > awg_jmax {
        return Err(invalid("Jmin cannot exceed Jmax"));
    }

    let awg_s1 = parse_u32(&interface_props, &["s1", "awgs1"], 0)?;
    let awg_s2 = parse_u32(&interface_props, &["s2", "awgs2"], 0)?;
    let awg_s3 = parse_u32(&interface_props, &["s3", "awgs3"], 0)?;
    let awg_s4 = parse_u32(&interface_props, &["s4", "awgs4"], 0)?;

    let header_protection_key = first(
        &interface_props,
        &["headerprotectionkey", "awgheaderprotectionkey"],
    )
    .map(str::to_owned);
    if let Some(key) = &header_protection_key {
        validate_base64_len("HeaderProtectionKey", key, 32)?;
        if [awg_s1, awg_s2, awg_s3, awg_s4].iter().any(|s| *s < 12) {
            return Err(invalid("HeaderProtectionKey requires S1-S4 >= 12"));
        }
    }

    let content_padding_addition = first(
        &interface_props,
        &["contentpaddingaddition", "awgcontentpaddingaddition"],
    )
    .unwrap_or("0")
    .to_owned();
    let rekey_after_time = first(&interface_props, &["rekeyaftertime"])
        .unwrap_or("120")
        .to_owned();
    let rekey_timeout = first(&interface_props, &["rekeytimeout"])
        .unwrap_or("5")
        .to_owned();
    let reject_after_time = first(&interface_props, &["rejectaftertime"])
        .unwrap_or("180")
        .to_owned();
    let keepalive_timeout = first(&interface_props, &["keepalivetimeout"])
        .unwrap_or("10")
        .to_owned();
    let max_handshake_attempts = first(&interface_props, &["maxhandshakeattempts"])
        .unwrap_or("0")
        .to_owned();
    let infinite_handshakes = parse_bool(&interface_props, &["infinitehandshakes"], true)?;
    for (name, value) in [
        ("ContentPaddingAddition", &content_padding_addition),
        ("RekeyAfterTime", &rekey_after_time),
        ("RekeyTimeout", &rekey_timeout),
        ("RejectAfterTime", &reject_after_time),
        ("KeepaliveTimeout", &keepalive_timeout),
        ("MaxHandshakeAttempts", &max_handshake_attempts),
    ] {
        validate_range(name, value)?;
    }
    if !infinite_handshakes {
        let max_attempts = max_handshake_attempts
            .split_once('-')
            .map(|(_, max)| max.trim())
            .unwrap_or(max_handshake_attempts.trim())
            .parse::<u32>()
            .unwrap_or(0);
        if max_attempts == 0 {
            return Err(invalid(
                "InfiniteHandshakes=false requires MaxHandshakeAttempts > 0",
            ));
        }
    }

    let mlkem512_private_key = first(&interface_props, &["mlkem512privatekey"]).map(str::to_owned);
    let mlkem768_private_key = first(&interface_props, &["mlkem768privatekey"]).map(str::to_owned);
    if mlkem512_private_key.is_some() && mlkem768_private_key.is_some() {
        return Err(invalid(
            "ML-KEM-512 and ML-KEM-768 cannot be enabled on the same interface",
        ));
    }
    #[cfg(not(feature = "pqc"))]
    if mlkem512_private_key.is_some() || mlkem768_private_key.is_some() {
        return Err(invalid(
            "ML-KEM keys require a binary built with --features pqc",
        ));
    }
    if let Some(key) = &mlkem512_private_key {
        validate_base64_len("MLKEM512PrivateKey", key, 64)?;
    }
    if let Some(key) = &mlkem768_private_key {
        validate_base64_len("MLKEM768PrivateKey", key, 64)?;
    }
    let iface_config = InterfaceConfig {
        private_key,
        addresses: parse_cidrs(interface_props.get("address"))?,
        listen_port: first(&interface_props, &["listenport"])
            .map(str::parse::<u16>)
            .transpose()
            .map_err(|_| invalid("ListenPort must be a valid port"))?,
        dns_servers,
        post_up: interface_props.get("postup").cloned().unwrap_or_default(),
        post_down: interface_props.get("postdown").cloned().unwrap_or_default(),
        mtu: parse_u32(&interface_props, &["mtu"], 1420)?,
        awg_jc: parse_u32(&interface_props, &["jc", "awgjc"], 0)?,
        awg_jmin,
        awg_jmax,
        awg_s1,
        awg_s2,
        awg_s3,
        awg_s4,
        awg_h1: first(&interface_props, &["h1", "awgh1"])
            .unwrap_or("1-1")
            .to_owned(),
        awg_h2: first(&interface_props, &["h2", "awgh2"])
            .unwrap_or("2-2")
            .to_owned(),
        awg_h3: first(&interface_props, &["h3", "awgh3"])
            .unwrap_or("3-3")
            .to_owned(),
        awg_h4: first(&interface_props, &["h4", "awgh4"])
            .unwrap_or("4-4")
            .to_owned(),
        awg_i1: first(&interface_props, &["i1", "awgi1"])
            .unwrap_or("")
            .to_owned(),
        awg_i2: first(&interface_props, &["i2", "awgi2"])
            .unwrap_or("")
            .to_owned(),
        awg_i3: first(&interface_props, &["i3", "awgi3"])
            .unwrap_or("")
            .to_owned(),
        awg_i4: first(&interface_props, &["i4", "awgi4"])
            .unwrap_or("")
            .to_owned(),
        awg_i5: first(&interface_props, &["i5", "awgi5"])
            .unwrap_or("")
            .to_owned(),
        header_protection_key,
        content_padding_addition,
        rekey_after_time,
        rekey_timeout,
        reject_after_time,
        keepalive_timeout,
        max_handshake_attempts,
        infinite_handshakes,
        random_trailers: parse_bool(&interface_props, &["randomtrailers"], false)?,
        disable_cookies: parse_bool(
            &interface_props,
            &["disablecookies", "disablecookie"],
            false,
        )?,
        mlkem512_private_key,
        mlkem768_private_key,
    };

    for (name, value) in [
        ("H1", &iface_config.awg_h1),
        ("H2", &iface_config.awg_h2),
        ("H3", &iface_config.awg_h3),
        ("H4", &iface_config.awg_h4),
    ] {
        validate_range(name, value)?;
    }

    let mut peer_configs = Vec::with_capacity(peer_props_list.len());
    let mut seen_peer_keys = HashSet::new();
    for props in peer_props_list {
        let public_key = first(&props, &["publickey"])
            .map(str::to_owned)
            .ok_or_else(|| invalid("Missing Peer.PublicKey"))?;
        validate_base64_len("Peer.PublicKey", &public_key, 32)?;
        if !seen_peer_keys.insert(public_key.clone()) {
            return Err(invalid("duplicate Peer.PublicKey"));
        }
        let mlkem512_public_key = first(&props, &["mlkem512publickey"]).map(str::to_owned);
        let mlkem768_public_key = first(&props, &["mlkem768publickey"]).map(str::to_owned);
        if mlkem512_public_key.is_some() && mlkem768_public_key.is_some() {
            return Err(invalid(
                "a peer cannot configure both MLKEM512PublicKey and MLKEM768PublicKey",
            ));
        }
        if let Some(key) = &mlkem512_public_key {
            validate_base64_len("MLKEM512PublicKey", key, 800)?;
        }
        if let Some(key) = &mlkem768_public_key {
            validate_base64_len("MLKEM768PublicKey", key, 1184)?;
        }
        if iface_config.mlkem512_private_key.is_none()
            && iface_config.mlkem768_private_key.is_none()
            && (mlkem512_public_key.is_some() || mlkem768_public_key.is_some())
        {
            return Err(invalid(
                "peer configures ML-KEM but Interface has no matching ML-KEM private key",
            ));
        }
        if iface_config.mlkem512_private_key.is_some() && mlkem768_public_key.is_some() {
            return Err(invalid(
                "peer specifies MLKEM768PublicKey but interface uses MLKEM512PrivateKey",
            ));
        }
        if iface_config.mlkem768_private_key.is_some() && mlkem512_public_key.is_some() {
            return Err(invalid(
                "peer specifies MLKEM512PublicKey but interface uses MLKEM768PrivateKey",
            ));
        }

        let persistent_keepalive_range = first(&props, &["persistentkeepalive"]).map(str::to_owned);
        if let Some(value) = &persistent_keepalive_range {
            validate_range("PersistentKeepalive", value)?;
        }
        let persistent_keepalive = persistent_keepalive_range.as_deref().and_then(|s| {
            if s.contains('-') {
                None
            } else {
                s.parse::<u32>().ok()
            }
        });

        let preshared_key = first(&props, &["presharedkey"]).map(str::to_owned);
        if let Some(key) = &preshared_key {
            validate_base64_len("Peer.PresharedKey", key, 32)?;
        }

        #[cfg(target_os = "windows")]
        if !iface_config.dns_servers.is_empty() {
            if let Some(endpoint) = first(&props, &["endpoint"]) {
                if endpoint.parse::<SocketAddr>().is_err() {
                    return Err(invalid(
                        "Endpoint must use an IP address when DNS is configured on Windows; system resolver fallback is prohibited",
                    ));
                }
            }
        }
        let endpoint = match first(&props, &["endpoint"]) {
            Some(value) => Some(
                parse_endpoint(value)
                    .ok_or_else(|| invalid(format!("invalid Endpoint: {value}")))?,
            ),
            None => None,
        };

        peer_configs.push(PeerConfig {
            public_key,
            preshared_key,
            allowed_ips: parse_cidrs(props.get("allowedips"))?,
            endpoint,
            persistent_keepalive,
            persistent_keepalive_range,
            mlkem512_public_key,
            mlkem768_public_key,
        });
    }

    validate(&iface_config, &peer_configs)?;
    Ok((iface_config, peer_configs))
}

pub fn validate(iface: &InterfaceConfig, peers: &[PeerConfig]) -> io::Result<()> {
    validate_base64_len("Interface.PrivateKey", &iface.private_key, 32)?;
    if iface.mtu < 576 || iface.mtu > 65_535 {
        return Err(invalid("MTU must be between 576 and 65535"));
    }
    if iface.awg_jmin > iface.awg_jmax {
        return Err(invalid("Jmin cannot exceed Jmax"));
    }
    for (name, value) in [
        ("H1", &iface.awg_h1),
        ("H2", &iface.awg_h2),
        ("H3", &iface.awg_h3),
        ("H4", &iface.awg_h4),
        ("ContentPaddingAddition", &iface.content_padding_addition),
        ("RekeyAfterTime", &iface.rekey_after_time),
        ("RekeyTimeout", &iface.rekey_timeout),
        ("RejectAfterTime", &iface.reject_after_time),
        ("KeepaliveTimeout", &iface.keepalive_timeout),
        ("MaxHandshakeAttempts", &iface.max_handshake_attempts),
    ] {
        validate_range(name, value)?;
    }
    if !iface.infinite_handshakes {
        let max_attempts = iface
            .max_handshake_attempts
            .split_once('-')
            .map(|(_, max)| max.trim())
            .unwrap_or(iface.max_handshake_attempts.trim())
            .parse::<u32>()
            .unwrap_or(0);
        if max_attempts == 0 {
            return Err(invalid(
                "InfiniteHandshakes=false requires MaxHandshakeAttempts > 0",
            ));
        }
    }
    if let Some(key) = &iface.header_protection_key {
        validate_base64_len("HeaderProtectionKey", key, 32)?;
        if [iface.awg_s1, iface.awg_s2, iface.awg_s3, iface.awg_s4]
            .iter()
            .any(|v| *v < 12)
        {
            return Err(invalid("HeaderProtectionKey requires S1-S4 >= 12"));
        }
    }
    if iface.mlkem512_private_key.is_some() && iface.mlkem768_private_key.is_some() {
        return Err(invalid(
            "ML-KEM-512 and ML-KEM-768 cannot be enabled on the same interface",
        ));
    }
    #[cfg(not(feature = "pqc"))]
    if iface.mlkem512_private_key.is_some() || iface.mlkem768_private_key.is_some() {
        return Err(invalid(
            "ML-KEM keys require a binary built with --features pqc",
        ));
    }
    if let Some(key) = &iface.mlkem512_private_key {
        validate_base64_len("MLKEM512PrivateKey", key, 64)?;
    }
    if let Some(key) = &iface.mlkem768_private_key {
        validate_base64_len("MLKEM768PrivateKey", key, 64)?;
    }
    // Expand the 64-byte seed once here so a bad key is reported by `validate`
    // (config editors, hot reload) and not only when the Node starts.
    #[cfg(feature = "pqc")]
    crate::core::pqc::PqcDecapsulator::from_keys(
        iface.mlkem512_private_key.as_deref(),
        iface.mlkem768_private_key.as_deref(),
    )
    .map_err(|e| invalid(&format!("Interface ML-KEM private key: {e}")))?;

    let mut seen = HashSet::new();
    for peer in peers {
        validate_base64_len("Peer.PublicKey", &peer.public_key, 32)?;
        if !seen.insert(peer.public_key.as_str()) {
            return Err(invalid("duplicate Peer.PublicKey"));
        }
        if let Some(key) = &peer.preshared_key {
            validate_base64_len("Peer.PresharedKey", key, 32)?;
        }
        if let Some(value) = &peer.persistent_keepalive_range {
            validate_range("PersistentKeepalive", value)?;
        }
        if peer.mlkem512_public_key.is_some() && peer.mlkem768_public_key.is_some() {
            return Err(invalid(
                "a peer cannot configure both MLKEM512PublicKey and MLKEM768PublicKey",
            ));
        }
        if let Some(key) = &peer.mlkem512_public_key {
            validate_base64_len("MLKEM512PublicKey", key, 800)?;
        }
        if let Some(key) = &peer.mlkem768_public_key {
            validate_base64_len("MLKEM768PublicKey", key, 1184)?;
        }
        // FIPS 203 encapsulation-key check (modulus), so a bad key fails at
        // start instead of silently disabling this peer's handshakes.
        #[cfg(feature = "pqc")]
        crate::core::pqc::PqcEncapsulator::from_keys(
            peer.mlkem512_public_key.as_deref(),
            peer.mlkem768_public_key.as_deref(),
        )
        .map_err(|e| invalid(&format!("Peer ML-KEM public key: {e}")))?;
        if iface.mlkem512_private_key.is_none()
            && iface.mlkem768_private_key.is_none()
            && (peer.mlkem512_public_key.is_some() || peer.mlkem768_public_key.is_some())
        {
            return Err(invalid(
                "peer configures ML-KEM but Interface has no matching ML-KEM private key",
            ));
        }
        if iface.mlkem512_private_key.is_some() && peer.mlkem768_public_key.is_some() {
            return Err(invalid(
                "peer specifies MLKEM768PublicKey but interface uses MLKEM512PrivateKey",
            ));
        }
        if iface.mlkem768_private_key.is_some() && peer.mlkem512_public_key.is_some() {
            return Err(invalid(
                "peer specifies MLKEM512PublicKey but interface uses MLKEM768PrivateKey",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ranges() {
        assert!(validate_range("test", "10-20").is_ok());
        assert!(validate_range("test", "20-10").is_err());
        assert!(validate_range("test", "oops").is_err());
    }

    #[test]
    fn defaults_to_infinite_handshakes() {
        let path =
            std::env::temp_dir().join(format!("awg-config-{}-infinite.conf", std::process::id()));
        let key = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        std::fs::write(
            &path,
            format!("[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.1/24\n"),
        )
        .unwrap();
        let (iface, _) = parse(&path).unwrap();
        let _ = std::fs::remove_file(path);
        assert_eq!(iface.max_handshake_attempts, "0");
        assert!(iface.infinite_handshakes);
    }

    #[test]
    fn finite_handshakes_require_positive_attempt_limit() {
        let path =
            std::env::temp_dir().join(format!("awg-config-{}-finite.conf", std::process::id()));
        let key = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        std::fs::write(
            &path,
            format!(
                "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.1/24\nInfiniteHandshakes = false\nMaxHandshakeAttempts = 0\n"
            ),
        ).unwrap();
        let result = parse(&path);
        let _ = std::fs::remove_file(path);
        assert!(result.is_err());
    }

    #[test]
    fn rejects_invalid_cidr_without_panicking() {
        let path =
            std::env::temp_dir().join(format!("awg-config-{}-cidr.conf", std::process::id()));
        let key = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        std::fs::write(
            &path,
            format!("[Interface]\nPrivateKey = {key}\nAddress = definitely-not-a-cidr\n"),
        )
        .unwrap();
        let result = parse(&path);
        let _ = std::fs::remove_file(path);
        assert!(result.is_err());
    }
}

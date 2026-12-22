//! Platform-independent validation for strict tunnel DNS policy.
use crate::config::PeerConfig;
use std::{io, net::IpAddr};
pub fn validate_routes(dns: &[IpAddr], peers: &[PeerConfig]) -> io::Result<()> {
    for ip in dns {
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return Err(io::Error::other(format!(
                "DNS {ip} must be a unicast address reachable inside the tunnel"
            )));
        }
        if peers
            .iter()
            .any(|p| p.endpoint.is_some_and(|e| e.ip() == *ip))
        {
            return Err(io::Error::other(
                "DNS server cannot also be an outer tunnel endpoint",
            ));
        }
        if !peers.iter().any(|p| {
            p.allowed_ips
                .iter()
                .any(|c| ipnet::IpNet::new(c.address, c.prefix).is_ok_and(|net| net.contains(ip)))
        }) {
            return Err(io::Error::other(format!(
                "DNS {ip} is not covered by any peer AllowedIPs; system DNS fallback is prohibited"
            )));
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_text;
    fn peers(routes: &str, endpoint: &str) -> Vec<PeerConfig> {
        parse_text(&format!("[Interface]\nPrivateKey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n[Peer]\nPublicKey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs={routes}\n{endpoint}\n")).unwrap().1
    }
    #[test]
    fn split_routes_must_cover_each_dns_family() {
        let dns = vec!["10.0.0.53".parse().unwrap(), "fd00::53".parse().unwrap()];
        assert!(validate_routes(&dns, &peers("10.0.0.0/24,fd00::/64", "")).is_ok());
        assert!(validate_routes(&dns, &peers("10.0.0.0/24", "")).is_err());
    }
    #[test]
    fn uncovered_dns_is_never_system_fallback() {
        assert!(validate_routes(&["9.9.9.9".parse().unwrap()], &peers("10.0.0.0/8", "")).is_err());
    }
    #[test]
    fn physical_endpoint_cannot_double_as_dns() {
        assert!(
            validate_routes(
                &["9.9.9.9".parse().unwrap()],
                &peers("0.0.0.0/0", "Endpoint=9.9.9.9:51820")
            )
            .is_err()
        );
    }
    #[test]
    fn loopback_dns_is_rejected_even_in_full_tunnel() {
        assert!(validate_routes(&["127.0.0.1".parse().unwrap()], &peers("0.0.0.0/0", "")).is_err());
    }
}

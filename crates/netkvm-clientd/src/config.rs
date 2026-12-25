//! Configuration directory, identity loading and local network helpers.

use std::net::IpAddr;
#[cfg(unix)]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(not(unix))]
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};

use netkvm_crypto::identity::Identity;

use crate::ClientdError;

/// PEM certificate file for the client identity.
pub const IDENTITY_CERT_FILE: &str = "cert.pem";
/// PEM private key file for the client identity.
pub const IDENTITY_KEY_FILE: &str = "key.pem";
/// Trust store file inside the config directory.
pub const TRUST_STORE_FILE: &str = "truststore.toml";
/// Default port used by the long-running client daemon.
pub const DEFAULT_BIND: &str = "0.0.0.0:24800";
/// Default port used by the one-shot pairing listener.
pub const DEFAULT_PAIR_BIND: &str = "0.0.0.0:24801";
/// Protocol version sent in `ClientHello`.
pub const PROTOCOL_VERSION: u8 = 1;

/// Resolve the config directory from the CLI flag, environment, or defaults.
pub fn resolve_config_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    if let Some(dir) = std::env::var_os("NETKVM_CONFIG_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        if !dir.is_empty() {
            return PathBuf::from(dir).join("netkvm");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".config").join("netkvm");
        }
    }
    PathBuf::from("/etc/netkvm")
}

/// Load the client identity from `config_dir`, generating and saving it on
/// first use.
pub fn load_or_create_identity(
    config_dir: &Path,
    common_name: &str,
) -> Result<Identity, ClientdError> {
    std::fs::create_dir_all(config_dir)?;
    let cert_path = config_dir.join(IDENTITY_CERT_FILE);
    let key_path = config_dir.join(IDENTITY_KEY_FILE);
    if cert_path.exists() && key_path.exists() {
        Ok(Identity::load_from_files(&cert_path, &key_path)?)
    } else {
        let identity = Identity::generate(common_name)?;
        identity.save_to_files(&cert_path, &key_path)?;
        Ok(identity)
    }
}

/// Return the trust store path for a config directory.
pub fn trust_store_path(config_dir: &Path) -> PathBuf {
    config_dir.join(TRUST_STORE_FILE)
}

/// Discover non-loopback local IP addresses for the pairing CLI banner.
pub fn local_ip_addresses() -> Vec<IpAddr> {
    let mut addrs = platform_ip_addresses();
    addrs.sort();
    addrs.dedup();
    addrs
}

#[cfg(unix)]
fn platform_ip_addresses() -> Vec<IpAddr> {
    let mut result = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `ifap` is a valid out-pointer and freed with `freeifaddrs` below.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return result;
    }
    let mut current = ifap;
    while !current.is_null() {
        // SAFETY: `current` comes from the kernel-populated `ifaddrs` list.
        let ifa = unsafe { &*current };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: non-null `ifa_addr` points to a valid sockaddr.
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            match family {
                libc::AF_INET => {
                    // SAFETY: family is AF_INET, so the cast is valid.
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        result.push(IpAddr::V4(ip));
                    }
                }
                libc::AF_INET6 => {
                    // SAFETY: family is AF_INET6, so the cast is valid.
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if !ip.is_loopback() && !ip.is_unspecified() && !is_link_local_v6(ip) {
                        result.push(IpAddr::V6(ip));
                    }
                }
                _ => {}
            }
        }
        // SAFETY: follow the linked list.
        current = unsafe { (*current).ifa_next };
    }
    // SAFETY: `ifap` was returned by `getifaddrs`.
    unsafe { libc::freeifaddrs(ifap) };
    result
}

#[cfg(unix)]
fn is_link_local_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(not(unix))]
fn platform_ip_addresses() -> Vec<IpAddr> {
    let mut result = Vec::new();
    if let Ok(socket) = UdpSocket::bind("0.0.0.0:0") {
        if socket.connect("8.8.8.8:80").is_ok() {
            if let Ok(SocketAddr::V4(addr)) = socket.local_addr() {
                if !addr.ip().is_loopback() && !addr.ip().is_unspecified() {
                    result.push(IpAddr::V4(*addr.ip()));
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_created_once_and_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let first = load_or_create_identity(dir.path(), "netkvm-client").unwrap();
        let second = load_or_create_identity(dir.path(), "netkvm-client").unwrap();
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert!(dir.path().join(IDENTITY_CERT_FILE).exists());
        assert!(dir.path().join(IDENTITY_KEY_FILE).exists());
    }

    #[test]
    fn explicit_config_dir_wins() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            resolve_config_dir(Some(dir.path().to_path_buf())),
            dir.path().to_path_buf()
        );
    }
}

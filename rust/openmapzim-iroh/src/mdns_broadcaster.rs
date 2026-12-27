use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use mdns_sd::{IfKind, IfPredicate, ServiceDaemon, ServiceEvent, ServiceInfo};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

pub const MDNS_SERVICE_NOSIGNALMESH: &str = "_nosignalmesh._tcp.local.";
pub const MDNS_SERVICE_OPENMAPZIM: &str = "_openmapzim._tcp.local.";
pub const MDNS_SCHEMA_VERSION: &str = "openmapzim.mesh.v1";

/// Pure-Rust LAN mDNS-SD advertisement configuration for `nosignalmesh-node`.
///
/// Advertises local LAN HTTP/QUIC reachability strictly on the local multicast segment
/// (independent of `--strip-private-addrs`, which strips private IPs from public WAN
/// `EndpointAddr` and tickets).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MdnsBroadcastConfig {
    pub enabled: bool,
    pub endpoint_id: String,
    pub site_name: String,
    pub http_port: u16,
    pub quic_port: u16,
    pub version: String,
    /// Optional explicit non-loopback IP address when `--listen` binds a specific interface IP.
    /// When `None` (e.g. `0.0.0.0`), `mdns-sd` auto-populates per-interface LAN addresses.
    pub explicit_bind_ip: Option<IpAddr>,
}

impl MdnsBroadcastConfig {
    pub fn service_types() -> [&'static str; 2] {
        [MDNS_SERVICE_NOSIGNALMESH, MDNS_SERVICE_OPENMAPZIM]
    }

    pub fn txt_properties(&self) -> Vec<(String, String)> {
        vec![
            ("schema".to_string(), MDNS_SCHEMA_VERSION.to_string()),
            ("node_id".to_string(), self.endpoint_id.clone()),
            ("site".to_string(), self.site_name.clone()),
            ("quic_port".to_string(), self.quic_port.to_string()),
            ("version".to_string(), self.version.clone()),
        ]
    }

    pub fn txt_properties_map(&self) -> HashMap<String, String> {
        self.txt_properties().into_iter().collect()
    }

    /// DNS-SD instance label (RFC 1035 safe, <= 63 bytes).
    pub fn instance_name(&self) -> String {
        let short_id: String = self.endpoint_id.chars().take(8).collect();
        let clean_site = sanitize_dns_label(&self.site_name, "node");
        let raw = if short_id.is_empty() {
            format!("nosignalmesh-{clean_site}")
        } else {
            format!("nosignalmesh-{clean_site}-{short_id}")
        };
        truncate_label(&raw, 63)
    }

    /// `.local.` mDNS host name for SRV/A/AAAA records (RFC 6762).
    pub fn host_name(&self) -> String {
        let short_id: String = self.endpoint_id.chars().take(8).collect();
        let clean_site = sanitize_dns_label(&self.site_name, "node");
        let base = if short_id.is_empty() {
            format!("nosignalmesh-{clean_site}")
        } else {
            format!("nosignalmesh-{clean_site}-{short_id}")
        };
        format!("{}.local.", truncate_label(&base, 63))
    }

    /// Builds the `mdns-sd` [`ServiceInfo`] entries for both `_nosignalmesh._tcp.local.`
    /// and `_openmapzim._tcp.local.`.
    pub fn build_service_infos(&self) -> Result<Vec<ServiceInfo>> {
        let instance = self.instance_name();
        let host = self.host_name();
        let props = self.txt_properties_map();
        let mut out = Vec::with_capacity(2);
        for svc_type in Self::service_types() {
            let info = match self.explicit_bind_ip {
                Some(ip) if !ip.is_unspecified() && !ip.is_loopback() => {
                    ServiceInfo::new(svc_type, &instance, &host, ip, self.http_port, props.clone())
                        .with_context(|| format!("building mDNS ServiceInfo for {svc_type}"))?
                }
                _ => ServiceInfo::new(svc_type, &instance, &host, "", self.http_port, props.clone())
                    .with_context(|| format!("building mDNS ServiceInfo for {svc_type}"))?
                    .enable_addr_auto(),
            };
            out.push(info);
        }
        Ok(out)
    }
}

/// Returns `true` for container/virtual bridge/tunnel interface names that should NOT
/// be advertised on LAN mDNS (while preserving real host NICs and TrueNAS bridges like `br0`).
pub fn is_excluded_virtual_iface(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    if low == "lo"
        || low == "lo0"
        || low.starts_with("docker")
        || low.starts_with("veth")
        || low.starts_with("virbr")
        || low.starts_with("cni")
        || low.starts_with("flannel")
        || low.starts_with("cali")
        || low.starts_with("podman")
        || low.starts_with("kube")
        || low.starts_with("tailscale")
        || low.starts_with("wg")
        || low.starts_with("utun")
        || low.starts_with("tun")
        || low.starts_with("awdl")
        || low.starts_with("llw")
    {
        return true;
    }
    // Docker user-defined network bridges follow `br-<12 hex chars>`, whereas
    // TrueNAS/Linux physical LAN host bridges are `br0`, `br1`, etc.
    if let Some(rest) = low.strip_prefix("br-") {
        if rest.len() >= 8 && rest.chars().all(|c| c.is_ascii_hexdigit()) {
            return true;
        }
    }
    false
}

fn sanitize_dns_label(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        fallback.to_string()
    } else {
        out
    }
}

fn truncate_label(raw: &str, max_len: usize) -> String {
    let mut s: String = raw.chars().take(max_len).collect();
    while s.ends_with('-') {
        s.pop();
    }
    if s.is_empty() {
        "nosignalmesh".to_string()
    } else {
        s
    }
}

/// A LAN `nosignalmesh-node` peer discovered via mDNS-SD (`_nosignalmesh._tcp.local.`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredLanPeer {
    pub node_id: String,
    pub site: String,
    pub ip: IpAddr,
    pub http_port: u16,
    pub quic_port: u16,
    pub last_seen_unix: u64,
}

impl DiscoveredLanPeer {
    pub fn http_base_url(&self) -> String {
        match self.ip {
            IpAddr::V4(v4) => format!("http://{v4}:{}", self.http_port),
            IpAddr::V6(v6) => format!("http://[{v6}]:{}", self.http_port),
        }
    }
}

/// Passive LAN mDNS-SD browser that discovers `_nosignalmesh._tcp.local.` peers on the local
/// segment (even when the local Desktop node itself binds loopback and does not advertise).
pub struct MdnsLanPeerBrowser {
    daemon: ServiceDaemon,
    stop: Arc<AtomicBool>,
}

impl MdnsLanPeerBrowser {
    pub fn start(
        self_node_id: String,
        peers_store: Arc<RwLock<HashMap<String, DiscoveredLanPeer>>>,
    ) -> Result<Self> {
        let daemon = ServiceDaemon::new().context("starting pure-Rust mDNS-SD browser daemon")?;
        let _ = daemon.disable_interface(IfKind::LoopbackV4);
        let _ = daemon.disable_interface(IfKind::LoopbackV6);
        let _ = daemon.disable_interface(IfKind::Predicate(IfPredicate::new(|intf| {
            is_excluded_virtual_iface(&intf.name)
        })));
        let receiver = daemon
            .browse(MDNS_SERVICE_NOSIGNALMESH)
            .context("browsing _nosignalmesh._tcp.local.")?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let self_id_lc = self_node_id.trim().to_ascii_lowercase();

        std::thread::Builder::new()
            .name("mdns-lan-browser".to_string())
            .spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    match receiver.recv_timeout(Duration::from_millis(500)) {
                        Ok(ServiceEvent::ServiceResolved(info)) => {
                            let node_id = info
                                .get_property_val_str("node_id")
                                .unwrap_or_default()
                                .trim()
                                .to_ascii_lowercase();
                            if !self_id_lc.is_empty() && node_id == self_id_lc {
                                continue;
                            }
                            let preferred_ip = info
                                .get_addresses_v4()
                                .into_iter()
                                .find(|ip| !ip.is_loopback() && !ip.is_unspecified())
                                .map(IpAddr::V4)
                                .or_else(|| {
                                    info.get_addresses()
                                        .iter()
                                        .map(|s| s.to_ip_addr())
                                        .find(|ip| !ip.is_loopback() && !ip.is_unspecified())
                                });
                            let Some(ip) = preferred_ip else {
                                continue;
                            };
                            let http_port = info.get_port();
                            if http_port == 0 {
                                continue;
                            }
                            let quic_port = info
                                .get_property_val_str("quic_port")
                                .and_then(|s| s.parse::<u16>().ok())
                                .unwrap_or(0);
                            let site = info
                                .get_property_val_str("site")
                                .unwrap_or_else(|| info.get_fullname())
                                .to_string();
                            let key = if node_id.is_empty() {
                                info.get_fullname().to_string()
                            } else {
                                node_id.clone()
                            };
                            let now_unix = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            peers_store.write().insert(
                                key,
                                DiscoveredLanPeer {
                                    node_id,
                                    site,
                                    ip,
                                    http_port,
                                    quic_port,
                                    last_seen_unix: now_unix,
                                },
                            );
                        }
                        Ok(ServiceEvent::ServiceRemoved(_ty, fullname)) => {
                            let mut guard = peers_store.write();
                            guard.retain(|k, v| k != &fullname && v.site != fullname);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            if e.to_string().to_ascii_lowercase().contains("disconnected") {
                                break;
                            }
                        }
                    }
                }
            })
            .context("spawning mDNS LAN peer browser thread")?;

        Ok(Self { daemon, stop })
    }

    pub fn shutdown(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.daemon.stop_browse(MDNS_SERVICE_NOSIGNALMESH);
        if let Ok(rx) = self.daemon.shutdown() {
            let _ = rx.recv_timeout(Duration::from_millis(500));
        }
    }
}

/// Active LAN mDNS-SD broadcaster handle; call [`MdnsBroadcaster::shutdown`] on SIGTERM/SIGINT
/// to send goodbye packets (`TTL=0`) and cleanly stop the background mDNS daemon.
pub struct MdnsBroadcaster {
    daemon: ServiceDaemon,
    registered_fullnames: Vec<String>,
    config: MdnsBroadcastConfig,
}

impl MdnsBroadcaster {
    /// Starts the mDNS-SD responder and registers `_nosignalmesh._tcp.local.` and
    /// `_openmapzim._tcp.local.`. Returns `Ok(None)` when `config.enabled == false`.
    pub fn start(config: MdnsBroadcastConfig) -> Result<Option<Self>> {
        if !config.enabled {
            return Ok(None);
        }
        let daemon = ServiceDaemon::new().context("starting pure-Rust mDNS-SD ServiceDaemon")?;

        // Exclude loopback and container virtual bridges so LAN clients (Android NsdManager /
        // macOS Bonjour) always receive reachable LAN IPv4/IPv6 addresses (e.g. 192.0.2.5).
        let _ = daemon.disable_interface(IfKind::LoopbackV4);
        let _ = daemon.disable_interface(IfKind::LoopbackV6);
        let _ = daemon.disable_interface(IfKind::Predicate(IfPredicate::new(|intf| {
            is_excluded_virtual_iface(&intf.name)
        })));

        let infos = config.build_service_infos()?;
        let mut fullnames = Vec::with_capacity(infos.len());
        for info in infos {
            let fullname = info.get_fullname().to_string();
            daemon
                .register(info)
                .with_context(|| format!("registering mDNS service {fullname}"))?;
            fullnames.push(fullname);
        }

        tracing::info!(
            "mDNS-SD LAN broadcaster registered {} on http_port={} quic_port={} site={} node_id={}",
            fullnames.join(", "),
            config.http_port,
            config.quic_port,
            config.site_name,
            config.endpoint_id
        );

        Ok(Some(Self {
            daemon,
            registered_fullnames: fullnames,
            config,
        }))
    }

    pub fn registered_fullnames(&self) -> &[String] {
        &self.registered_fullnames
    }

    pub fn config(&self) -> &MdnsBroadcastConfig {
        &self.config
    }

    /// Gracefully unregisters all advertised services (sending mDNS goodbye packets)
    /// and shuts down the daemon.
    pub fn shutdown(self) {
        for fullname in &self.registered_fullnames {
            match self.daemon.unregister(fullname) {
                Ok(rx) => {
                    let _ = rx.recv_timeout(Duration::from_millis(750));
                }
                Err(err) => {
                    tracing::debug!("mDNS unregister for {fullname} returned: {err}");
                }
            }
        }
        if let Ok(rx) = self.daemon.shutdown() {
            let _ = rx.recv_timeout(Duration::from_millis(750));
        }
        tracing::info!(
            "mDNS-SD LAN broadcaster unregistered {} service(s) cleanly",
            self.registered_fullnames.len()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdns_service_registration_config_populates_both_services_and_txt_records() {
        let cfg = MdnsBroadcastConfig {
            enabled: true,
            endpoint_id: "a815eb3d00e1e248aa5e21fa07efc9ff4969013ba42f0cb1a98fc201697569d3"
                .to_string(),
            site_name: "replica-01".to_string(),
            http_port: 8093,
            quic_port: 11204,
            version: env!("CARGO_PKG_VERSION").to_string(),
            explicit_bind_ip: None,
        };

        assert_eq!(
            MdnsBroadcastConfig::service_types(),
            ["_nosignalmesh._tcp.local.", "_openmapzim._tcp.local."]
        );
        assert_eq!(cfg.instance_name(), "nosignalmesh-replica-01-a815eb3d");
        assert_eq!(cfg.host_name(), "nosignalmesh-replica-01-a815eb3d.local.");

        let infos = cfg.build_service_infos().expect("build_service_infos");
        assert_eq!(infos.len(), 2);
        assert_eq!(infos[0].get_type(), "_nosignalmesh._tcp.local.");
        assert_eq!(infos[1].get_type(), "_openmapzim._tcp.local.");

        for info in &infos {
            assert_eq!(info.get_port(), 8093);
            assert!(info.is_addr_auto(), "unspecified bind should use addr_auto");
            assert_eq!(info.get_hostname(), "nosignalmesh-replica-01-a815eb3d.local.");
            assert_eq!(
                info.get_property_val_str("schema"),
                Some("openmapzim.mesh.v1")
            );
            assert_eq!(
                info.get_property_val_str("node_id"),
                Some("a815eb3d00e1e248aa5e21fa07efc9ff4969013ba42f0cb1a98fc201697569d3")
            );
            assert_eq!(info.get_property_val_str("site"), Some("replica-01"));
            assert_eq!(info.get_property_val_str("quic_port"), Some("11204"));
            assert_eq!(
                info.get_property_val_str("version"),
                Some(env!("CARGO_PKG_VERSION"))
            );
        }
    }

    #[test]
    fn mdns_disabled_config_returns_none_without_spawning_daemon() {
        let cfg = MdnsBroadcastConfig {
            enabled: false,
            endpoint_id: "a815eb3d00e1e248aa5e21fa07efc9ff4969013ba42f0cb1a98fc201697569d3"
                .to_string(),
            site_name: "seeder-a".to_string(),
            http_port: 8093,
            quic_port: 11204,
            version: "0.1.0".to_string(),
            explicit_bind_ip: None,
        };
        let handle = MdnsBroadcaster::start(cfg).expect("disabled start should succeed");
        assert!(handle.is_none());
    }

    #[test]
    fn virtual_container_interface_filter_blocks_docker_bridges_but_keeps_truenas_br0() {
        assert!(is_excluded_virtual_iface("docker0"));
        assert!(is_excluded_virtual_iface("br-9f3c2a1b4d8e"));
        assert!(is_excluded_virtual_iface("veth123456"));
        assert!(is_excluded_virtual_iface("virbr0"));
        assert!(is_excluded_virtual_iface("lo"));
        assert!(is_excluded_virtual_iface("tailscale0"));

        // Physical LAN interfaces & TrueNAS host bridges MUST remain enabled.
        assert!(!is_excluded_virtual_iface("br0"));
        assert!(!is_excluded_virtual_iface("br1"));
        assert!(!is_excluded_virtual_iface("eno1"));
        assert!(!is_excluded_virtual_iface("enp4s0"));
        assert!(!is_excluded_virtual_iface("eth0"));
        assert!(!is_excluded_virtual_iface("en0"));
    }

    #[test]
    fn mdns_explicit_lan_ip_disables_addr_auto_and_pins_address() {
        let ip: IpAddr = "192.0.2.5".parse().unwrap();
        let cfg = MdnsBroadcastConfig {
            enabled: true,
            endpoint_id: "a815eb3d00e1e248aa5e21fa07efc9ff4969013ba42f0cb1a98fc201697569d3"
                .to_string(),
            site_name: "Home NAS / Lab!".to_string(),
            http_port: 8093,
            quic_port: 11204,
            version: "0.1.0".to_string(),
            explicit_bind_ip: Some(ip),
        };
        assert_eq!(cfg.instance_name(), "nosignalmesh-home-nas-lab-a815eb3d");
        let infos = cfg.build_service_infos().unwrap();
        assert!(!infos[0].is_addr_auto());
        assert!(infos[0].get_addresses().contains(&ip));
    }
}

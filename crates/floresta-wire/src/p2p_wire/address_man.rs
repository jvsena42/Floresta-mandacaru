// SPDX-License-Identifier: MIT OR Apache-2.0

//! Address manager is a module that keeps track of known peer addresses and associated
//! metadata. This module is very important in keeping our node protected against targeted
//! attacks, like eclipse attacks.

use core::fmt::Display;
use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::net::Ipv6Addr;
use core::net::SocketAddr;
use core::str::FromStr;
use std::collections::HashMap;
use std::collections::HashSet;
use std::fs::read_to_string;
use std::path::Path;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use bitcoin::Network;
use bitcoin::p2p::ServiceFlags;
use bitcoin::p2p::address::AddrV2;
use bitcoin::p2p::address::AddrV2Message;
use floresta_chain::DnsSeed;
use floresta_common::service_flags;
use rand::RngExt;
use rand::seq::IteratorRandom;
use serde::Deserialize;
use serde::Serialize;
use tracing::debug;
use tracing::error;
use tracing::info;
use tracing::warn;

use crate::bitcoin_socket_addr::BitcoinSocketAddr;
use crate::bitcoin_socket_addr::InvalidAddressError;
use crate::onion::OnionV3Addr;

/// How long we'll wait before trying to connect to a peer that failed
const RETRY_TIME: u64 = 10 * 60; // 10 minutes

/// The minimum amount of addresses we need to have on the [`AddressMan`].
const MIN_ADDRESSES: usize = 15;

/// The minimum amount of CBF-capable addresses we need to have on the [`AddressMan`].
const MIN_ADDRESSES_CBF: usize = 5;

/// The minimum amount of Utreexo-capable addresses we need to have on the [`AddressMan`].
const MIN_ADDRESSES_UTREEXO: usize = 2;

/// If we haven't heard from a peer in this amount of time, we consider its info stale
/// and add it to the NeverTried bucket
const ASSUME_STALE: u64 = 24 * 60 * 60; // 24 hours

/// How many addresses we keep in our address manager
const MAX_ADDRESSES: usize = 50_000;

/// A type alias for a list of addresses to send to our peers
type AddressToSend = Vec<(AddrV2, u64, ServiceFlags, u16)>;

#[derive(Debug, Copy, Clone, PartialEq, Deserialize, Serialize)]
/// A local state for how we see this peer. It helps us during peer selection,
/// by keeping track of our past encounters with this node (if any),
/// helping us to find live peers more easily, and avoid troublesome peers.
pub enum AddressState {
    /// We never tried this peer before, so we don't know what to expect. This variant
    /// also applies to peers that we tried to connect, but failed or we didn't connect
    /// to for a long time.
    NeverTried,

    /// We tried this peer before, and had success at least once, so we know what to expect
    Tried(u64),

    /// This peer misbehaved and we banned them until this time, in seconds since the Unix epoch.
    /// Use [`AddressMan::ban_address`] to set it.
    Banned(u64),

    /// We are connected to this peer right now
    Connected,

    /// We tried connecting, but failed
    Failed(u64),
}

/// All the networks we might receive addresses for
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReachableNetworks {
    IPv4,
    IPv6,
    TorV3,
    I2P,
    Cjdns,
}

impl ReachableNetworks {
    /// All networks Floresta is aware of.
    pub const ALL: [Self; 5] = [Self::IPv4, Self::IPv6, Self::TorV3, Self::I2P, Self::Cjdns];

    /// Networks this implementation currently supports.
    pub const SUPPORTED: [Self; 3] = [Self::IPv4, Self::IPv6, Self::TorV3];

    /// The supported networks a node can actually reach. Onion services need a SOCKS5 proxy
    /// that routes to Tor; without one, onion addresses would only waste connection attempts.
    pub fn reachable(has_onion_route: bool) -> Vec<Self> {
        Self::SUPPORTED
            .into_iter()
            .filter(|net| has_onion_route || *net != Self::TorV3)
            .collect()
    }
}

impl Display for ReachableNetworks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::IPv4 => write!(f, "ipv4"),
            Self::IPv6 => write!(f, "ipv6"),
            Self::TorV3 => write!(f, "onion"),
            Self::I2P => write!(f, "i2p"),
            Self::Cjdns => write!(f, "cjdns"),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
/// Per-network address manager statistics.
pub struct NetworkStats {
    /// Number of new (untried) addresses.
    pub new: u64,

    /// Number of tried addresses.
    pub tried: u64,
}

impl NetworkStats {
    pub const fn total(&self) -> u64 {
        self.new + self.tried
    }
}

#[derive(Debug, Default, Clone, Copy)]
/// Address manager statistics broken down by network.
///
/// Differently from
pub struct ConnectionStats {
    pub ipv4: NetworkStats,
    pub ipv6: NetworkStats,
    pub onion: NetworkStats,
    pub i2p: NetworkStats,
    pub cjdns: NetworkStats,
}

#[derive(Debug, Clone, PartialEq)]
/// How do we store peers locally
pub struct LocalAddress {
    /// An actual address
    address: BitcoinSocketAddr,

    /// Last time we successfully connected to this peer, only relevant is state == State::Tried
    last_connected: u64,

    /// Our local state for this peer, as defined in AddressState
    state: AddressState,

    /// Network services announced by this peer
    services: ServiceFlags,

    /// Random id for this peer
    pub id: usize,
}

impl Display for LocalAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let addr: String = self
            .get_net_address()
            .map(|ip| ip.to_string())
            .unwrap_or(String::from("unknown"));

        write!(f, "{}:{}", addr, self.address.get_port())
    }
}

impl From<BitcoinSocketAddr> for LocalAddress {
    fn from(value: BitcoinSocketAddr) -> Self {
        Self {
            address: value,
            last_connected: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            state: AddressState::NeverTried,
            services: ServiceFlags::NONE,

            // TODO(Davidson): Refactor `id` to be a `u64`?
            id: rand::random::<u64>() as usize,
        }
    }
}

impl From<AddrV2Message> for LocalAddress {
    fn from(value: AddrV2Message) -> Self {
        let socket_addr = BitcoinSocketAddr::new(value.addr, value.port);
        Self {
            address: socket_addr,
            last_connected: value.time.into(),
            state: AddressState::NeverTried,
            services: value.services,
            // TODO(Davidson): Refactor `id` to be a `u64`?
            id: rand::random::<u64>() as usize,
        }
    }
}

impl FromStr for LocalAddress {
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let address = value.parse::<BitcoinSocketAddr>()?;

        Ok(Self::new(
            address,
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            super::address_man::AddressState::NeverTried,
            ServiceFlags::NONE,
            // TODO(Davidson): Refactor `id` to be a `u64`?
            rand::random::<u64>() as usize,
        ))
    }

    type Err = InvalidAddressError;
}

impl LocalAddress {
    /// Creates an address we haven't tried yet from an IP and a port
    ///
    /// An IPv4 address written as IPv6 (`::ffff:a.b.c.d`) becomes a regular IPv4 one. Otherwise
    /// it would skip our checks for local and made-up addresses.
    fn from_ip(ip: IpAddr, port: u16) -> Self {
        let address = match ip.to_canonical() {
            IpAddr::V4(ip) => AddrV2::Ipv4(ip),
            IpAddr::V6(ip) => AddrV2::Ipv6(ip),
        };

        BitcoinSocketAddr::new(address, port).into()
    }

    pub fn new(
        address: BitcoinSocketAddr,
        last_connected: u64,
        state: AddressState,
        services: ServiceFlags,
        id: usize,
    ) -> Self {
        Self {
            address,
            last_connected,
            state,
            services,
            id,
        }
    }

    /// Get the [`SocketAddr`] for this [`LocalAddress`].
    pub fn as_bitcoin_socket_addr(&self) -> &BitcoinSocketAddr {
        &self.address
    }

    /// Get the `port` for this [`LocalAddress`].
    pub fn get_port(&self) -> u16 {
        self.address.get_port()
    }

    /// Set the `port` for this [`LocalAddress`].
    pub fn set_port(&mut self, port: u16) {
        self.address.set_port(port);
    }

    /// Get the [`ServiceFlags`] for this [`LocalAddress`].
    pub fn get_services(&self) -> ServiceFlags {
        self.services
    }

    /// Set the [`ServiceFlags`] for this [`LocalAddress`].
    pub fn set_services(&mut self, services: ServiceFlags) {
        self.services = services;
    }

    pub fn get_socket_addr(&self) -> Option<SocketAddr> {
        let ip = match self.as_addrv2() {
            AddrV2::Ipv6(ipv6) => IpAddr::V6(*ipv6),
            AddrV2::Ipv4(ipv4) => IpAddr::V4(*ipv4),

            _ => return None,
        };

        let port = self.get_port();
        Some(SocketAddr::new(ip, port))
    }

    /// Returns the inner [`OnionV3Addr`] if this is an [`AddrV2::TorV3`].
    ///
    /// Returns [`None`] if this is another address kind.
    pub fn get_onion_addr(&self) -> Option<OnionV3Addr> {
        if let AddrV2::TorV3(addr) = self.as_addrv2() {
            return Some(OnionV3Addr::from(*addr));
        }

        None
    }

    /// Return an IP address associated with this peer address, if any
    ///
    /// Note: For domain-based addresses such as Tor and I2P this function will return [`None`]
    pub const fn get_net_address(&self) -> Option<IpAddr> {
        match *self.address.as_addrv2() {
            // IPV4
            AddrV2::Ipv4(ipv4) => Some(IpAddr::V4(ipv4)),

            // IPV6
            AddrV2::Ipv6(ipv6) => Some(IpAddr::V6(ipv6)),

            // CJDNS
            AddrV2::Cjdns(cjdns) => Some(IpAddr::V6(cjdns)),

            // Others - These are domain-based, and can't be encoded as an IP address
            _ => None,
        }
    }

    /// Returns a reference to the inner [`BitcoinSocketAddr`].
    pub fn as_addrv2(&self) -> &AddrV2 {
        self.address.as_addrv2()
    }

    /// Converts this [`LocalAddress`] into an [`AddrV2`]
    pub fn into_addrv2(self) -> AddrV2 {
        self.address.into_addrv2()
    }

    /// Return whether the address can be reached from our node
    ///
    /// Some addresses are not reachable from the global internet,
    /// those includes documentation, reserved and private ones ranges.
    /// Since we can't connect with them, there's no point into keeping them
    const fn is_routable(&self) -> bool {
        match self.address.as_addrv2() {
            AddrV2::Ipv4(ipv4) => Self::is_routable_ipv4(ipv4),
            AddrV2::Ipv6(ipv6) => Self::is_routable_ipv6(ipv6),
            AddrV2::Cjdns(address) => {
                let octets = address.octets();
                // CJDNS addresses use a special range for local addresses (FC00::/8)
                // See: https://github.com/cjdelisle/cjdns/tree/master/doc#what-is-notable-about-cjdns-why-should-i-use-it
                octets[0] == 0xFC
            }
            _ => true,
        }
    }

    /// Returns whether this is an ipv4 address in 240.0.0.0/4, reserved by RFC 1112
    ///
    /// VPNs such as Orbot answer DNS queries with made-up addresses from this range, and map them
    /// back to the hostname when we connect. They work while that VPN session lasts, and mean
    /// nothing to other nodes or after it ends.
    pub(crate) const fn is_vpn_made_up(&self) -> bool {
        match self.address.as_addrv2() {
            AddrV2::Ipv4(ip) => ip.octets()[0] >= 240,
            _ => false,
        }
    }

    /// Returns whether an ipv4 address is publicly routable
    const fn is_routable_ipv4(ip: &Ipv4Addr) -> bool {
        // Code taken from bitcoinfuzz commit: 7619d400bbd8078b8dc51d077c900f0b54f9cfcf/
        let octets = ip.octets();

        // 0.0.0.0/8 - "This" network
        if octets[0] == 0 {
            return false;
        }

        // Loopback, broadcast, private (RFC 1918)
        if ip.is_loopback() || ip.is_broadcast() || ip.is_private() {
            return false;
        }

        // RFC 2544 - Benchmarking - 198.18.0.0/15
        if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
            return false;
        }

        // RFC 3927 - Link-Local - 169.254.0.0/16
        if ip.is_link_local() {
            return false;
        }

        // RFC 6598 - Shared Address Space (CGNAT) - 100.64.0.0/10
        if octets[0] == 100 && (octets[1] >= 64 && octets[1] <= 127) {
            return false;
        }

        // RFC 5737 - Documentation (TEST-NET-1, TEST-NET-2, TEST-NET-3)
        if ip.is_documentation() {
            return false;
        }

        true
    }

    /// Returns whether an ipv6 address is publicly routable
    #[rustfmt::skip]
    const fn is_routable_ipv6(ip: &Ipv6Addr) -> bool {
        let octets = ip.octets();

        // Unspecified, loopback, unique local (RFC 4193 - fc00::/7)
        if ip.is_unspecified() || ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00 {
            return false;
        }

        // RFC 4843 - ORCHID - 2001:10::/28
        if octets[0] == 0x20 && octets[1] == 0x01 && octets[2] == 0x00 && (octets[3] & 0xF0) == 0x10 {
            return false;
        }

        // RFC 4862 - Link-local - fe80::/64
        if octets[0] == 0xFE && (octets[1] & 0xC0) == 0x80 {
            return false;
        }

        // RFC 7343 - ORCHIDv2 - 2001:20::/28
        if octets[0] == 0x20 && octets[1] == 0x01 && octets[2] == 0x00 && (octets[3] & 0xf0) == 0x20 {
            return false;
        }

        true
    }

    /// Return whether an address is good to connect to
    pub fn is_good_address(&self) -> bool {
        if !self.is_routable() {
            return false;
        }

        matches!(self.state, AddressState::Connected)
            || matches!(self.state, AddressState::Tried(_))
    }
}

#[derive(Clone)]
/// A module that keeps track of known addresses and chooses addresses that our node can connect
pub struct AddressMan {
    /// A map of all peers we know, mapping the address id to the actual address.
    addresses: HashMap<usize, LocalAddress>,

    /// The address and port of every entry in `addresses`, to find duplicates without going
    /// through all of them.
    known_addresses: HashSet<BitcoinSocketAddr>,

    /// All indexes of "good" addresses
    ///
    /// Good peers are those which we think are live, and haven't banned yet.
    /// If we try to connect with one peer, and the connection doesn't succeed,
    /// this peer is assumed to be down and removed from good addresses for some time.
    good_addresses: Vec<usize>,

    /// A map of a set of good peers indexes by their [`ServiceFlags`]
    ///
    /// We use this to make peer selection, if we are looking for a specific kind of peer (like utreexo or CBF peers)
    good_peers_by_service: HashMap<ServiceFlags, Vec<usize>>,

    /// A map of a set of peers indexes by their [`ServiceFlags`]
    ///
    /// This works similarly to `good_peers_by_service`. However, we keep all peers here, not only good peers
    peers_by_service: HashMap<ServiceFlags, Vec<usize>>,

    /// The maximum number of entries this address manager can hold
    max_size: usize,

    /// The networks we can reach
    reachable_networks: HashSet<ReachableNetworks>,
}

impl AddressMan {
    /// Creates a new address manager
    ///
    /// `max_size` is the maximum number of addresses to keep in memory. If None is provided,
    /// a default of 50,000 addresses is used.
    pub fn new(max_size: Option<usize>, reachable_networks: &[ReachableNetworks]) -> Self {
        let reachable_networks: HashSet<ReachableNetworks> =
            reachable_networks.iter().cloned().collect();

        Self {
            addresses: HashMap::new(),
            known_addresses: HashSet::new(),
            good_addresses: Vec::new(),
            good_peers_by_service: HashMap::new(),
            peers_by_service: HashMap::new(),
            max_size: max_size.unwrap_or(MAX_ADDRESSES),
            reachable_networks,
        }
    }

    /// Returns the current timestamp since the epoch
    fn time_since_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Add a new address to our list of known address
    ///
    /// Addresses made up by a VPN are ignored, see [`Self::push_dns_seed_addresses`].
    pub fn push_addresses(&mut self, addresses: &[LocalAddress]) {
        self.push_addresses_inner(addresses.iter().filter(|address| !address.is_vpn_made_up()));
    }

    /// Like [`Self::push_addresses`], for addresses that our DNS resolver has just returned
    ///
    /// Behind a VPN that makes up addresses, those are the only ones the resolver returns, and we
    /// can connect to them. They are never saved to disk or sent to other peers.
    pub fn push_dns_seed_addresses(&mut self, addresses: &[LocalAddress]) {
        self.push_addresses_inner(addresses.iter());
    }

    fn push_addresses_inner<'a>(&mut self, addresses: impl Iterator<Item = &'a LocalAddress>) {
        for address in addresses {
            let id = address.id;
            // don't add addresses that don't have the minimum required services
            if !address.services.has(ServiceFlags::WITNESS)
                || !address.services.has(ServiceFlags::NETWORK_LIMITED)
            {
                continue;
            }

            // don't add addresses from networks we can't reach
            if !self.is_net_reachable(address) {
                continue;
            }

            if !address.is_routable() {
                continue;
            }

            // don't add duplicate addresses
            if self.known_addresses.contains(&address.address) {
                continue;
            }

            if let std::collections::hash_map::Entry::Vacant(e) = self.addresses.entry(id) {
                e.insert(address.clone());
                self.known_addresses.insert(address.address.clone());

                let is_good = address.is_good_address();
                if is_good {
                    self.good_addresses.push(id);
                }

                // This id is new, so it can't be in these lists yet
                for service in Self::indexed_services() {
                    if !address.services.has(service) {
                        continue;
                    }

                    self.peers_by_service.entry(service).or_default().push(id);
                    if is_good {
                        self.good_peers_by_service
                            .entry(service)
                            .or_default()
                            .push(id);
                    }
                }
            }
        }

        // Open up space by pruning old addresses
        self.prune_addresses();
    }

    /// Check if we can reach this address based on our reachable networks
    fn is_net_reachable(&self, address: &LocalAddress) -> bool {
        match address.address.as_addrv2() {
            AddrV2::Ipv4(_) => self.reachable_networks.contains(&ReachableNetworks::IPv4),
            AddrV2::Ipv6(_) => self.reachable_networks.contains(&ReachableNetworks::IPv6),
            AddrV2::TorV3(_) => self.reachable_networks.contains(&ReachableNetworks::TorV3),
            AddrV2::I2p(_) => self.reachable_networks.contains(&ReachableNetworks::I2P),
            AddrV2::Cjdns(_) => self.reachable_networks.contains(&ReachableNetworks::Cjdns),
            _ => false,
        }
    }

    /// Remove addresses that we last heard of, until we are under the limit
    /// of addresses to keep.
    fn prune_addresses(&mut self) {
        let excess = self.addresses.len().saturating_sub(self.max_size);
        if excess == 0 {
            return;
        }

        let mut oldest_ids: Vec<_> = self
            .addresses
            .iter()
            .map(|(&id, addr)| (id, addr.last_connected))
            .collect();

        oldest_ids.sort_by_key(|&(_, last_connected)| last_connected);

        let removed: HashSet<_> = oldest_ids
            .into_iter()
            .take(excess)
            .map(|(id, _)| id)
            .collect();

        for &id in &removed {
            self.remove_address(id);
        }

        // Drop the removed ids from every list in a single pass
        self.good_addresses.retain(|id| !removed.contains(id));
        for peers in self.good_peers_by_service.values_mut() {
            peers.retain(|id| !removed.contains(id));
        }
        for peers in self.peers_by_service.values_mut() {
            peers.retain(|id| !removed.contains(id));
        }
    }

    /// Removes an address, but not its id from the lists that point to it
    fn remove_address(&mut self, id: usize) {
        if let Some(removed) = self.addresses.remove(&id) {
            self.known_addresses.remove(&removed.address);
        }
    }

    /// Return addresses from the [`AddressMan`] filtered by their [`ServiceFlags`].
    fn get_addresses_by_service(&self, service: ServiceFlags) -> Vec<LocalAddress> {
        self.good_peers_by_service
            .get(&service)
            .map(|peer_ids| {
                peer_ids
                    .iter()
                    .filter_map(|id| self.addresses.get(id).cloned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether the address manager has an address advertising the given service
    /// that we could dial right now: never tried, tried with success, or failed
    /// long enough ago to deserve another attempt.
    ///
    /// Used by peer-rotation logic that should avoid churning an outgoing slot
    /// unless we actually have a replacement candidate to dial. Addresses that
    /// are banned, connected or recently failed don't count: evicting a healthy
    /// peer for them only ends with another peer lacking the service.
    ///
    /// `allow_onion` must match what the dial will use, or an onion-only candidate would justify
    /// an eviction the dial then cannot fill.
    pub fn has_address_for_service(&self, service: ServiceFlags, allow_onion: bool) -> bool {
        self.try_with_service(service, allow_onion).is_some()
    }

    /// Returns address manager statistics broken down by network type.
    pub(crate) fn get_connection_stats(&self) -> ConnectionStats {
        let mut stats = ConnectionStats::default();

        for addr in self.addresses.values() {
            let bucket = match &addr.address.as_addrv2() {
                AddrV2::Ipv4(_) => &mut stats.ipv4,
                AddrV2::Ipv6(_) => &mut stats.ipv6,
                AddrV2::TorV3(_) => &mut stats.onion,
                AddrV2::I2p(_) => &mut stats.i2p,
                AddrV2::Cjdns(_) => &mut stats.cjdns,
                _ => continue,
            };

            match addr.state {
                AddressState::Banned(_) => continue,
                AddressState::Tried(_) | AddressState::Connected => bucket.tried += 1,
                AddressState::NeverTried | AddressState::Failed(_) => bucket.new += 1,
            }
        }

        stats
    }

    /// Check if we have enough addresses on the address manager.
    #[rustfmt::skip]
    pub fn enough_addresses(&self) -> bool {
        if self.good_addresses.len() < MIN_ADDRESSES {
            return false;
        }

        if self.get_addresses_by_service(ServiceFlags::COMPACT_FILTERS).len() < MIN_ADDRESSES_CBF {
            return false;
        }

        if self.get_addresses_by_service(service_flags::UTREEXO.into()).len() < MIN_ADDRESSES_UTREEXO {
            return false;
        }

        true
    }

    /// The services we look peers up by. Asking for any other service finds no address.
    fn indexed_services() -> [ServiceFlags; 4] {
        [
            ServiceFlags::NONE, // this means any peer
            ServiceFlags::NETWORK,
            ServiceFlags::COMPACT_FILTERS,
            service_flags::UTREEXO.into(),
        ]
    }

    fn push_if_has_service(&mut self, address: &LocalAddress, service: ServiceFlags) {
        if !address.services.has(service) {
            return;
        }

        let addresses = self.peers_by_service.entry(service).or_default();
        if !addresses.contains(&address.id) {
            self.peers_by_service
                .entry(service)
                .or_default()
                .push(address.id);
        }

        let addresses = self.good_peers_by_service.entry(service).or_default();
        if !addresses.contains(&address.id) && address.is_good_address() {
            self.good_peers_by_service
                .entry(service)
                .or_default()
                .push(address.id);
        }
    }

    pub fn get_addresses_to_send(&self) -> AddressToSend {
        self.good_addresses
            .iter()
            .filter_map(|id| {
                let address = self.addresses.get(id)?;
                if address.is_vpn_made_up() {
                    return None;
                }

                Some((
                    address.address.as_addrv2().clone(),
                    address.last_connected,
                    address.services,
                    address.get_port(),
                ))
            })
            .collect()
    }

    fn do_lookup(host: &str, default_port: u16, socks5: Option<SocketAddr>) -> Vec<LocalAddress> {
        let ips = match socks5 {
            Some(proxy) => {
                debug!("Performing DNS lookup for host: {host}, using SOCKS5 proxy: {proxy}");
                // SOCKS5 proxy lookup (proxied DNS-over-HTTPS).
                dns_proxy::lookup_host_via_proxy(host, proxy).unwrap_or_else(|e| {
                    error!("DNS lookup via SOCKS5 proxy failed: {e}");
                    Vec::new()
                })
            }
            None => {
                debug!("Performing DNS lookup for host: {host}, using the system resolver");
                // System lookup (usually unencrypted, resolver sees both query and our IP).
                dns_lookup::lookup_host(host).unwrap_or_else(|e| {
                    error!("DNS lookup failed: {e}");
                    Vec::new()
                })
            }
        };

        if ips.is_empty() {
            warn!("No peer addresses read from DNS host: {host}");
        } else {
            info!("Fetched {} peer addresses from DNS host: {host}", ips.len());
        }

        ips.into_iter()
            .map(|ip| LocalAddress::from_ip(ip, default_port))
            .collect()
    }

    pub fn get_seeds_from_dns(
        seed: &DnsSeed,
        default_port: u16,
        socks5: Option<SocketAddr>,
    ) -> Result<Vec<LocalAddress>, std::io::Error> {
        let mut addresses = Vec::new();
        let now = Self::time_since_unix();

        // ask for utreexo peers (if filtering is available)
        if seed.filters.has(service_flags::UTREEXO.into()) {
            let host = format!("x1000.{}", seed.seed);
            let _addresses = Self::do_lookup(&host, default_port, socks5);
            let _addresses = _addresses.into_iter().map(|mut x| {
                x.services = ServiceFlags::NETWORK_LIMITED
                    | service_flags::UTREEXO.into()
                    | ServiceFlags::WITNESS;
                x.state = AddressState::Tried(now);
                x
            });

            addresses.extend(_addresses);
        }

        // ask for compact filter peers (if filtering is available)
        if seed.filters.has(ServiceFlags::COMPACT_FILTERS) {
            let host = format!("x49.{}", seed.seed);
            let _addresses = Self::do_lookup(&host, default_port, socks5);
            let _addresses = _addresses.into_iter().map(|mut x| {
                // x49 is NETWORK | WITNESS | COMPACT_FILTERS
                x.services = ServiceFlags::COMPACT_FILTERS
                    | ServiceFlags::NETWORK
                    | ServiceFlags::NETWORK_LIMITED
                    | ServiceFlags::WITNESS;
                x.state = AddressState::Tried(now);
                x
            });

            addresses.extend(_addresses);
        }

        // ask for any peer (if filtering is available)
        if seed.filters.has(ServiceFlags::WITNESS) {
            let host = format!("x9.{}", seed.seed);
            let _addresses = Self::do_lookup(&host, default_port, socks5);
            let _addresses = _addresses.into_iter().map(|mut x| {
                // x9 is NETWORK | WITNESS
                x.services =
                    ServiceFlags::NETWORK | ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS;
                x.state = AddressState::Tried(now);
                x
            });

            addresses.extend(_addresses);
        }

        // ask for any peer (if filtering isn't available)
        if seed.filters == ServiceFlags::NONE {
            let _addresses = Self::do_lookup(seed.seed, default_port, socks5);
            let _addresses = _addresses.into_iter().map(|mut x| {
                x.services = ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS;
                x.state = AddressState::Tried(now);
                x
            });

            addresses.extend(_addresses);
        }

        Ok(addresses)
    }

    /// Returns a new random address to open a new connection, we try to get addresses with
    /// a set of features supported for our peers
    ///
    /// If no peers are known with the required service bit, we may return a random peer.
    /// Service bits are learned from DNS seeds or peer gossip and may be outdated or
    /// inaccurate, so we sometimes try random peers expecting they might implement the service.
    pub fn get_address_to_connect(
        &mut self,
        required_service: ServiceFlags,
        feeler: bool,
    ) -> Option<(usize, LocalAddress)> {
        self.get_address_to_connect_with(required_service, feeler, true)
    }

    /// Like [`Self::get_address_to_connect`], but never returns an onion address unless
    /// `allow_onion` is set. Feelers ignore it.
    pub fn get_address_to_connect_with(
        &mut self,
        required_service: ServiceFlags,
        feeler: bool,
        allow_onion: bool,
    ) -> Option<(usize, LocalAddress)> {
        if self.addresses.is_empty() {
            return None;
        }

        // Feeler connection are used to test if a peer is still alive, we don't care about
        // the features it supports or even if it's a valid peer. The only thing we care about
        // is that we haven't banned it.
        if feeler {
            let idx = rand::rng().random_range(0..self.addresses.len());
            let peer = self.addresses.keys().nth(idx)?;
            let address = self.addresses.get(peer)?.to_owned();

            // don't try to connect to a peer that is banned or already connected
            if matches!(address.state, AddressState::Banned(_))
                | matches!(address.state, AddressState::Connected)
            {
                return None;
            }

            return Some((*peer, address));
        };

        for _ in 0..10 {
            let (id, peer) = self
                .get_address_by_service(required_service, allow_onion)
                .or_else(|| self.get_random_address(required_service, allow_onion))?;

            match peer.state {
                AddressState::NeverTried | AddressState::Tried(_) => {
                    return Some((id, peer));
                }

                AddressState::Connected => {
                    // if we are connected to this peer, don't try to connect again
                    continue;
                }

                AddressState::Failed(when) => {
                    let now = Self::time_since_unix();
                    if when + RETRY_TIME < now {
                        return Some((id, peer));
                    }

                    if let Some(peers) = self.good_peers_by_service.get_mut(&required_service) {
                        peers.retain(|&x| x != id)
                    }

                    self.good_addresses.retain(|&x| x != id);
                }

                AddressState::Banned(_) => {}
            }
        }

        None
    }

    pub fn dump_peers(&self, datadir: impl AsRef<Path>) -> std::io::Result<()> {
        let datadir = datadir.as_ref();

        let peers: Vec<_> = self
            .addresses
            .values()
            .filter(|address| !address.is_vpn_made_up())
            .cloned()
            .map(Into::<DiskLocalAddress>::into)
            .collect::<Vec<_>>();
        let peers = serde_json::to_string(&peers);
        if let Ok(peers) = peers {
            std::fs::write(datadir.join("peers.json"), peers)?;
        }
        Ok(())
    }

    /// Dumps the connected utreexo peers to a file on dir `datadir/anchors.json` in json format
    /// inputs are the directory to save the file and the list of connected utreexo peers
    pub fn dump_utreexo_peers(
        datadir: impl AsRef<Path>,
        utreexo_peers: &[LocalAddress],
    ) -> std::io::Result<()> {
        let datadir = datadir.as_ref();

        let addresses: Vec<DiskLocalAddress> = utreexo_peers
            .iter()
            .map(|addr| addr.clone().into())
            .collect();
        let file = std::fs::File::create(datadir.join("anchors.json"))?;
        serde_json::to_writer(file, &addresses).map_err(std::io::Error::other)?;
        Ok(())
    }

    fn get_address_by_service(
        &self,
        service: ServiceFlags,
        allow_onion: bool,
    ) -> Option<(usize, LocalAddress)> {
        let candidates = self.good_peers_by_service.get(&service)?;

        candidates
            .iter()
            .filter_map(|id| {
                let addr = self.addresses.get(id)?;
                (addr.state != AddressState::Connected
                    && (allow_onion || addr.get_onion_addr().is_none()))
                .then_some((id, addr))
            })
            .choose(&mut rand::rng())
            .map(|(id, addr)| (*id, addr.to_owned()))
    }

    pub fn start_addr_man(&mut self, datadir: impl AsRef<Path>) -> Vec<LocalAddress> {
        let datadir = datadir.as_ref();

        let persisted_peers = read_to_string(datadir.join("peers.json"))
            .map(|seeds| serde_json::from_str::<Vec<DiskLocalAddress>>(&seeds));

        if let Ok(Ok(peers)) = persisted_peers {
            let peers = peers
                .into_iter()
                .map(Into::<LocalAddress>::into)
                .collect::<Vec<_>>();

            self.push_addresses(&peers);
            // The periodic cleanup needs a long session, which some nodes never have
            self.lift_expired_bans();
        }

        let anchors = read_to_string(datadir.join("anchors.json")).and_then(|anchors| {
            let anchors = serde_json::from_str::<Vec<DiskLocalAddress>>(&anchors)?;
            Ok(anchors
                .into_iter()
                .map(Into::<LocalAddress>::into)
                .filter(|anchor| self.is_net_reachable(anchor))
                .filter(|anchor| !anchor.is_vpn_made_up())
                .collect::<Vec<_>>())
        });

        if anchors.is_err() {
            warn!("Failed to init Utreexo peers: anchors.json does not exist yet, or is invalid");
        }

        anchors.unwrap_or_default()
    }

    /// This function moves addresses between buckets, like if the ban time of a peer expired,
    /// or if we tried to connect to a peer and it failed in the past, but now it might be online
    /// again.
    pub fn rearrange_buckets(&mut self) {
        self.lift_expired_bans();

        let now = Self::time_since_unix();

        for address in self.addresses.values_mut() {
            match address.state {
                AddressState::Tried(tried_time) => {
                    if tried_time + ASSUME_STALE < now {
                        address.state = AddressState::NeverTried;
                    }
                }
                AddressState::Failed(failed_time) => {
                    if failed_time + ASSUME_STALE < now {
                        address.state = AddressState::NeverTried;
                    }
                }
                AddressState::Connected | AddressState::NeverTried | AddressState::Banned(_) => {}
            }
        }
    }

    /// Attempt to find one random peer that advertises the required service
    ///
    /// If we cannot find a peer that advertises the required service, we return any peer
    /// that we have in our list of known peers. Luckily, either we'll connect to a peer that has
    /// this but we didn't know, or one of those peers will give us useful addresses.
    fn try_with_service(
        &self,
        service: ServiceFlags,
        allow_onion: bool,
    ) -> Option<(usize, LocalAddress)> {
        if let Some(peers) = self.peers_by_service.get(&service) {
            let peers = peers
                .iter()
                .filter(|&x| {
                    if let Some(address) = self.addresses.get(x) {
                        if !allow_onion && address.get_onion_addr().is_some() {
                            return false;
                        }

                        if let AddressState::Failed(when) = address.state {
                            let now = Self::time_since_unix();

                            if (when + RETRY_TIME) < now {
                                return true;
                            }
                        }

                        return matches!(address.state, AddressState::Tried(_))
                            || matches!(address.state, AddressState::NeverTried);
                    }

                    false
                })
                .collect::<Vec<_>>();

            if peers.is_empty() {
                return None;
            }

            let idx = rand::rng().random_range(0..peers.len());
            let utreexo_peer = peers.get(idx)?;
            return Some((**utreexo_peer, self.addresses.get(utreexo_peer)?.to_owned()));
        }

        None
    }

    /// A random onion address worth dialling: not connected, not banned, and not failed within
    /// the retry window.
    pub fn get_onion_address_to_connect(&self) -> Option<(usize, LocalAddress)> {
        let now = Self::time_since_unix();

        self.addresses
            .iter()
            .filter(|(_, addr)| addr.get_onion_addr().is_some())
            .filter(|(_, addr)| match addr.state {
                AddressState::NeverTried | AddressState::Tried(_) => true,
                AddressState::Failed(when) => when + RETRY_TIME < now,
                AddressState::Connected | AddressState::Banned(_) => false,
            })
            .choose(&mut rand::rng())
            .map(|(id, addr)| (*id, addr.to_owned()))
    }

    fn get_random_address(
        &self,
        service: ServiceFlags,
        allow_onion: bool,
    ) -> Option<(usize, LocalAddress)> {
        if self.addresses.is_empty() {
            return None;
        }

        if let Some(address) = self.try_with_service(service, allow_onion) {
            return Some(address);
        }

        // If a specific service was required and we couldn't find any known peer
        // advertising it, fail cleanly instead of returning a non-matching peer.
        // Returning a non-matching peer would burn an outgoing slot on something
        // that cannot fulfil the required service, starving callers that need it
        // (e.g. compact-filter downloads livelock when the only CF peer leaves).
        // A clean `None` lets the caller re-load hardcoded seeds (see
        // `add_fixed_addresses`) and retry on the next tick with fresh candidates.
        if service != ServiceFlags::NONE {
            return None;
        }

        // No service requirement: any peer will do.
        self.addresses
            .iter()
            .filter(|(_, addr)| allow_onion || addr.get_onion_addr().is_none())
            .choose(&mut rand::rng())
            .map(|(id, addr)| (*id, addr.to_owned()))
    }

    /// Updates the state of an address
    pub fn update_set_state(&mut self, idx: usize, state: AddressState) -> &mut Self {
        if let Some(address) = self.addresses.get_mut(&idx) {
            address.state = state;
        }

        match state {
            AddressState::Tried(_) => {
                if !self.good_addresses.contains(&idx) {
                    self.good_addresses.push(idx);
                }

                if let Some(address) = self.addresses.get(&idx).cloned() {
                    self.push_if_has_service(&address, service_flags::UTREEXO_ARCHIVE.into());
                    for service in Self::indexed_services() {
                        self.push_if_has_service(&address, service);
                    }
                }
            }
            AddressState::NeverTried => {
                self.good_addresses.retain(|&x| x != idx);
            }
            AddressState::Connected => {
                self.addresses.entry(idx).and_modify(|addr| {
                    addr.last_connected = Self::time_since_unix();
                });

                if !self.good_addresses.contains(&idx) {
                    self.good_addresses.push(idx);
                }

                // push to the good peers by service
                if let Some(address) = self.addresses.get(&idx).cloned() {
                    for service in Self::indexed_services() {
                        self.push_if_has_service(&address, service);
                    }
                }
            }
            AddressState::Failed(_) | AddressState::Banned(_) => {
                self.good_addresses.retain(|&x| x != idx);
                for peers in self.good_peers_by_service.values_mut() {
                    peers.retain(|&x| x != idx);
                }
            }
        }

        self
    }

    /// How long we ban a peer for, in seconds
    pub const BAN_TIME: u64 = 60 * 60 * 24;

    /// Bans an address for [`Self::BAN_TIME`], counting from now.
    pub fn ban_address(&mut self, idx: usize) -> &mut Self {
        let banned_until = Self::time_since_unix() + Self::BAN_TIME;
        self.update_set_state(idx, AddressState::Banned(banned_until))
    }

    #[cfg(test)]
    pub(crate) fn address_state(&self, idx: usize) -> Option<AddressState> {
        self.addresses.get(&idx).map(|address| address.state)
    }

    /// Makes addresses whose ban is over available again.
    fn lift_expired_bans(&mut self) {
        let now = Self::time_since_unix();
        for address in self.addresses.values_mut() {
            let AddressState::Banned(until) = address.state else {
                continue;
            };
            // A ban that ends later than a new one would was set with the clock ahead
            if until < now || until > now + Self::BAN_TIME {
                address.state = AddressState::NeverTried;
            }
        }
    }

    /// Adds a peer to the list of peers known to have some service
    fn add_peer_to_service(&mut self, idx: usize, service: ServiceFlags) {
        if let Some(peers) = self.peers_by_service.get_mut(&service) {
            if peers.contains(&idx) {
                return;
            }

            peers.push(idx);
        } else {
            self.peers_by_service.insert(service, vec![idx]);
        }
    }

    /// Removes a peer from the lists of peers known to have some service
    fn remove_peer_from_service(&mut self, idx: usize, service: ServiceFlags) {
        for lists in [&mut self.peers_by_service, &mut self.good_peers_by_service] {
            if let Some(peers) = lists.get_mut(&service) {
                peers.retain(|&x| x != idx);
            }
        }
    }

    /// Updates the list of peers that have a service
    ///
    /// If a peer used to advertise a service, but now it doesn't, we remove it from the list
    /// of peers that have that service. If a peer didn't advertise a service, but now it does,
    /// we add it to the list of peers that have that service.
    fn update_peer_for_service(&mut self, id: usize, service: ServiceFlags) {
        let Some(peer) = self.addresses.get(&id) else {
            return;
        };

        match peer.services.has(service) {
            true => self.add_peer_to_service(id, service),
            false => self.remove_peer_from_service(id, service),
        }
    }

    /// Updates `peers_by_service` buckets with the latest service flags info about a peer
    ///
    /// This function is called when we receive a version message from a peer, telling which
    /// services it advertises.
    ///
    /// We only index the services in [`Self::indexed_services`]. Peers without NODE_WITNESS or
    /// NODE_NETWORK_LIMITED never get into the address manager, and we don't care about the rest
    /// of the services, like NODE_BLOOM.
    fn update_peer_services_buckets(&mut self, idx: usize) {
        for service in Self::indexed_services() {
            self.update_peer_for_service(idx, service);
        }
    }

    /// Updates the service flags after we receive a version message
    pub fn update_set_service_flag(&mut self, idx: usize, flags: ServiceFlags) -> &mut Self {
        // if this peer turns out to not have the minimum required services, we remove it
        if !flags.has(ServiceFlags::NETWORK_LIMITED) || !flags.has(ServiceFlags::WITNESS) {
            self.remove_address(idx);
            for peers in self.peers_by_service.values_mut() {
                peers.retain(|&x| x != idx);
            }

            self.good_addresses.retain(|&x| x != idx);
            self.good_peers_by_service
                .values_mut()
                .for_each(|peers| peers.retain(|&x| x != idx));

            return self;
        }

        if let Some(address) = self.addresses.get_mut(&idx) {
            address.services = flags;
        }

        self.update_peer_services_buckets(idx);
        self
    }

    /// Returns the file path to the seeds file for the given network
    const fn get_net_seeds(network: Network) -> &'static str {
        match network {
            Network::Bitcoin => include_str!("../../seeds/mainnet_seeds.json"),
            Network::Signet => include_str!("../../seeds/signet_seeds.json"),
            Network::Testnet => include_str!("../../seeds/testnet_seeds.json"),
            Network::Testnet4 => include_str!("../../seeds/testnet4_seeds.json"),
            Network::Regtest => include_str!("../../seeds/regtest_seeds.json"),
        }
    }

    /// Reads the hard-coded addresses from the seeds file and adds them to the address manager
    ///
    /// This is a last-resort method to try to connect to a peer, if we don't have any other
    /// addresses to connect to.
    pub(crate) fn add_fixed_addresses(&mut self, network: Network) {
        let addresses = Self::get_net_seeds(network);
        let peers: Vec<DiskLocalAddress> =
            serde_json::from_str(addresses).expect("BUG: fixed peers are invalid");

        let peers = peers
            .into_iter()
            .map(Into::<LocalAddress>::into)
            .collect::<Vec<_>>();

        self.push_addresses(&peers);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskLocalAddress {
    /// An actual address
    address: Address,
    /// Last time we successfully connected to this peer, only relevant is state == State::Tried
    last_connected: u64,
    /// Our local state for this peer, as defined in AddressState
    state: AddressState,
    /// Network services announced by this peer
    services: u64,
    /// Network port this peers listens to
    port: u16,
    /// An id to identify this address
    id: Option<usize>,
}

impl From<LocalAddress> for DiskLocalAddress {
    fn from(value: LocalAddress) -> Self {
        let address = match *value.address.as_addrv2() {
            AddrV2::Ipv4(ip) => Address::V4(ip),
            AddrV2::Ipv6(ip) => Address::V6(ip),
            AddrV2::Cjdns(ip) => Address::Cjdns(ip),
            AddrV2::I2p(ip) => Address::I2p(ip),
            AddrV2::TorV2(ip) => Address::OnionV2(ip),
            AddrV2::TorV3(ip) => Address::OnionV3(ip),
            AddrV2::Unknown(_, _) => Address::V4(Ipv4Addr::LOCALHOST),
        };

        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Self {
            address,
            last_connected: value.last_connected,
            state: if value.state == AddressState::Connected {
                AddressState::Tried(time)
            } else {
                value.state
            },
            services: value.services.to_u64(),
            port: value.get_port(),
            id: Some(value.id),
        }
    }
}

impl From<DiskLocalAddress> for LocalAddress {
    fn from(value: DiskLocalAddress) -> Self {
        let address = match value.address {
            Address::V4(ip) => AddrV2::Ipv4(ip),
            Address::V6(ip) => AddrV2::Ipv6(ip),
            Address::Cjdns(ip) => AddrV2::Cjdns(ip),
            Address::I2p(ip) => AddrV2::I2p(ip),
            Address::OnionV2(ip) => AddrV2::TorV2(ip),
            Address::OnionV3(ip) => AddrV2::TorV3(ip),
        };
        let services = ServiceFlags::from(value.services);
        let sock_addr = BitcoinSocketAddr::new(address, value.port);

        Self {
            address: sock_addr,
            last_connected: value.last_connected,
            state: value.state,
            services,
            id: value
                .id
                .unwrap_or_else(|| rand::rng().random_range(0..usize::MAX)),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Address {
    /// Regular ipv4 address
    V4(Ipv4Addr),

    /// Regular ipv6 address
    V6(Ipv6Addr),

    /// Tor v2 address, this may never be used, as OnionV2 is deprecated
    /// but we'll keep it here for completeness sake
    OnionV2([u8; 10]),

    /// Tor v3 address. This is the preferred way to connect to a tor node
    OnionV3([u8; 32]),

    /// Cjdns ipv6 address
    Cjdns(Ipv6Addr),

    /// I2p address, a 32 byte node key
    I2p([u8; 32]),
}

impl From<Address> for AddrV2 {
    fn from(value: Address) -> Self {
        match value {
            Address::V4(addr) => Self::Ipv4(addr),
            Address::V6(addr) => Self::Ipv6(addr),
            Address::I2p(addr) => Self::I2p(addr),
            Address::Cjdns(addr) => Self::Cjdns(addr),
            Address::OnionV2(addr) => Self::TorV2(addr),
            Address::OnionV3(addr) => Self::TorV3(addr),
        }
    }
}

/// Simple implementation of a DNS-over-HTTPS (DoH) lookup routed through the SOCKS5 proxy
pub mod dns_proxy {
    use core::net::IpAddr;
    use core::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::crypto;
    use serde::Deserialize;
    use ureq::Agent;
    use ureq::Proxy;
    use ureq::tls::TlsConfig;
    use ureq::tls::TlsProvider;

    #[derive(Deserialize)]
    /// JSON format from [Google's DoH API](https://developers.google.com/speed/public-dns/docs/doh/json#dns_response_in_json)
    struct DnsResponse {
        /// We only care about the "Answer" array
        #[serde(rename = "Answer")]
        answers: Option<Vec<AnswerEntry>>,
    }

    #[derive(Deserialize)]
    struct AnswerEntry {
        /// The IP address as a string
        data: String,

        /// Record type; 1=A, 28=AAAA
        #[serde(rename = "type")]
        record_type: u8,
    }

    /// Lookup `host` by DNS-over-HTTPS (DoH) through a SOCKS5 proxy. Returns both A (IPv4)
    /// and AAAA (IPv6) records. Only Google sees the actual DNS query but doesn't learn our IP.
    pub fn lookup_host_via_proxy(
        host: &str,
        proxy_addr: SocketAddr,
    ) -> Result<Vec<IpAddr>, ureq::Error> {
        // "socks5h" hands the "dns.google" hostname to the proxy, while "socks5" would resolve it
        // with the system resolver. That would tell the resolver we are doing this lookup, and it
        // breaks when the resolver returns addresses only it can route (e.g. Orbot's VPN mode).
        let proxy = Proxy::new(&format!("socks5h://{proxy_addr}"))?;

        let crypto = Arc::new(crypto::ring::default_provider());
        let tls_config = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(crypto)
            .build();

        let agent: Agent = Agent::config_builder()
            .tls_config(tls_config)
            .timeout_global(Some(Duration::from_secs(30)))
            .proxy(Some(proxy))
            .build()
            .into();

        // We will perform two queries in sequence: type=1 (A) and type=28 (AAAA).
        let ipv4 = query(&agent, host, 1);
        let ipv6 = query(&agent, host, 28);
        merge_answers(ipv4, ipv6)
    }

    /// Joins the answers of both queries, and only fails if we got no address at all because of
    /// an error. Over Tor one of them failing is common, and the other's addresses are still good.
    pub(super) fn merge_answers<E>(
        ipv4: Result<Vec<IpAddr>, E>,
        ipv6: Result<Vec<IpAddr>, E>,
    ) -> Result<Vec<IpAddr>, E> {
        match (ipv4, ipv6) {
            (Ok(mut ips), Ok(more)) => {
                ips.extend(more);
                Ok(ips)
            }
            (Ok(ips), Err(e)) | (Err(e), Ok(ips)) if ips.is_empty() => Err(e),
            (Ok(ips), Err(_)) | (Err(_), Ok(ips)) => Ok(ips),
            (Err(e), Err(_)) => Err(e),
        }
    }

    // Helper function that performs a single DoH query for the given record_type.
    fn query(agent: &Agent, host: &str, record_type: u8) -> Result<Vec<IpAddr>, ureq::Error> {
        // Construct the DoH URL for the JSON API:
        // https://developers.google.com/speed/public-dns/docs/secure-transports
        let url = format!("https://dns.google/resolve?name={host}&type={record_type}");

        // Send a GET over HTTPS. The proxy will only see Google's hostname and the TLS handshake.
        let mut response = agent.get(&url).call()?;
        let dns_response: DnsResponse = response.body_mut().read_json()?;

        let answers = dns_response.answers.unwrap_or_default();

        // Filter by record_type (sanity) and parse each "data" field into an IpAddr.
        let mut result = Vec::new();
        for entry in answers.into_iter().filter(|e| e.record_type == record_type) {
            if let Ok(ip) = entry.data.parse() {
                result.push(ip);
            }
        }

        Ok(result)
    }
}

#[cfg(test)]
mod test {
    use std::fs::File;
    use std::io::Read;
    use std::io::Write;
    use std::io::{self};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use bitcoin::Network;
    use bitcoin::p2p::ServiceFlags;
    use bitcoin::p2p::address::AddrV2;
    use floresta_chain::get_chain_dns_seeds;
    use floresta_common::assert_ok;
    use floresta_common::service_flags;
    use rand::RngExt;

    use super::AddressState;
    use super::LocalAddress;
    use super::*;
    use crate::address_man::AddressMan;
    use crate::address_man::DiskLocalAddress;
    use crate::address_man::ReachableNetworks;
    use crate::bitcoin_socket_addr::BitcoinSocketAddr;

    fn load_addresses_from_json(file_path: impl AsRef<Path>) -> io::Result<Vec<LocalAddress>> {
        let mut contents = String::new();
        File::open(file_path)?.read_to_string(&mut contents)?;

        let seeds: Vec<DiskLocalAddress> =
            serde_json::from_str(&contents).expect("JSON not well-formatted");
        let mut addresses = Vec::new();
        let mut rng = rand::rng();

        for seed in seeds {
            let state = match seed.state {
                AddressState::Tried(time) => AddressState::Tried(time),
                _ => continue,
            };

            let local_address = LocalAddress {
                address: BitcoinSocketAddr::new(seed.address.into(), seed.port),
                last_connected: seed.last_connected,
                state,
                services: ServiceFlags::from(seed.services),
                id: rng.random::<u64>() as usize,
            };
            addresses.push(local_address);
        }

        Ok(addresses)
    }

    #[test]
    fn test_local_addr_from_str() {
        // v4
        let ips = [
            "127.146.182.45",
            "2.212.31.248",
            "6.108.160.10",
            "151.43.223.99",
            "216.20.167.190",
            "188.33.163.249",
            "227.237.60.84",
            "8.104.121.145",
            "100.119.250.124",
        ];

        for addr_str in ips {
            let local_address = format!("{addr_str}:8333")
                .parse::<LocalAddress>()
                .unwrap_or_else(|_| panic!("failed to parse {addr_str}"));

            assert_eq!(
                *local_address.address.as_addrv2(),
                AddrV2::Ipv4(addr_str.parse().unwrap())
            );

            assert_eq!(local_address.get_port(), 8333);
        }

        // v6
        let ips = [
            "67db:3727:f145:5c59:718f:d3b9:6e56:d937",
            "7813:70c7:ea5d:f78a:7920:33d8:1da0:f9d7",
            "4a08:75e4:893f:d5a1:e2e2:3c99:8d20:22cf",
            "8da0:6b59:1494:bc7f:b217:51eb:c5fb:29c6",
            "cb1a:5104:57a9:0616:f6e0:191f:9224:4f35",
            "259a:ddc7:44a2:b5ec:f1ff:6024:50e8:928d",
            "46eb:cab1:bd48:c461:1775:c64e:c11b:3e77",
            "142b:a452:dff7:a41c:6cc6:317e:cc94:bb10",
            "0f8d:6d08:de58:017a:cd92:c868:023a:86e6",
            "8a80:5cfd:ccac:3e63:a243:d89f:d5e1:8e4c",
        ];

        for addr_str in ips {
            let local_address = format!("[{addr_str}]:8333")
                .parse::<LocalAddress>()
                .unwrap_or_else(|_| panic!("failed to parse {addr_str}"));

            assert_eq!(
                *local_address.address.as_addrv2(),
                AddrV2::Ipv6(addr_str.parse().unwrap())
            );

            assert_eq!(local_address.get_port(), 8333);
        }
    }

    #[test]
    fn test_adding_fixed_peer() {
        let signet_addresses = load_addresses_from_json("./seeds/signet_seeds.json").unwrap();

        let mut addr_man =
            AddressMan::new(None, &[ReachableNetworks::IPv4, ReachableNetworks::IPv6]);
        addr_man.add_fixed_addresses(Network::Signet);

        assert_eq!(addr_man.good_addresses.len(), signet_addresses.len());

        let utreexo_addresses = signet_addresses
            .iter()
            .filter(|address| address.services.has(service_flags::UTREEXO.into()))
            .collect::<Vec<_>>();

        assert_eq!(
            addr_man
                .good_peers_by_service
                .get(&service_flags::UTREEXO.into())
                .unwrap()
                .len(),
            utreexo_addresses.len()
        );

        assert_eq!(
            addr_man
                .peers_by_service
                .get(&service_flags::UTREEXO.into())
                .unwrap()
                .len(),
            utreexo_addresses.len()
        );
    }

    #[test]
    fn test_parse() {
        let signet_address = load_addresses_from_json("./seeds/signet_seeds.json").unwrap();

        assert!(!signet_address.is_empty());
        let random = rand::rng().random_range(1..=13);
        let loc_adr_1 = LocalAddress::from(signet_address[random].address.clone());
        assert_eq!(loc_adr_1.address, signet_address[random].address);
    }

    #[test]
    fn test_fixed_peers() {
        let _ = load_addresses_from_json("./seeds/signet_seeds.json").unwrap();
        let _ = load_addresses_from_json("./seeds/mainnet_seeds.json").unwrap();
        let _ = load_addresses_from_json("./seeds/testnet_seeds.json").unwrap();
        let _ = load_addresses_from_json("./seeds/regtest_seeds.json").unwrap();
    }

    #[test]
    fn test_fixed_peers_are_from_their_network() {
        const NETWORKS: [Network; 5] = [
            Network::Bitcoin,
            Network::Signet,
            Network::Testnet,
            Network::Testnet4,
            Network::Regtest,
        ];

        for network in NETWORKS {
            let seeds: Vec<DiskLocalAddress> =
                serde_json::from_str(AddressMan::get_net_seeds(network)).unwrap();
            assert!(!seeds.is_empty());

            let other_ports: Vec<u16> = NETWORKS
                .into_iter()
                .filter(|other| *other != network)
                .map(BitcoinSocketAddr::default_p2p_port)
                .collect();

            for seed in seeds {
                assert!(
                    !other_ports.contains(&seed.port),
                    "{network} has a seed for another network: {seed:?}"
                );
            }
        }
    }

    #[test]
    fn test_one_failed_dns_query_keeps_the_other_answers() {
        use super::dns_proxy::merge_answers;

        let v4: IpAddr = "8.8.8.8".parse().unwrap();
        let v6: IpAddr = "2001:4860:4860::8888".parse().unwrap();

        assert_eq!(
            merge_answers::<&str>(Ok(vec![v4]), Ok(vec![v6])),
            Ok(vec![v4, v6])
        );
        assert_eq!(merge_answers(Ok(vec![v4]), Err("v6")), Ok(vec![v4]));
        assert_eq!(merge_answers(Err("v4"), Ok(vec![v6])), Ok(vec![v6]));
        assert_eq!(merge_answers::<&str>(Ok(vec![]), Ok(vec![])), Ok(vec![]));

        // With no address to show, report the error
        assert_eq!(merge_answers(Ok(vec![]), Err("v6")), Err("v6"));
        assert_eq!(merge_answers(Err("v4"), Ok(vec![])), Err("v4"));
        assert_eq!(merge_answers(Err("v4"), Err("v6")), Err("v4"));
    }

    #[test]
    fn test_address_from_ip() {
        for ip in ["8.8.8.8", "2001:4860:4860::8888"] {
            let ip: IpAddr = ip.parse().unwrap();
            let address = LocalAddress::from_ip(ip, 8333);

            assert_eq!(address.get_net_address(), Some(ip));
            assert_eq!(address.get_port(), 8333);
            assert_eq!(address.state, AddressState::NeverTried);
        }

        // IPv4 addresses can't hide from our checks by being written as IPv6
        let from_ip = |ip: &str| LocalAddress::from_ip(ip.parse().unwrap(), 8333);
        assert_eq!(
            from_ip("::ffff:8.8.8.8").address,
            from_ip("8.8.8.8").address
        );
        assert!(!from_ip("::ffff:127.0.0.1").is_routable());
        assert!(!from_ip("::ffff:10.0.0.1").is_routable());
        assert!(from_ip("::ffff:240.0.0.5").is_vpn_made_up());
    }

    #[test]
    fn test_address_man() {
        let mut address_man =
            AddressMan::new(None, &[ReachableNetworks::IPv4, ReachableNetworks::IPv6]);

        let signet_address = load_addresses_from_json("./seeds/signet_seeds.json").unwrap();

        address_man.push_addresses(&signet_address);

        assert!(!address_man.good_addresses.is_empty());

        assert!(!address_man.peers_by_service.is_empty());

        assert!(!address_man.get_addresses_to_send().is_empty());

        assert!(
            address_man
                .get_address_to_connect(ServiceFlags::default(), true)
                .is_some()
        );

        assert!(
            address_man
                .get_address_to_connect(ServiceFlags::default(), false)
                .is_some()
        );

        assert!(
            address_man
                .get_address_to_connect(ServiceFlags::NONE, false)
                .is_some()
        );

        assert!(
            address_man
                .get_address_to_connect(service_flags::UTREEXO.into(), false)
                .is_some()
        );

        assert!(!AddressMan::get_net_seeds(Network::Signet).is_empty());
        assert!(!AddressMan::get_net_seeds(Network::Bitcoin).is_empty());
        assert!(!AddressMan::get_net_seeds(Network::Regtest).is_empty());
        assert!(!AddressMan::get_net_seeds(Network::Testnet).is_empty());

        assert_ok!(AddressMan::get_seeds_from_dns(
            &get_chain_dns_seeds(Network::Signet)[0],
            8333,
            None, // No proxy
        ));

        address_man.rearrange_buckets();
    }

    #[test]
    fn test_is_routable() {
        // random addresses that are private
        let addresses = vec![
            "10.42.187.23:8333",
            "10.0.254.199:8333",
            "172.16.88.4:8333",
            "172.31.201.77:8333",
            "192.168.1.14:8333",
            "192.168.203.250:8333",
            "0.9.85.249:8333",
            "[fd3a:9f2b:4c10:1a2b::1]:8333",
            "[fd12:3456:789a:1::dead]:8333",
            "[fdff:ab23:9012:beef::42]:8333",
            "[fd7c:2e91:aa10:ff01:1234:5678:9abc:def0]:8333",
            "[fd00:1111:2222:3333:4444:5555:6666:7777]:8333",
        ]
        .into_iter()
        .map(|s| {
            s.parse::<LocalAddress>()
                .unwrap_or_else(|_| panic!("Failed to parse address: {s}"))
        })
        .collect::<Vec<_>>();

        for address in addresses {
            assert!(!address.is_routable(), "{address:?}");
        }

        // now load the signet seeds and ensure none are private
        let signet_address = load_addresses_from_json("./seeds/signet_seeds.json").unwrap();

        for address in signet_address {
            assert!(address.is_routable(), "{address:?}");
        }
    }

    /// Older versions saved the addresses made up by a VPN in `peers.json`.
    #[test]
    fn test_saved_vpn_addresses_are_not_loaded() {
        let tmpdir = tempfile::tempdir().unwrap();
        let saved = ["240.0.0.5:8333", "8.8.8.8:8333"]
            .map(|address| {
                let mut address = address.parse::<LocalAddress>().unwrap();
                address.services = ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS;
                address.state = AddressState::Tried(AddressMan::time_since_unix());
                DiskLocalAddress::from(address)
            })
            .to_vec();
        let json = serde_json::to_string(&saved).unwrap();
        std::fs::write(tmpdir.path().join("peers.json"), json).unwrap();

        let mut address_man = AddressMan::new(None, &ReachableNetworks::reachable(false));
        address_man.start_addr_man(tmpdir.path());

        let loaded = address_man
            .addresses
            .values()
            .map(|address| address.as_bitcoin_socket_addr().to_string())
            .collect::<Vec<_>>();
        assert_eq!(loaded, ["8.8.8.8:8333"]);
    }

    #[test]
    fn test_vpn_addresses_only_come_from_dns_and_stay_local() {
        let tmpdir = tempfile::tempdir().unwrap();
        let [made_up, real] = ["240.0.0.5:8333", "8.8.8.8:8333"].map(|address| {
            let mut address = address.parse::<LocalAddress>().unwrap();
            address.services = ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS;
            address.state = AddressState::Tried(AddressMan::time_since_unix());
            address
        });

        // Other peers can't make us store them
        let mut address_man = AddressMan::new(None, &ReachableNetworks::reachable(false));
        address_man.push_addresses(std::slice::from_ref(&made_up));
        assert!(address_man.addresses.is_empty());

        // We can connect to the ones our resolver returned
        address_man.push_dns_seed_addresses(std::slice::from_ref(&made_up));
        let (id, candidate) = address_man
            .get_address_to_connect(ServiceFlags::NONE, false)
            .unwrap();
        assert_eq!(candidate.address, made_up.address);

        // But we don't tell anyone nor save them, even after connecting
        address_man.update_set_state(id, AddressState::Connected);
        address_man.push_addresses(std::slice::from_ref(&real));
        assert_eq!(address_man.addresses.len(), 2);

        let sent = address_man.get_addresses_to_send();
        assert_eq!(sent.len(), 1);
        assert_eq!(&sent[0].0, real.address.as_addrv2());

        address_man.dump_peers(tmpdir.path()).unwrap();
        let saved = read_to_string(tmpdir.path().join("peers.json")).unwrap();
        let saved = serde_json::from_str::<Vec<DiskLocalAddress>>(&saved).unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(LocalAddress::from(saved[0].clone()).address, real.address);
    }

    /// The proxy must receive the DoH server's hostname, as receiving an IP address would mean we
    /// asked the system resolver for it. Once connected, we must start a TLS session through it.
    #[test]
    fn test_doh_lookup_through_the_proxy() {
        const TIMEOUT: Duration = Duration::from_secs(10);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (sender, receiver) = mpsc::channel();

        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();

            // Greeting: version 5, one method, no authentication
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).unwrap();

            // CONNECT: version, command, reserved, address type (3 is a domain name)
            let mut header = [0; 4];
            stream.read_exact(&mut header).unwrap();
            assert_eq!(header, [5, 1, 0, 3], "expected a domain name CONNECT");

            let mut len = [0; 1];
            stream.read_exact(&mut len).unwrap();
            let mut host = vec![0; len[0] as usize];
            stream.read_exact(&mut host).unwrap();
            let mut port = [0; 2];
            stream.read_exact(&mut port).unwrap();

            // Report success, the first byte that follows is the TLS record type
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let mut record_type = [0; 1];
            stream.read_exact(&mut record_type).unwrap();

            let host = String::from_utf8(host).unwrap();
            sender
                .send((host, u16::from_be_bytes(port), record_type[0]))
                .unwrap();
        });

        let lookup =
            thread::spawn(move || dns_proxy::lookup_host_via_proxy("seed.example.com", proxy_addr));

        // 22 is a TLS handshake. An assertion failing in the proxy drops the sender, and a lookup
        // that never reaches the proxy times out.
        let seen = receiver
            .recv_timeout(TIMEOUT)
            .expect("the proxy did not get a valid request");
        assert_eq!(seen, ("dns.google".to_string(), 443, 22));

        // The proxy hangs up without answering
        assert!(lookup.join().unwrap().is_err());
    }

    fn get_addresses_and_random_times() -> Vec<LocalAddress> {
        let signet_address = load_addresses_from_json("./seeds/signet_seeds.json").unwrap();

        // modify some addresses to have failed connections in the past
        let now = AddressMan::time_since_unix();

        let mut modified_addresses = signet_address.clone();
        let addresses = modified_addresses.len();
        for (i, item) in modified_addresses.iter_mut().enumerate().take(addresses) {
            if i % 3 == 0 {
                item.last_connected = now - 5000;
            } else if i % 3 == 1 {
                item.last_connected = now - 6000;
            } else {
                item.last_connected = now - 2000;
            }
        }

        modified_addresses
    }

    #[test]
    fn test_rearrange_buckets() {
        let mut address_man = AddressMan::new(None, &[]);
        let addresses = get_addresses_and_random_times();
        address_man.addresses.extend(
            addresses
                .iter()
                .map(|addr| (addr.id, addr.clone()))
                .collect::<std::collections::HashMap<usize, LocalAddress>>(),
        );

        assert_eq!(address_man.addresses.len(), addresses.len());
        address_man.rearrange_buckets();

        assert!(address_man.addresses.iter().all(|(_, addr)| {
            matches!(
                addr.state,
                AddressState::NeverTried | AddressState::Tried(_)
            )
        }));
    }

    #[test]
    fn test_is_net_reachable() {
        let v4 = "127.146.182.45";
        let v6 = "142b:a452:dff7:a41c:6cc6:317e:cc94:bb10";

        let addr_v4 = AddrV2::Ipv4(v4.parse().unwrap());
        let addr_v6 = AddrV2::Ipv6(v6.parse().unwrap());
        let addr_onionv3 = AddrV2::TorV3([
            0x89, 0x6c, 0x6a, 0x71, 0x70, 0x6b, 0x67, 0x61, 0x62, 0x67, 0x34, 0x68, 0x72, 0x63,
            0x68, 0x62, 0x6f, 0x7a, 0x77, 0x6f, 0x76, 0x66, 0x66, 0x79, 0x6b, 0x37, 0x66, 0x6f,
            0x62, 0x70, 0x6f, 0x76,
        ]);
        let addr_i2p = AddrV2::I2p([
            0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e,
            0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x66, 0x6f,
            0x62, 0x70, 0x6f, 0x76,
        ]);

        let address_man =
            AddressMan::new(None, &[ReachableNetworks::IPv4, ReachableNetworks::IPv6]);

        assert!(address_man.is_net_reachable(&LocalAddress {
            address: BitcoinSocketAddr::new(addr_v4, 8333),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::default(),
            id: 0,
        }));

        assert!(address_man.is_net_reachable(&LocalAddress {
            address: BitcoinSocketAddr::new(addr_v6, 8333),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::default(),
            id: 0,
        }));

        assert!(!address_man.is_net_reachable(&LocalAddress {
            address: BitcoinSocketAddr::new(addr_onionv3, 8333),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::default(),
            id: 0,
        }));

        assert!(!address_man.is_net_reachable(&LocalAddress {
            address: BitcoinSocketAddr::new(addr_i2p, 8333),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::default(),
            id: 0,
        }));
    }

    #[test]
    fn test_push_address() {
        let mut address_man = AddressMan::new(None, &[ReachableNetworks::IPv4]);
        let v4_no_witness = LocalAddress {
            address: "12.146.182.45:8333".parse().unwrap(),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::NETWORK | ServiceFlags::NETWORK_LIMITED,
            id: 0,
        };

        let v4_with_witness = LocalAddress {
            address: "12.146.182.45:8333".parse().unwrap(),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::NETWORK | ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS,
            id: 1,
        };

        let v6_with_witness = LocalAddress {
            address: "[fd3a:9f2b:4c10:1a2b::1]:8333".parse().unwrap(),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::NETWORK_LIMITED | ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            id: 2,
        };

        let v4_not_routable = LocalAddress {
            address: "127.0.0.1:8333".parse().unwrap(),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::NETWORK_LIMITED | ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            id: 3,
        };

        let v6_not_routable = LocalAddress {
            address: "[::1]:8333".parse().unwrap(),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::NETWORK_LIMITED | ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            id: 4,
        };

        let onion = LocalAddress {
            address: BitcoinSocketAddr::new(
                AddrV2::TorV3([
                    0x89, 0x6c, 0x6a, 0x71, 0x70, 0x6b, 0x67, 0x61, 0x62, 0x67, 0x34, 0x68, 0x72,
                    0x63, 0x68, 0x62, 0x6f, 0x7a, 0x77, 0x6f, 0x76, 0x66, 0x66, 0x79, 0x6b, 0x37,
                    0x66, 0x6f, 0x62, 0x70, 0x6f, 0x76,
                ]),
                8333,
            ),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::NETWORK_LIMITED | ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            id: 5,
        };

        let addresses = vec![
            v4_no_witness,
            v4_with_witness.clone(),
            v6_with_witness,
            v4_not_routable,
            v6_not_routable,
            onion,
        ];

        address_man.push_addresses(&addresses);

        // only the v4 with witness
        assert_eq!(address_man.addresses.len(), 1);
        assert_eq!(
            *address_man.addresses.values().next().unwrap(),
            v4_with_witness
        );
    }

    /// Every list must agree with `addresses`, or we would reject addresses we no longer have, or
    /// pick ids that don't exist.
    fn assert_consistent(address_man: &AddressMan) {
        let expected: HashSet<_> = address_man
            .addresses
            .values()
            .map(|address| address.address.clone())
            .collect();
        assert_eq!(address_man.known_addresses, expected);
        assert_eq!(address_man.addresses.len(), expected.len());

        let lists = address_man
            .peers_by_service
            .values()
            .chain(address_man.good_peers_by_service.values())
            .chain([&address_man.good_addresses]);
        for ids in lists {
            let unique: HashSet<_> = ids.iter().collect();
            assert_eq!(unique.len(), ids.len());
            assert!(ids.iter().all(|id| address_man.addresses.contains_key(id)));
        }
    }

    fn tried_address(last_byte: u8) -> LocalAddress {
        let mut address: LocalAddress = format!("8.8.8.{last_byte}:8333").parse().unwrap();
        address.services = ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS;
        address.state = AddressState::Tried(0);
        address.last_connected = last_byte.into();
        address
    }

    #[test]
    fn test_duplicate_and_removed_addresses() {
        let mut address_man = AddressMan::new(None, &[ReachableNetworks::IPv4]);
        let address = tried_address(1);
        address_man.push_addresses(&[address.clone(), tried_address(2)]);

        // The same address with another id is a duplicate, but another port isn't
        let mut other_port = tried_address(1);
        other_port.set_port(8334);
        address_man.push_addresses(&[tried_address(1), other_port]);
        assert_eq!(address_man.addresses.len(), 3);
        assert_consistent(&address_man);

        // Once removed, we can learn about it again
        address_man.update_set_service_flag(address.id, ServiceFlags::NONE);
        assert_eq!(address_man.addresses.len(), 2);
        assert_consistent(&address_man);

        address_man.push_addresses(&[tried_address(1)]);
        assert_eq!(address_man.addresses.len(), 3);
        assert_consistent(&address_man);
    }

    #[test]
    fn test_address_with_a_taken_id_can_be_added_later() {
        let mut address_man = AddressMan::new(None, &[ReachableNetworks::IPv4]);
        let first = tried_address(1);
        let mut second = tried_address(2);
        second.id = first.id;

        address_man.push_addresses(&[first, second]);
        assert_eq!(address_man.addresses.len(), 1);
        assert_consistent(&address_man);

        address_man.push_addresses(&[tried_address(2)]);
        assert_eq!(address_man.addresses.len(), 2);
        assert_consistent(&address_man);
    }

    #[test]
    fn test_network_peers_can_be_found_by_service() {
        let mut address_man = AddressMan::new(None, &[ReachableNetworks::IPv4]);
        let pruned = tried_address(1);
        let mut full = tried_address(2);
        full.services |= ServiceFlags::NETWORK;
        address_man.push_addresses(&[pruned.clone(), full.clone()]);

        // Block sync asks for `NETWORK` peers, and a pruned peer isn't one
        for _ in 0..20 {
            let (id, _) = address_man
                .get_address_to_connect(ServiceFlags::NETWORK, false)
                .expect("we know a peer with this service");
            assert_eq!(id, full.id);
        }

        // Unless its handshake says otherwise
        address_man
            .update_set_service_flag(pruned.id, pruned.services | ServiceFlags::NETWORK)
            .update_set_state(full.id, AddressState::Connected);
        let (id, _) = address_man
            .get_address_to_connect(ServiceFlags::NETWORK, false)
            .expect("the other peer has this service now");
        assert_eq!(id, pruned.id);
        assert_consistent(&address_man);
    }

    #[test]
    fn test_peer_without_a_service_is_not_picked_for_it_again() {
        let mut address_man = AddressMan::new(None, &[ReachableNetworks::IPv4]);
        let real_services = ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS;
        let mut address = tried_address(1);
        address.services = real_services | service_flags::UTREEXO.into();
        address_man.push_addresses(std::slice::from_ref(&address));

        let utreexo = service_flags::UTREEXO.into();
        assert!(address_man.get_address_to_connect(utreexo, false).is_some());

        // We connect, and the handshake shows that it isn't a utreexo peer
        address_man
            .update_set_state(address.id, AddressState::Tried(0))
            .update_set_service_flag(address.id, real_services);
        assert!(address_man.get_address_to_connect(utreexo, false).is_none());
        assert!(
            address_man
                .get_address_to_connect(ServiceFlags::NONE, false)
                .is_some()
        );
    }

    #[test]
    fn test_a_banned_address_does_not_hide_the_others() {
        for service in AddressMan::indexed_services() {
            let mut address_man = AddressMan::new(None, &[ReachableNetworks::IPv4]);
            let mut banned = tried_address(1);
            banned.services |= service;
            let mut untried = tried_address(2);
            untried.services |= service;
            untried.state = AddressState::NeverTried;
            address_man.push_addresses(&[banned.clone(), untried.clone()]);

            address_man
                .update_set_state(banned.id, AddressState::Connected)
                .ban_address(banned.id);
            let (id, _) = address_man
                .get_address_to_connect(service, false)
                .expect("the other address can be dialed");
            assert_eq!(id, untried.id);
            assert_consistent(&address_man);
        }
    }

    #[test]
    fn test_a_ban_lasts_until_it_expires() {
        let mut address_man = AddressMan::new(None, &[ReachableNetworks::IPv4]);
        let banned = tried_address(1);
        let expired = tried_address(2);
        address_man.push_addresses(&[banned.clone(), expired.clone()]);

        let now = AddressMan::time_since_unix();
        address_man
            .ban_address(banned.id)
            .update_set_state(expired.id, AddressState::Banned(now - 1));

        address_man.rearrange_buckets();

        let AddressState::Banned(until) = address_man.addresses[&banned.id].state else {
            panic!("the ban must survive the cleanup");
        };
        assert!(until >= now + AddressMan::BAN_TIME);
        assert_eq!(
            address_man.addresses[&expired.id].state,
            AddressState::NeverTried
        );
    }

    #[test]
    fn test_expired_bans_are_lifted_at_startup() {
        let datadir = tempfile::tempdir().unwrap();
        let now = AddressMan::time_since_unix();
        let states = [
            AddressState::Banned(now + 60),
            AddressState::Banned(now - 1),
            // Set while the clock was ahead
            AddressState::Banned(now + 10 * AddressMan::BAN_TIME),
        ];

        let mut before = AddressMan::new(None, &[ReachableNetworks::IPv4]);
        for (byte, state) in (1..).zip(states) {
            let mut address = tried_address(byte);
            address.state = state;
            before.push_addresses(&[address]);
        }
        before.dump_peers(&datadir).unwrap();

        let mut after = AddressMan::new(None, &[ReachableNetworks::IPv4]);
        after.start_addr_man(&datadir);
        let banned: Vec<_> = after
            .addresses
            .values()
            .filter(|address| matches!(address.state, AddressState::Banned(_)))
            .map(|address| address.state)
            .collect();
        assert_eq!(after.addresses.len(), 3);
        assert_eq!(banned, [states[0]]);
    }

    #[test]
    fn test_untried_addresses_are_not_good() {
        let mut address_man = AddressMan::new(None, &[ReachableNetworks::IPv4]);
        let mut address = tried_address(1);
        address.state = AddressState::NeverTried;
        address_man.push_addresses(&[address.clone()]);

        let is_listed = |lists: &HashMap<ServiceFlags, Vec<usize>>| {
            lists.values().any(|ids| ids.contains(&address.id))
        };
        assert!(is_listed(&address_man.peers_by_service));
        assert!(!is_listed(&address_man.good_peers_by_service));
        assert!(address_man.good_addresses.is_empty());
    }

    #[test]
    fn test_prune_keeps_the_newest_addresses() {
        let mut address_man = AddressMan::new(Some(10), &[ReachableNetworks::IPv4]);
        let addresses: Vec<_> = (1..=30).map(tried_address).collect();
        address_man.push_addresses(&addresses);

        assert_consistent(&address_man);
        assert_eq!(address_man.good_addresses.len(), 10);
        assert!(
            address_man
                .addresses
                .values()
                .all(|address| address.last_connected > 20)
        );

        // A pruned address isn't seen as a duplicate
        let mut pruned = tried_address(1);
        pruned.last_connected = 100;
        address_man.push_addresses(&[pruned.clone()]);
        assert!(address_man.addresses.contains_key(&pruned.id));
        assert_consistent(&address_man);
    }

    #[test]
    fn test_prune_addresses() {
        let mut address_man = AddressMan::new(Some(10), &[]);
        let addresses = get_addresses_and_random_times();
        address_man.addresses.extend(
            addresses
                .iter()
                .map(|addr| (addr.id, addr.clone()))
                .collect::<std::collections::HashMap<usize, LocalAddress>>(),
        );

        assert_eq!(address_man.addresses.len(), addresses.len(),);

        address_man.prune_addresses();

        assert_ne!(address_man.addresses.len(), addresses.len());
    }

    #[test]
    fn test_update_address_state() {
        let mut address_man = AddressMan::new(None, &[]);
        let addresses = get_addresses_and_random_times();
        address_man.addresses.extend(
            addresses
                .iter()
                .map(|addr| (addr.id, addr.clone()))
                .collect::<std::collections::HashMap<usize, LocalAddress>>(),
        );

        for addr in addresses {
            address_man.update_set_state(addr.id, AddressState::Banned(0));
        }

        assert!(
            address_man
                .addresses
                .values()
                .all(|addr| matches!(addr.state, AddressState::Banned(_)))
        );
    }

    #[test]
    fn test_update_service_flags() {
        let mut address_man = AddressMan::new(None, &[]);
        let addresses = get_addresses_and_random_times();

        address_man.addresses.extend(
            addresses
                .iter()
                .map(|addr| (addr.id, addr.clone()))
                .collect::<std::collections::HashMap<usize, LocalAddress>>(),
        );

        for addr in addresses {
            address_man.update_set_service_flag(addr.id, service_flags::UTREEXO.into());
        }

        assert!(
            address_man
                .addresses
                .values()
                .all(|addr| addr.services.has(service_flags::UTREEXO.into()))
        );
    }

    #[test]
    fn test_add_fixed_addresses() {
        let mut address_man = AddressMan::new(None, &ReachableNetworks::SUPPORTED);
        address_man.add_fixed_addresses(Network::Signet);
        assert!(!address_man.addresses.is_empty());
    }

    #[test]
    fn test_onion_is_reachable_only_with_an_onion_route() {
        assert_eq!(
            ReachableNetworks::reachable(false),
            vec![ReachableNetworks::IPv4, ReachableNetworks::IPv6]
        );
        assert_eq!(
            ReachableNetworks::reachable(true),
            ReachableNetworks::SUPPORTED.to_vec()
        );
    }

    #[test]
    fn test_mainnet_onion_seeds_follow_reachability() {
        let count_onion = |address_man: &AddressMan| {
            address_man
                .addresses
                .values()
                .filter(|addr| addr.get_onion_addr().is_some())
                .count()
        };

        let mut without_tor = AddressMan::new(None, &ReachableNetworks::reachable(false));
        without_tor.add_fixed_addresses(Network::Bitcoin);
        assert!(!without_tor.addresses.is_empty());
        assert_eq!(count_onion(&without_tor), 0);

        let mut with_tor = AddressMan::new(None, &ReachableNetworks::reachable(true));
        with_tor.add_fixed_addresses(Network::Bitcoin);
        assert!(count_onion(&with_tor) > 0);
        assert!(
            with_tor
                .addresses
                .values()
                .filter_map(|addr| addr.get_onion_addr())
                .all(|onion| onion.to_string().ends_with(".onion"))
        );
    }

    #[test]
    fn test_onion_address_to_connect_skips_unusable_states() {
        let mut address_man = AddressMan::new(None, &ReachableNetworks::reachable(true));
        let flags = ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS;
        let onion = |id: usize, state: AddressState| {
            LocalAddress::new(
                BitcoinSocketAddr::new(AddrV2::TorV3([id as u8; 32]), 8333),
                0,
                state,
                flags,
                id,
            )
        };
        let now = AddressMan::time_since_unix();
        address_man.push_addresses(&[
            LocalAddress::new(
                BitcoinSocketAddr::new(AddrV2::Ipv4("12.146.182.45".parse().unwrap()), 8333),
                0,
                AddressState::NeverTried,
                flags,
                1,
            ),
            onion(2, AddressState::Connected),
            onion(3, AddressState::Banned(now)),
            onion(4, AddressState::Failed(now)),
        ]);
        assert!(address_man.get_onion_address_to_connect().is_none());

        address_man.push_addresses(&[onion(5, AddressState::Failed(now - RETRY_TIME - 1))]);
        let (id, picked) = address_man.get_onion_address_to_connect().unwrap();
        assert_eq!(id, 5);
        assert!(picked.get_onion_addr().is_some());
    }

    #[test]
    fn test_onion_addresses_are_skipped_when_not_allowed() {
        let mut address_man = AddressMan::new(None, &ReachableNetworks::reachable(true));
        let flags = ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS;
        address_man.push_addresses(&[
            LocalAddress::new(
                BitcoinSocketAddr::new(AddrV2::Ipv4("12.146.182.45".parse().unwrap()), 8333),
                0,
                AddressState::NeverTried,
                flags,
                1,
            ),
            LocalAddress::new(
                BitcoinSocketAddr::new(AddrV2::TorV3([9; 32]), 8333),
                0,
                AddressState::NeverTried,
                flags,
                2,
            ),
        ]);

        assert_eq!(
            address_man
                .addresses
                .values()
                .filter(|addr| addr.get_onion_addr().is_some())
                .count(),
            1
        );

        for _ in 0..50 {
            let (_, picked) = address_man
                .get_address_to_connect_with(ServiceFlags::NONE, false, false)
                .unwrap();
            assert!(picked.get_onion_addr().is_none());
        }
    }

    #[test]
    fn test_service_offered_only_over_onion_is_hidden_when_onion_is_excluded() {
        let mut address_man = AddressMan::new(None, &ReachableNetworks::reachable(true));
        let cf =
            ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS | ServiceFlags::COMPACT_FILTERS;
        address_man.push_addresses(&[LocalAddress::new(
            BitcoinSocketAddr::new(AddrV2::TorV3([3; 32]), 8333),
            0,
            AddressState::NeverTried,
            cf,
            1,
        )]);

        assert!(address_man.has_address_for_service(ServiceFlags::COMPACT_FILTERS, true));
        assert!(!address_man.has_address_for_service(ServiceFlags::COMPACT_FILTERS, false));
    }

    #[test]
    fn test_addresses_saved_as_connected_load_as_tried() {
        let datadir = std::env::temp_dir().join(format!(
            "floresta-stale-connected-{}-{}",
            std::process::id(),
            AddressMan::time_since_unix()
        ));
        std::fs::create_dir_all(&datadir).unwrap();

        let mut before = AddressMan::new(None, &ReachableNetworks::reachable(false));
        before.push_addresses(&[LocalAddress::new(
            BitcoinSocketAddr::new(AddrV2::Ipv4("12.146.182.45".parse().unwrap()), 8333),
            100,
            AddressState::Connected,
            ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS,
            1,
        )]);
        before.dump_peers(&datadir).unwrap();

        let mut after = AddressMan::new(None, &ReachableNetworks::reachable(false));
        after.start_addr_man(&datadir);
        std::fs::remove_dir_all(&datadir).unwrap();

        assert!(
            after
                .addresses
                .values()
                .all(|address| matches!(address.state, AddressState::Tried(_)))
        );
        assert_eq!(after.addresses.len(), 1);
    }

    #[test]
    fn test_unreachable_anchors_are_not_returned() {
        let datadir = std::env::temp_dir().join(format!(
            "floresta-anchors-{}-{}",
            std::process::id(),
            AddressMan::time_since_unix()
        ));
        std::fs::create_dir_all(&datadir).unwrap();

        let ipv4 = LocalAddress::new(
            BitcoinSocketAddr::new(AddrV2::Ipv4("12.146.182.45".parse().unwrap()), 8333),
            0,
            AddressState::Tried(0),
            ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS,
            1,
        );
        let onion = LocalAddress::new(
            BitcoinSocketAddr::new(AddrV2::TorV3([7; 32]), 8333),
            0,
            AddressState::Tried(0),
            ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS,
            2,
        );
        AddressMan::dump_utreexo_peers(&datadir, &[ipv4, onion]).unwrap();

        let anchors =
            AddressMan::new(None, &ReachableNetworks::reachable(false)).start_addr_man(&datadir);
        assert_eq!(anchors.len(), 1);
        assert!(anchors[0].get_onion_addr().is_none());

        let anchors =
            AddressMan::new(None, &ReachableNetworks::reachable(true)).start_addr_man(&datadir);
        assert_eq!(anchors.len(), 2);

        std::fs::remove_dir_all(&datadir).unwrap();
    }

    #[test]
    fn test_vpn_anchors_are_not_returned() {
        let tmpdir = tempfile::tempdir().unwrap();
        let saved = ["240.0.0.5:8333", "192.168.1.14:8333", "12.146.182.45:8333"]
            .map(|address| address.parse::<LocalAddress>().unwrap());
        AddressMan::dump_utreexo_peers(tmpdir.path(), &saved).unwrap();

        let anchors = AddressMan::new(None, &ReachableNetworks::reachable(false))
            .start_addr_man(tmpdir.path())
            .iter()
            .map(|anchor| anchor.as_bitcoin_socket_addr().to_string())
            .collect::<Vec<_>>();
        assert_eq!(anchors, ["192.168.1.14:8333", "12.146.182.45:8333"]);
    }

    #[test]
    fn test_get_random_address_required_service_returns_none_when_unknown() {
        let mut address_man = AddressMan::new(None, &[ReachableNetworks::IPv4]);

        let non_cf_peer = LocalAddress {
            address: BitcoinSocketAddr::new(AddrV2::Ipv4("12.146.182.45".parse().unwrap()), 8333),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::NETWORK | ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS,
            id: 0,
        };

        address_man.push_addresses(&[non_cf_peer]);

        assert!(!address_man.addresses.is_empty());
        assert!(!address_man.has_address_for_service(ServiceFlags::COMPACT_FILTERS, true));

        // With no CF-advertising peer known, requiring COMPACT_FILTERS must fail
        // cleanly instead of returning the unrelated NETWORK|WITNESS peer.
        assert!(
            address_man
                .get_random_address(ServiceFlags::COMPACT_FILTERS, true)
                .is_none()
        );
        assert!(
            address_man
                .get_address_to_connect(ServiceFlags::COMPACT_FILTERS, false)
                .is_none()
        );

        // Without a service requirement, we still return the one peer we have.
        assert!(
            address_man
                .get_random_address(ServiceFlags::NONE, true)
                .is_some()
        );
    }

    #[test]
    fn test_has_address_for_service_ignores_addresses_we_cannot_dial() {
        let mut address_man = AddressMan::new(None, &[ReachableNetworks::IPv4]);
        let cf_peer = LocalAddress {
            address: BitcoinSocketAddr::new(AddrV2::Ipv4("12.146.182.45".parse().unwrap()), 8333),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::NETWORK
                | ServiceFlags::NETWORK_LIMITED
                | ServiceFlags::WITNESS
                | ServiceFlags::COMPACT_FILTERS,
            id: 0,
        };
        address_man.push_addresses(&[cf_peer]);
        let id = *address_man.addresses.keys().next().unwrap();
        assert!(address_man.has_address_for_service(ServiceFlags::COMPACT_FILTERS, true));

        // Evicting a peer to dial any of these would only fill the slot with a non-CF peer.
        let now = AddressMan::time_since_unix();
        for state in [
            AddressState::Failed(now),
            AddressState::Banned(now),
            AddressState::Connected,
        ] {
            address_man.update_set_state(id, state);
            assert!(!address_man.has_address_for_service(ServiceFlags::COMPACT_FILTERS, true));
        }

        // A failure old enough to be retried counts again.
        address_man.update_set_state(id, AddressState::Failed(now - RETRY_TIME - 1));
        assert!(address_man.has_address_for_service(ServiceFlags::COMPACT_FILTERS, true));
    }

    #[test]
    fn test_get_random_address_returns_cf_peer_when_known() {
        let mut address_man = AddressMan::new(None, &[ReachableNetworks::IPv4]);

        let cf_peer = LocalAddress {
            address: BitcoinSocketAddr::new(AddrV2::Ipv4("12.146.182.45".parse().unwrap()), 8333),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::NETWORK
                | ServiceFlags::NETWORK_LIMITED
                | ServiceFlags::WITNESS
                | ServiceFlags::COMPACT_FILTERS,
            id: 0,
        };
        let non_cf_peer = LocalAddress {
            address: BitcoinSocketAddr::new(AddrV2::Ipv4("45.77.242.77".parse().unwrap()), 8333),
            last_connected: 0,
            state: AddressState::NeverTried,
            services: ServiceFlags::NETWORK | ServiceFlags::NETWORK_LIMITED | ServiceFlags::WITNESS,
            id: 1,
        };

        address_man.push_addresses(&[cf_peer.clone(), non_cf_peer]);

        assert!(address_man.has_address_for_service(ServiceFlags::COMPACT_FILTERS, true));

        let picked = address_man
            .get_random_address(ServiceFlags::COMPACT_FILTERS, true)
            .expect("should find the CF-advertising peer");
        assert!(picked.1.services.has(ServiceFlags::COMPACT_FILTERS));
    }

    #[test]
    fn test_dump_and_load_utreexo_anchors() {
        let mut address_man = AddressMan::new(None, &ReachableNetworks::SUPPORTED);
        let mut addr = "127.0.0.1:8333".parse::<LocalAddress>().unwrap();
        addr.set_services(service_flags::UTREEXO.into());

        let tempdir = tempfile::tempdir().unwrap();

        AddressMan::dump_utreexo_peers(tempdir.path(), &[addr.clone()]).unwrap();

        let anchors_content = std::fs::read_to_string(tempdir.path().join("anchors.json")).unwrap();
        assert_ne!(anchors_content, "[]", "anchors.json must not be empty");

        let loaded_anchors = address_man.start_addr_man(tempdir.path());

        assert_eq!(loaded_anchors.len(), 1);
        assert_eq!(loaded_anchors[0].get_socket_addr(), addr.get_socket_addr());
        assert!(
            loaded_anchors[0]
                .get_services()
                .has(service_flags::UTREEXO.into())
        );
    }
}

//! Per-session next-hop gateway routing for `CONNECT-IP` (RFC 9484).
//!
//! Clients can optionally ask `auto-server` to steer their L3 `CONNECT-IP`
//! session's egress traffic through a specific on-link IPv4 next-hop gateway
//! (for example, another ZeroTier or LAN peer that provides internet exit) by
//! sending the `x-masque-gateway: <ipv4>` HTTP header (or `?gateway=<ipv4>`
//! query parameter on `:path` when the header is absent) on the Extended
//! `CONNECT` request.
//!
//! Security model (fail-closed):
//! - Gateway selection is disabled unless `--allowed-gateways <CIDR>` is set.
//! - The requested IP must be a valid unicast IPv4 address (no loopback,
//!   unspecified/`0.0.0.0/8`, multicast, broadcast, or reserved `240.0.0.0/4`).
//! - The requested IP must match at least one configured `--allowed-gateways`
//!   CIDR, must not lie inside `--ip-pool`, and must not be a local IP of the
//!   server or resolve to `lo` / a `CONNECT-IP` `tun` interface.
//!
//! Linux data-plane model:
//! - Outgoing interface `<out_dev>` is resolved via `ip -4 route get <gateway>`.
//! - Each active gateway receives a ref-counted policy routing table in
//!   `2100..=2999` containing `<gateway>/32 dev <out_dev> scope link` (when
//!   on-link) and `default via <gateway> dev <out_dev> onlink`.
//! - Each session installs `ip -4 rule add pref 1010 from <client_ip>/32 lookup <tid>`
//!   and per-session `FORWARD` rules between `<tun_dev>` and `<out_dev>`.
//! - `MASQUERADE` on `-s <ip_pool> -o <out_dev>` and Loose RPF (`rp_filter`)
//!   adjustments are ref-counted across sessions sharing `<out_dev>` (and
//!   globally for `all.rp_filter`) and restored cleanly on teardown so
//!   downstream gateways need zero configuration changes and zero host state
//!   leaks when sessions close or the server shuts down.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use http::{Request, StatusCode};
use ipnet::{IpNet, Ipv4Net};
use tracing::{debug, info, warn};

/// HTTP request header selecting the per-session IPv4 next-hop gateway.
pub const GATEWAY_HEADER: &str = "x-masque-gateway";

/// Compatibility query parameter on `:path` when `x-masque-gateway` is absent.
pub const GATEWAY_QUERY_PARAM: &str = "gateway";

/// Policy routing rule preference for per-session gateway rules.
/// Sits between `local` (0) and `main` (32766).
pub const GATEWAY_RULE_PREF: u32 = 1010;

/// First policy routing table ID reserved for per-gateway tables (inclusive).
pub const GATEWAY_TABLE_START: u32 = 2100;

/// Last policy routing table ID reserved for per-gateway tables (inclusive).
pub const GATEWAY_TABLE_END: u32 = 2999;

/// Default interval for periodic self-healing reconciliation of active
/// per-session gateway routing tables, policy rules, NAT, and RPF settings.
pub const GATEWAY_RECONCILE_INTERVAL: Duration = Duration::from_secs(15);

/// Parsed IPv4 CIDR allowlist from `--allowed-gateways`.
/// Empty means gateway selection is disabled (all gateway requests return 403).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedGateways {
    cidrs: Vec<Ipv4Net>,
}

impl AllowedGateways {
    /// Parse repeatable and/or comma-separated IPv4 CIDRs.
    pub fn from_raw(values: &[String]) -> anyhow::Result<Self> {
        let mut cidrs = Vec::new();
        for raw_entry in values {
            let mut saw_part = false;
            for part in raw_entry.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    bail!(
                        "--allowed-gateways: empty CIDR entry in {raw_entry:?}; \
                         expected IPv4 CIDR(s) such as 10.200.0.0/24"
                    );
                }
                saw_part = true;
                let net: Ipv4Net = trimmed.parse().with_context(|| {
                    format!(
                        "--allowed-gateways: {trimmed:?} is not a valid IPv4 CIDR \
                         (expected e.g. 10.200.0.0/24 or 10.200.0.10/32)"
                    )
                })?;
                cidrs.push(net.trunc());
            }
            if !saw_part {
                bail!("--allowed-gateways: empty value; expected an IPv4 CIDR");
            }
        }
        Ok(Self { cidrs })
    }

    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
    }

    pub fn cidrs(&self) -> &[Ipv4Net] {
        &self.cidrs
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.cidrs.iter().any(|net| net.contains(&ip))
    }
}

/// Returns `true` iff `ip` is a valid unicast IPv4 address eligible as a
/// next-hop gateway.
///
/// Rejects:
/// - `0.0.0.0/8` (unspecified / "this" network, RFC 1122)
/// - `127.0.0.0/8` (loopback)
/// - `224.0.0.0/4` (multicast)
/// - `240.0.0.0/4` (reserved, including limited broadcast `255.255.255.255`)
pub fn is_valid_unicast_gateway_ipv4(ip: Ipv4Addr) -> bool {
    let first = ip.octets()[0];
    !ip.is_unspecified()
        && first != 0
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && first < 240
}

fn parse_gateway_ipv4(raw: &str) -> Result<Ipv4Addr, StatusCode> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let ip: Ipv4Addr = trimmed.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_valid_unicast_gateway_ipv4(ip) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(ip)
}

/// Extract an optional requested IPv4 gateway from a `CONNECT-IP` request.
///
/// Checks `x-masque-gateway` header first; if absent, checks the `?gateway=`
/// query parameter on the request URI. Returns:
/// - `Ok(None)` when neither header nor query param is present;
/// - `Ok(Some(ip))` when a valid unicast IPv4 gateway was requested;
/// - `Err(400 Bad Request)` when the header/query param is duplicated, empty,
///   non-IPv4, malformed, or non-unicast (loopback/unspecified/multicast/broadcast).
pub fn extract_requested_gateway(req: &Request<()>) -> Result<Option<Ipv4Addr>, StatusCode> {
    let mut hdr_iter = req.headers().get_all(GATEWAY_HEADER).iter();
    if let Some(first) = hdr_iter.next() {
        if hdr_iter.next().is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let s = first.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        return parse_gateway_ipv4(s).map(Some);
    }

    if let Some(query) = req.uri().query() {
        let mut found: Option<String> = None;
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, val) = match pair.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (pair, None),
            };
            if key == GATEWAY_QUERY_PARAM {
                if found.is_some() {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let raw_val = val.ok_or(StatusCode::BAD_REQUEST)?;
                let decoded = percent_encoding::percent_decode_str(raw_val)
                    .decode_utf8()
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                found = Some(decoded.into_owned());
            }
        }
        if let Some(val) = found {
            return parse_gateway_ipv4(&val).map(Some);
        }
    }

    Ok(None)
}

/// Validate a `CONNECT-IP` request's optional gateway selection against the
/// allowlist and `--ip-pool` CIDR.
///
/// Returns:
/// - `Ok(None)` when no gateway was requested;
/// - `Ok(Some(gw))` when the requested gateway is valid unicast IPv4, matches
///   `allowed`, and does not fall inside `ip_pool`;
/// - `Err(400)` for malformed/non-unicast IP or when `--ip-pool` is not IPv4;
/// - `Err(403)` when `--allowed-gateways` is empty, does not contain `gw`, or
///   `gw` falls inside `ip_pool`.
pub fn validate_requested_gateway(
    req: &Request<()>,
    allowed: &AllowedGateways,
    ip_pool: IpNet,
) -> Result<Option<Ipv4Addr>, StatusCode> {
    let Some(gw) = extract_requested_gateway(req)? else {
        return Ok(None);
    };

    if !allowed.contains(gw) {
        return Err(StatusCode::FORBIDDEN);
    }

    match ip_pool {
        IpNet::V4(pool_v4) => {
            if pool_v4.contains(&gw) {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        IpNet::V6(_) => {
            // Per-session IPv4 next-hop routing cannot apply to an IPv6 client pool.
            return Err(StatusCode::BAD_REQUEST);
        }
    }

    Ok(Some(gw))
}

/// Result of resolving `<gateway>` via `ip -4 route get <gateway>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGatewayRoute {
    pub gateway: Ipv4Addr,
    pub out_dev: String,
    pub src_ip: Option<Ipv4Addr>,
    pub via: Option<Ipv4Addr>,
    pub is_local: bool,
}

impl ResolvedGatewayRoute {
    /// True when the gateway is directly reachable on `out_dev` without an
    /// intermediate L3 hop.
    pub fn is_on_link(&self) -> bool {
        self.via.is_none() || self.via == Some(self.gateway)
    }
}

/// Classification of gateway route resolution failures so the HTTP layer can
/// return an accurate status code (`403` vs `502`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayResolveError {
    /// Gateway resolves to the host's own local IP, `lo`, or a `CONNECT-IP` tun.
    Forbidden(String),
    /// Gateway has no directly reachable on-link route.
    Unreachable(String),
}

impl fmt::Display for GatewayResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GatewayResolveError::Forbidden(msg) => write!(f, "forbidden gateway: {msg}"),
            GatewayResolveError::Unreachable(msg) => write!(f, "unreachable gateway: {msg}"),
        }
    }
}

impl std::error::Error for GatewayResolveError {}

/// Returns `true` if `dev` matches `auto-server`'s managed CONNECT-IP `tun`
/// device naming (`masque0`, `masque1`, ...; plus legacy `auto0`, `auto1`, ...).
pub fn is_managed_tun_name(dev: &str) -> bool {
    matches_tun_name_template(dev, crate::config::DEFAULT_TUN_NAME)
        || matches_tun_name_template(dev, "auto%d")
}

/// Returns `true` if `dev` matches a Linux `TUNSETIFF` name template
/// (e.g. `"masque%d"` matches `"masque0"` and `"masque12"`, whereas a fixed
/// name like `"vpn0"` matches only `"vpn0"`).
pub fn matches_tun_name_template(dev: &str, template: &str) -> bool {
    if let Some((prefix, suffix)) = template.split_once("%d") {
        dev.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(suffix))
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
    } else {
        !template.is_empty() && dev == template
    }
}

/// Parse the output of `ip -4 route get <gateway>`.
///
/// Handles both on-link routes (`10.200.0.10 dev zt0 src 10.200.0.2 uid 0`),
/// routed hops (`10.200.1.10 via 10.200.0.1 dev zt0 src 10.200.0.2`), and local
/// addresses (`local 10.200.0.2 dev lo table local src 10.200.0.2 uid 0`).
pub fn parse_ip_route_get(gateway: Ipv4Addr, stdout: &str) -> anyhow::Result<ResolvedGatewayRoute> {
    let first_line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| anyhow!("empty output from `ip route get {gateway}`"))?;

    let tokens: Vec<&str> = first_line.split_whitespace().collect();
    if tokens.is_empty() {
        bail!("empty route line from `ip route get {gateway}`");
    }

    let is_local = matches!(
        tokens[0],
        "local"
            | "broadcast"
            | "anycast"
            | "multicast"
            | "unreachable"
            | "blackhole"
            | "prohibit"
            | "throw"
            | "nat"
    );

    let mut out_dev: Option<String> = None;
    let mut src_ip: Option<Ipv4Addr> = None;
    let mut via: Option<Ipv4Addr> = None;

    let mut i = 0;
    while i < tokens.len() {
        match tokens[i] {
            "dev" if i + 1 < tokens.len() => {
                out_dev = Some(tokens[i + 1].to_string());
                i += 2;
            }
            "src" if i + 1 < tokens.len() => {
                if let Ok(ip) = tokens[i + 1].parse::<Ipv4Addr>() {
                    src_ip = Some(ip);
                }
                i += 2;
            }
            "via" if i + 1 < tokens.len() => {
                if let Ok(ip) = tokens[i + 1].parse::<Ipv4Addr>() {
                    via = Some(ip);
                }
                i += 2;
            }
            _ => i += 1,
        }
    }

    let out_dev = out_dev.ok_or_else(|| {
        anyhow!("could not find `dev <iface>` in `ip route get {gateway}` output: {first_line:?}")
    })?;

    Ok(ResolvedGatewayRoute {
        gateway,
        out_dev,
        src_ip,
        via,
        is_local,
    })
}

/// Returns `true` iff `ip -4 route show table <tid>` output contains the
/// expected `default via <gateway> dev <out_dev>` route (and, when `on_link`
/// is true, the `<gateway>` host link route on `out_dev`).
pub fn parse_table_has_gateway_routes(
    stdout: &str,
    gateway: Ipv4Addr,
    out_dev: &str,
    on_link: bool,
) -> bool {
    let gw_str = gateway.to_string();
    let gw_host = format!("{gateway}/32");
    let mut has_default = false;
    let mut has_host = !on_link;

    for raw_line in stdout.lines() {
        let tokens: Vec<&str> = raw_line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        let mut via: Option<&str> = None;
        let mut dev: Option<&str> = None;
        let mut i = 1;
        while i < tokens.len() {
            match tokens[i] {
                "via" if i + 1 < tokens.len() => {
                    via = Some(tokens[i + 1]);
                    i += 2;
                }
                "dev" if i + 1 < tokens.len() => {
                    dev = Some(tokens[i + 1]);
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if tokens[0] == "default" && via == Some(gw_str.as_str()) && dev == Some(out_dev) {
            has_default = true;
        } else if (tokens[0] == gw_str || tokens[0] == gw_host) && dev == Some(out_dev) {
            has_host = true;
        }
    }

    has_default && has_host
}

/// Returns `true` iff `ip -4 rule show` output contains the session's policy
/// routing rule (`<GATEWAY_RULE_PREF>: from <client_ip>[/32] lookup <table_id>`).
pub fn parse_rules_has_session(stdout: &str, client_ip: Ipv4Addr, table_id: u32) -> bool {
    let pref_tok = format!("{GATEWAY_RULE_PREF}:");
    let ip_str = client_ip.to_string();
    let ip_cidr = format!("{client_ip}/32");
    let tid_str = table_id.to_string();

    for raw_line in stdout.lines() {
        let tokens: Vec<&str> = raw_line.split_whitespace().collect();
        if tokens.first().copied() != Some(pref_tok.as_str()) {
            continue;
        }
        let mut from_ok = false;
        let mut lookup_ok = false;
        let mut i = 1;
        while i < tokens.len() {
            match tokens[i] {
                "from" if i + 1 < tokens.len() => {
                    let v = tokens[i + 1];
                    if v == ip_str || v == ip_cidr {
                        from_ok = true;
                    }
                    i += 2;
                }
                "lookup" if i + 1 < tokens.len() => {
                    if tokens[i + 1] == tid_str {
                        lookup_ok = true;
                    }
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if from_ok && lookup_ok {
            return true;
        }
    }
    false
}

/// Validate a resolved route before allowing a session to use it as a next-hop.
pub fn validate_resolved_route(
    route: &ResolvedGatewayRoute,
    tun_dev: Option<&str>,
) -> Result<(), GatewayResolveError> {
    validate_resolved_route_with_template(route, tun_dev, crate::config::DEFAULT_TUN_NAME)
}

/// Validate a resolved route against both the default managed TUN naming and
/// the configured `--tun-name` template.
pub fn validate_resolved_route_with_template(
    route: &ResolvedGatewayRoute,
    tun_dev: Option<&str>,
    tun_template: &str,
) -> Result<(), GatewayResolveError> {
    if route.is_local {
        return Err(GatewayResolveError::Forbidden(format!(
            "gateway {} is a local/non-unicast route on this host",
            route.gateway
        )));
    }
    if route.out_dev == "lo" {
        return Err(GatewayResolveError::Forbidden(format!(
            "gateway {} resolves to loopback interface lo",
            route.gateway
        )));
    }
    if is_managed_tun_name(&route.out_dev)
        || matches_tun_name_template(&route.out_dev, tun_template)
        || tun_dev == Some(route.out_dev.as_str())
    {
        return Err(GatewayResolveError::Forbidden(format!(
            "gateway {} resolves to managed CONNECT-IP tun interface {}",
            route.gateway, route.out_dev
        )));
    }
    if route.src_ip == Some(route.gateway) {
        return Err(GatewayResolveError::Forbidden(format!(
            "gateway {} matches server's own local IP on {}",
            route.gateway, route.out_dev
        )));
    }
    if !route.is_on_link() {
        let via = route.via.expect("non-on-link route must have via");
        return Err(GatewayResolveError::Unreachable(format!(
            "gateway {} is not directly reachable on-link (routed via {} dev {})",
            route.gateway, via, route.out_dev
        )));
    }
    Ok(())
}

/// Low-level OS operations for gateway policy routing, NAT, and RPF.
/// Abstracted behind a trait so the entire allocation, ref-counting, rollback,
/// and teardown state machine can be thoroughly unit-tested without root or
/// Linux netlink privileges.
pub trait GatewayNetOps: Send + Sync + 'static {
    fn resolve_route(&self, gateway: Ipv4Addr) -> anyhow::Result<ResolvedGatewayRoute>;

    fn install_table_routes(
        &self,
        table_id: u32,
        gateway: Ipv4Addr,
        out_dev: &str,
        on_link: bool,
    ) -> anyhow::Result<()>;

    fn has_table_routes(
        &self,
        table_id: u32,
        gateway: Ipv4Addr,
        out_dev: &str,
        on_link: bool,
    ) -> anyhow::Result<bool>;

    fn flush_table(&self, table_id: u32) -> anyhow::Result<()>;

    fn add_session_rule(&self, client_ip: Ipv4Addr, table_id: u32) -> anyhow::Result<()>;

    fn has_session_rule(&self, client_ip: Ipv4Addr, table_id: u32) -> anyhow::Result<bool>;

    fn del_session_rule(&self, client_ip: Ipv4Addr, table_id: u32) -> anyhow::Result<()>;

    fn read_rp_filter(&self, iface: &str) -> anyhow::Result<u8>;

    fn write_rp_filter(&self, iface: &str, value: u8) -> anyhow::Result<()>;

    /// Ensure `POSTROUTING` `MASQUERADE` exists for `-s <pool_cidr> -o <out_dev>`.
    /// Returns `Ok(true)` if this call added the rule (so teardown should delete
    /// it), or `Ok(false)` if an identical rule already existed beforehand.
    fn ensure_nat_masquerade(&self, pool_cidr: Ipv4Net, out_dev: &str) -> anyhow::Result<bool>;

    fn remove_nat_masquerade(&self, pool_cidr: Ipv4Net, out_dev: &str) -> anyhow::Result<()>;

    fn add_forward_rules(&self, tun_dev: &str, out_dev: &str) -> anyhow::Result<()>;

    /// Idempotently ensure both `FORWARD` rules (`tun_dev -> out_dev` and
    /// `out_dev -> tun_dev ESTABLISHED,RELATED`) exist. Returns `Ok(true)` if
    /// one or both rules were missing and had to be restored.
    fn ensure_forward_rules(&self, tun_dev: &str, out_dev: &str) -> anyhow::Result<bool>;

    fn remove_forward_rules(&self, tun_dev: &str, out_dev: &str) -> anyhow::Result<()>;
}

/// Summary of mutations performed by a single [`GatewayManager::reconcile_once`]
/// self-healing pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub tables_restored: usize,
    pub rules_restored: usize,
    pub rp_filters_restored: usize,
    pub nat_rules_restored: usize,
    pub forward_rules_restored: usize,
    pub out_dev_migrated: usize,
    pub errors: usize,
}

impl ReconcileReport {
    pub fn any_restored(&self) -> bool {
        self.tables_restored > 0
            || self.rules_restored > 0
            || self.rp_filters_restored > 0
            || self.nat_rules_restored > 0
            || self.forward_rules_restored > 0
            || self.out_dev_migrated > 0
    }
}

#[derive(Debug)]
struct DeviceState {
    refs: usize,
    /// Original `rp_filter` value if we modified it (e.g. `Some(1)` when
    /// lowered from Strict `1` to Loose `2`).
    saved_rp_filter: Option<u8>,
    /// `true` iff we added the `-s <pool> -o <out_dev> -j MASQUERADE` rule.
    added_nat: bool,
}

#[derive(Debug)]
struct GatewayTableState {
    table_id: u32,
    out_dev: String,
    on_link: bool,
    refs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveSessionState {
    gateway: Ipv4Addr,
    table_id: u32,
    tun_dev: String,
}

#[derive(Debug, Default)]
struct ManagerState {
    global_refs: usize,
    /// Original `all.rp_filter` value if we modified it.
    saved_all_rp_filter: Option<u8>,
    devices: HashMap<String, DeviceState>,
    gateways: HashMap<Ipv4Addr, GatewayTableState>,
    used_tables: BTreeSet<u32>,
    active_sessions: HashMap<Ipv4Addr, ActiveSessionState>,
}

/// Ref-counted manager for per-gateway policy routing tables, per-interface
/// `MASQUERADE` + `rp_filter` state, and per-session `ip rule` + `FORWARD`
/// rules.
pub struct GatewayManager<O: GatewayNetOps> {
    pool_cidr: Option<Ipv4Net>,
    tun_name_template: String,
    ops: O,
    state: Mutex<ManagerState>,
}

/// RAII guard for one `CONNECT-IP` session attached to a gateway.
/// Dropping the guard tears down the session's `ip rule` and `FORWARD` rules,
/// decrements gateway/interface/global refcounts, and flushes/restores host
/// state when refcounts reach 0.
pub struct GatewaySessionGuard<O: GatewayNetOps> {
    manager: Arc<GatewayManager<O>>,
    gateway: Ipv4Addr,
    client_ip: Ipv4Addr,
    tun_dev: String,
    out_dev: String,
    table_id: u32,
}

impl<O: GatewayNetOps> GatewaySessionGuard<O> {
    pub fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    pub fn out_dev(&self) -> &str {
        &self.out_dev
    }

    pub fn table_id(&self) -> u32 {
        self.table_id
    }
}

impl<O: GatewayNetOps> Drop for GatewaySessionGuard<O> {
    fn drop(&mut self) {
        self.manager.detach_session(
            self.gateway,
            self.client_ip,
            &self.tun_dev,
            &self.out_dev,
            self.table_id,
        );
    }
}

impl<O: GatewayNetOps> GatewayManager<O> {
    pub fn new(ip_pool: IpNet, ops: O) -> Self {
        let pool_cidr = match ip_pool {
            IpNet::V4(v4) => Some(v4.trunc()),
            IpNet::V6(_) => None,
        };
        Self {
            pool_cidr,
            tun_name_template: crate::config::DEFAULT_TUN_NAME.to_string(),
            ops,
            state: Mutex::new(ManagerState::default()),
        }
    }

    /// Configure the `--tun-name` template used when rejecting gateways that
    /// resolve to a managed CONNECT-IP `tun` interface.
    pub fn with_tun_name_template(mut self, template: impl Into<String>) -> Self {
        self.tun_name_template = template.into();
        self
    }

    /// Resolve `<gateway>` via `ip route get` and verify it is not local, `lo`,
    /// a managed `tun`, or off-link. Runs *before* allocating an IP or creating
    /// a `tun` device so rejected requests cause zero host side effects.
    pub fn resolve_and_validate(
        &self,
        gateway: Ipv4Addr,
    ) -> Result<ResolvedGatewayRoute, GatewayResolveError> {
        let route = self
            .ops
            .resolve_route(gateway)
            .map_err(|e| GatewayResolveError::Unreachable(format!("{e:#}")))?;
        validate_resolved_route_with_template(&route, None, &self.tun_name_template)?;
        Ok(route)
    }

    /// Attach a `CONNECT-IP` session (`client_ip` on `tun_dev`) to `route`.
    /// Any intermediate failure rolls back every partial mutation made by this
    /// call so no kernel state leaks.
    pub fn attach_session(
        self: &Arc<Self>,
        route: &ResolvedGatewayRoute,
        client_ip: Ipv4Addr,
        tun_dev: &str,
    ) -> anyhow::Result<GatewaySessionGuard<O>> {
        validate_resolved_route_with_template(route, Some(tun_dev), &self.tun_name_template)
            .map_err(|e| anyhow!("{e}"))?;
        let pool_cidr = self
            .pool_cidr
            .ok_or_else(|| anyhow!("CONNECT-IP gateway forwarding requires an IPv4 --ip-pool"))?;

        let mut st = self.state.lock().unwrap();
        if st.active_sessions.contains_key(&client_ip) {
            bail!("CONNECT-IP client {client_ip} already has an active gateway rule");
        }

        // Reuse the existing gateway's `out_dev` if the gateway is already live
        // so device refcounts stay paired across attach/detach.
        let (effective_out_dev, need_new_gateway) = match st.gateways.get(&route.gateway) {
            Some(existing) => (existing.out_dev.clone(), false),
            None => (route.out_dev.clone(), true),
        };

        // --- Step 1: Global `all.rp_filter` (must allow asymmetric: 0 or 2). ---
        let mut adjusted_all_rp = false;
        if st.global_refs == 0 {
            let cur = self
                .ops
                .read_rp_filter("all")
                .context("reading net.ipv4.conf.all.rp_filter")?;
            if cur == 1 {
                self.ops
                    .write_rp_filter("all", 2)
                    .context("setting net.ipv4.conf.all.rp_filter=2 (Loose RPF)")?;
                st.saved_all_rp_filter = Some(cur);
                adjusted_all_rp = true;
            }
        }

        // Helper closure-style rollback for Step 1.
        let rollback_global = |st: &mut ManagerState, ops: &O, adjusted: bool| {
            if adjusted && let Some(orig) = st.saved_all_rp_filter.take() {
                if let Err(e) = ops.write_rp_filter("all", orig) {
                    warn!(error = %e, "rollback: failed to restore all.rp_filter");
                }
            }
        };

        // --- Step 2: Per-device `<out_dev>.rp_filter` + `MASQUERADE`. ---
        let mut created_device = false;
        let mut dev_saved_rp: Option<u8> = None;
        let mut dev_added_nat = false;
        if !st.devices.contains_key(&effective_out_dev) {
            created_device = true;
            match self.ops.read_rp_filter(&effective_out_dev) {
                Ok(cur) if cur == 1 => {
                    if let Err(e) = self.ops.write_rp_filter(&effective_out_dev, 2) {
                        rollback_global(&mut st, &self.ops, adjusted_all_rp);
                        return Err(e).with_context(|| {
                            format!("setting net.ipv4.conf.{effective_out_dev}.rp_filter=2")
                        });
                    }
                    dev_saved_rp = Some(cur);
                }
                Ok(_) => {}
                Err(e) => {
                    rollback_global(&mut st, &self.ops, adjusted_all_rp);
                    return Err(e).with_context(|| {
                        format!("reading net.ipv4.conf.{effective_out_dev}.rp_filter")
                    });
                }
            }

            match self
                .ops
                .ensure_nat_masquerade(pool_cidr, &effective_out_dev)
            {
                Ok(added) => {
                    dev_added_nat = added;
                }
                Err(e) => {
                    if let Some(orig) = dev_saved_rp {
                        let _ = self.ops.write_rp_filter(&effective_out_dev, orig);
                    }
                    rollback_global(&mut st, &self.ops, adjusted_all_rp);
                    return Err(e).with_context(|| {
                        format!("ensuring MASQUERADE for {pool_cidr} out {effective_out_dev}")
                    });
                }
            }
        }

        let rollback_device =
            |ops: &O, created: bool, added_nat: bool, saved_rp: Option<u8>, out_dev: &str| {
                if created {
                    if added_nat && let Err(e) = ops.remove_nat_masquerade(pool_cidr, out_dev) {
                        warn!(dev = %out_dev, error = %e, "rollback: failed to remove MASQUERADE");
                    }
                    if let Some(orig) = saved_rp
                        && let Err(e) = ops.write_rp_filter(out_dev, orig)
                    {
                        warn!(dev = %out_dev, error = %e, "rollback: failed to restore rp_filter");
                    }
                }
            };

        // --- Step 3: Per-gateway policy routing table (`2100..=2999`). ---
        let table_id = if need_new_gateway {
            let Some(tid) = allocate_table_id(&st.used_tables) else {
                rollback_device(
                    &self.ops,
                    created_device,
                    dev_added_nat,
                    dev_saved_rp,
                    &effective_out_dev,
                );
                rollback_global(&mut st, &self.ops, adjusted_all_rp);
                bail!(
                    "exhausted gateway routing tables ({GATEWAY_TABLE_START}..={GATEWAY_TABLE_END})"
                );
            };
            if let Err(e) = self.ops.install_table_routes(
                tid,
                route.gateway,
                &effective_out_dev,
                route.is_on_link(),
            ) {
                let _ = self.ops.flush_table(tid);
                rollback_device(
                    &self.ops,
                    created_device,
                    dev_added_nat,
                    dev_saved_rp,
                    &effective_out_dev,
                );
                rollback_global(&mut st, &self.ops, adjusted_all_rp);
                return Err(e).with_context(|| {
                    format!(
                        "installing gateway routes for {} via {} in table {tid}",
                        route.gateway, effective_out_dev
                    )
                });
            }
            tid
        } else {
            st.gateways[&route.gateway].table_id
        };

        // --- Step 4: Per-session FORWARD rules (`tun_dev` <-> `out_dev`). ---
        if let Err(e) = self.ops.add_forward_rules(tun_dev, &effective_out_dev) {
            if need_new_gateway {
                let _ = self.ops.flush_table(table_id);
            }
            rollback_device(
                &self.ops,
                created_device,
                dev_added_nat,
                dev_saved_rp,
                &effective_out_dev,
            );
            rollback_global(&mut st, &self.ops, adjusted_all_rp);
            return Err(e).with_context(|| {
                format!("adding FORWARD rules for {tun_dev} <-> {effective_out_dev}")
            });
        }

        // --- Step 5: Per-session `ip rule` (`from <client_ip>/32 lookup <tid>`). ---
        if let Err(e) = self.ops.add_session_rule(client_ip, table_id) {
            let _ = self.ops.remove_forward_rules(tun_dev, &effective_out_dev);
            if need_new_gateway {
                let _ = self.ops.flush_table(table_id);
            }
            rollback_device(
                &self.ops,
                created_device,
                dev_added_nat,
                dev_saved_rp,
                &effective_out_dev,
            );
            rollback_global(&mut st, &self.ops, adjusted_all_rp);
            return Err(e).with_context(|| {
                format!("installing ip rule for {client_ip}/32 -> table {table_id}")
            });
        }

        // --- Commit in-memory state (infallible from here on). ---
        st.global_refs += 1;
        if created_device {
            st.devices.insert(
                effective_out_dev.clone(),
                DeviceState {
                    refs: 1,
                    saved_rp_filter: dev_saved_rp,
                    added_nat: dev_added_nat,
                },
            );
        } else {
            st.devices.get_mut(&effective_out_dev).unwrap().refs += 1;
        }
        if need_new_gateway {
            st.used_tables.insert(table_id);
            st.gateways.insert(
                route.gateway,
                GatewayTableState {
                    table_id,
                    out_dev: effective_out_dev.clone(),
                    on_link: route.is_on_link(),
                    refs: 1,
                },
            );
        } else {
            st.gateways.get_mut(&route.gateway).unwrap().refs += 1;
        }
        st.active_sessions.insert(
            client_ip,
            ActiveSessionState {
                gateway: route.gateway,
                table_id,
                tun_dev: tun_dev.to_string(),
            },
        );

        info!(
            gateway = %route.gateway,
            out_dev = %effective_out_dev,
            table_id,
            tun = %tun_dev,
            client = %client_ip,
            gateway_refs = st.gateways[&route.gateway].refs,
            "attached CONNECT-IP session to gateway routing table"
        );

        Ok(GatewaySessionGuard {
            manager: Arc::clone(self),
            gateway: route.gateway,
            client_ip,
            tun_dev: tun_dev.to_string(),
            out_dev: effective_out_dev,
            table_id,
        })
    }

    /// Returns `true` if at least one gateway-routed session is currently active.
    pub fn has_active_sessions(&self) -> bool {
        self.state.lock().unwrap().global_refs > 0
    }

    /// Spawn a lightweight background reconciliation loop that periodically
    /// verifies and restores per-gateway routing tables, per-session `ip rule`s,
    /// `rp_filter`, `MASQUERADE`, and `FORWARD` rules for active gateway
    /// sessions (self-healing after `systemd-networkd` or `zerotier-one`
    /// restarts mid-session). Exits cleanly when `shutdown` is triggered.
    pub fn spawn_reconcile_loop(
        self: &Arc<Self>,
        interval: Duration,
        shutdown: crate::shutdown::Shutdown,
    ) -> tokio::task::JoinHandle<()> {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate t=0 tick; first check runs after `interval`.
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown.wait() => {
                        debug!("gateway reconciliation loop stopping on shutdown");
                        break;
                    }
                    _ = tick.tick() => {
                        if !mgr.has_active_sessions() {
                            continue;
                        }
                        let mgr_blocking = Arc::clone(&mgr);
                        match tokio::task::spawn_blocking(move || mgr_blocking.reconcile_once()).await {
                            Ok(report) => {
                                if report.any_restored() || report.errors > 0 {
                                    info!(
                                        tables_restored = report.tables_restored,
                                        rules_restored = report.rules_restored,
                                        rp_filters_restored = report.rp_filters_restored,
                                        nat_rules_restored = report.nat_rules_restored,
                                        forward_rules_restored = report.forward_rules_restored,
                                        out_dev_migrated = report.out_dev_migrated,
                                        errors = report.errors,
                                        "reconciled CONNECT-IP gateway routing state"
                                    );
                                }
                            }
                            Err(e) => {
                                warn!(error = %e, "gateway reconciliation task failed");
                            }
                        }
                    }
                }
            }
        })
    }

    /// Idempotently verify and restore host kernel routing/rule/NAT/RPF state
    /// for all currently active gateway sessions.
    ///
    /// Serialized on `self.state` against [`Self::attach_session`] and
    /// [`Self::detach_session`] so a reconciliation pass can never race with
    /// session teardown or resurrect rules for a session that has already been
    /// dropped.
    pub fn reconcile_once(&self) -> ReconcileReport {
        let mut st = self.state.lock().unwrap();
        let mut report = ReconcileReport::default();
        if st.global_refs == 0 {
            return report;
        }

        // 1. Global `all.rp_filter` must stay permissive (0 or 2).
        match self.ops.read_rp_filter("all") {
            Ok(1) => match self.ops.write_rp_filter("all", 2) {
                Ok(()) => {
                    if st.saved_all_rp_filter.is_none() {
                        st.saved_all_rp_filter = Some(1);
                    }
                    report.rp_filters_restored += 1;
                }
                Err(e) => {
                    warn!(error = %e, "reconcile: failed to restore all.rp_filter=2");
                    report.errors += 1;
                }
            },
            Ok(_) => {}
            Err(e) => {
                warn!(error = %e, "reconcile: failed to read all.rp_filter");
                report.errors += 1;
            }
        }

        // 2. Re-resolve each active gateway's outgoing interface & ensure its
        //    policy routing table contains the gateway routes (re-binding to a
        //    new ifindex or migrated interface name after e.g. zerotier-one
        //    restarts).
        let gw_keys: Vec<Ipv4Addr> = st.gateways.keys().copied().collect();
        for gw in gw_keys {
            let (table_id, old_out_dev, gw_refs) = {
                let gw_st = &st.gateways[&gw];
                (gw_st.table_id, gw_st.out_dev.clone(), gw_st.refs)
            };

            let resolved = match self.ops.resolve_route(gw) {
                Ok(r) => r,
                Err(e) => {
                    warn!(
                        gateway = %gw,
                        table_id,
                        error = %e,
                        "reconcile: gateway route lookup failed; will retry"
                    );
                    report.errors += 1;
                    continue;
                }
            };
            if let Err(e) =
                validate_resolved_route_with_template(&resolved, None, &self.tun_name_template)
            {
                warn!(
                    gateway = %gw,
                    table_id,
                    out_dev = %resolved.out_dev,
                    error = %e,
                    "reconcile: resolved gateway route is currently invalid/off-link; will retry"
                );
                report.errors += 1;
                continue;
            }

            let new_out_dev = resolved.out_dev.clone();
            let on_link = resolved.is_on_link();
            if new_out_dev != old_out_dev {
                // Outgoing interface name changed: reinstall table routes on
                // `new_out_dev`, migrate device refcounts, and drop stale
                // FORWARD rules referencing `old_out_dev`.
                match self
                    .ops
                    .install_table_routes(table_id, gw, &new_out_dev, on_link)
                {
                    Ok(()) => {
                        report.tables_restored += 1;
                        report.out_dev_migrated += 1;

                        let gw_tuns: Vec<String> = st
                            .active_sessions
                            .values()
                            .filter(|s| s.gateway == gw)
                            .map(|s| s.tun_dev.clone())
                            .collect();
                        for tun_dev in gw_tuns {
                            let _ = self.ops.remove_forward_rules(&tun_dev, &old_out_dev);
                        }

                        let mut old_dev_cleanup = None;
                        if let Some(old_dev_st) = st.devices.get_mut(&old_out_dev) {
                            old_dev_st.refs = old_dev_st.refs.saturating_sub(gw_refs);
                            if old_dev_st.refs == 0 {
                                old_dev_cleanup = st.devices.remove(&old_out_dev);
                            }
                        }
                        if let Some(dev_st) = old_dev_cleanup {
                            if dev_st.added_nat
                                && let Some(pool_cidr) = self.pool_cidr
                            {
                                let _ = self.ops.remove_nat_masquerade(pool_cidr, &old_out_dev);
                            }
                            if let Some(orig) = dev_st.saved_rp_filter {
                                let _ = self.ops.write_rp_filter(&old_out_dev, orig);
                            }
                        }

                        st.devices
                            .entry(new_out_dev.clone())
                            .and_modify(|d| d.refs += gw_refs)
                            .or_insert(DeviceState {
                                refs: gw_refs,
                                saved_rp_filter: None,
                                added_nat: false,
                            });

                        if let Some(gw_st) = st.gateways.get_mut(&gw) {
                            gw_st.out_dev = new_out_dev.clone();
                            gw_st.on_link = on_link;
                        }
                        info!(
                            gateway = %gw,
                            table_id,
                            old_out_dev = %old_out_dev,
                            new_out_dev = %new_out_dev,
                            "reconcile: migrated gateway routing table to new outgoing interface"
                        );
                    }
                    Err(e) => {
                        warn!(
                            gateway = %gw,
                            table_id,
                            new_out_dev = %new_out_dev,
                            error = %e,
                            "reconcile: failed to migrate gateway routes"
                        );
                        report.errors += 1;
                    }
                }
            } else {
                if let Some(gw_st) = st.gateways.get_mut(&gw) {
                    gw_st.on_link = on_link;
                }
                let present = match self
                    .ops
                    .has_table_routes(table_id, gw, &old_out_dev, on_link)
                {
                    Ok(ok) => ok,
                    Err(e) => {
                        warn!(
                            gateway = %gw,
                            table_id,
                            error = %e,
                            "reconcile: failed to inspect gateway table; attempting restore"
                        );
                        false
                    }
                };
                if !present {
                    match self
                        .ops
                        .install_table_routes(table_id, gw, &old_out_dev, on_link)
                    {
                        Ok(()) => {
                            report.tables_restored += 1;
                            info!(
                                gateway = %gw,
                                table_id,
                                out_dev = %old_out_dev,
                                "reconcile: restored missing gateway routing table entries"
                            );
                        }
                        Err(e) => {
                            warn!(
                                gateway = %gw,
                                table_id,
                                out_dev = %old_out_dev,
                                error = %e,
                                "reconcile: failed to restore gateway routing table"
                            );
                            report.errors += 1;
                        }
                    }
                }
            }
        }

        // 3. Ensure per-device `rp_filter` (<= 2, not Strict 1) and `MASQUERADE`.
        let dev_names: Vec<String> = st.devices.keys().cloned().collect();
        for out_dev in dev_names {
            match self.ops.read_rp_filter(&out_dev) {
                Ok(1) => match self.ops.write_rp_filter(&out_dev, 2) {
                    Ok(()) => {
                        if let Some(d) = st.devices.get_mut(&out_dev)
                            && d.saved_rp_filter.is_none()
                        {
                            d.saved_rp_filter = Some(1);
                        }
                        report.rp_filters_restored += 1;
                    }
                    Err(e) => {
                        warn!(dev = %out_dev, error = %e, "reconcile: failed to restore rp_filter=2");
                        report.errors += 1;
                    }
                },
                Ok(_) => {}
                Err(e) => {
                    warn!(dev = %out_dev, error = %e, "reconcile: failed to read rp_filter");
                    report.errors += 1;
                }
            }

            if let Some(pool_cidr) = self.pool_cidr {
                match self.ops.ensure_nat_masquerade(pool_cidr, &out_dev) {
                    Ok(true) => {
                        if let Some(d) = st.devices.get_mut(&out_dev) {
                            d.added_nat = true;
                        }
                        report.nat_rules_restored += 1;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        warn!(
                            dev = %out_dev,
                            pool = %pool_cidr,
                            error = %e,
                            "reconcile: failed to ensure MASQUERADE rule"
                        );
                        report.errors += 1;
                    }
                }
            }
        }

        // 4. Ensure per-session `FORWARD` rules and `ip rule pref 1010`.
        let sessions: Vec<(Ipv4Addr, ActiveSessionState)> = st
            .active_sessions
            .iter()
            .map(|(&ip, s)| (ip, s.clone()))
            .collect();
        for (client_ip, sess) in sessions {
            let Some(out_dev) = st.gateways.get(&sess.gateway).map(|g| g.out_dev.clone()) else {
                continue;
            };
            match self.ops.ensure_forward_rules(&sess.tun_dev, &out_dev) {
                Ok(true) => {
                    report.forward_rules_restored += 1;
                }
                Ok(false) => {}
                Err(e) => {
                    warn!(
                        tun = %sess.tun_dev,
                        out_dev = %out_dev,
                        error = %e,
                        "reconcile: failed to ensure FORWARD rules"
                    );
                    report.errors += 1;
                }
            }

            let rule_present = match self.ops.has_session_rule(client_ip, sess.table_id) {
                Ok(ok) => ok,
                Err(e) => {
                    warn!(
                        client = %client_ip,
                        table_id = sess.table_id,
                        error = %e,
                        "reconcile: failed to inspect ip rules; attempting restore"
                    );
                    false
                }
            };
            if !rule_present {
                match self.ops.add_session_rule(client_ip, sess.table_id) {
                    Ok(()) => {
                        report.rules_restored += 1;
                        info!(
                            client = %client_ip,
                            table_id = sess.table_id,
                            "reconcile: restored missing gateway ip rule"
                        );
                    }
                    Err(e) => {
                        warn!(
                            client = %client_ip,
                            table_id = sess.table_id,
                            error = %e,
                            "reconcile: failed to restore gateway ip rule"
                        );
                        report.errors += 1;
                    }
                }
            }
        }

        report
    }

    fn detach_session(
        &self,
        gateway: Ipv4Addr,
        client_ip: Ipv4Addr,
        tun_dev: &str,
        fallback_out_dev: &str,
        table_id: u32,
    ) {
        let mut st = self.state.lock().unwrap();
        st.active_sessions.remove(&client_ip);

        // Use the gateway's current `out_dev` in case reconciliation migrated it
        // to a different outgoing interface while the session was active.
        let out_dev = st
            .gateways
            .get(&gateway)
            .map(|g| g.out_dev.clone())
            .unwrap_or_else(|| fallback_out_dev.to_string());

        if let Err(e) = self.ops.del_session_rule(client_ip, table_id) {
            warn!(
                client = %client_ip,
                table_id,
                error = %e,
                "failed to delete gateway ip rule during cleanup"
            );
        }

        if let Err(e) = self.ops.remove_forward_rules(tun_dev, &out_dev) {
            warn!(
                tun = %tun_dev,
                out_dev = %out_dev,
                error = %e,
                "failed to delete gateway FORWARD rules during cleanup"
            );
        }

        let mut flush_tid = None;
        if let Some(gw_state) = st.gateways.get_mut(&gateway) {
            gw_state.refs = gw_state.refs.saturating_sub(1);
            if gw_state.refs == 0 {
                let tid = gw_state.table_id;
                st.gateways.remove(&gateway);
                st.used_tables.remove(&tid);
                flush_tid = Some(tid);
            }
        }
        if let Some(tid) = flush_tid {
            if let Err(e) = self.ops.flush_table(tid) {
                warn!(
                    gateway = %gateway,
                    table_id = tid,
                    error = %e,
                    "failed to flush gateway routing table during cleanup"
                );
            }
        }

        let mut cleanup_dev = None;
        if let Some(dev_state) = st.devices.get_mut(&out_dev) {
            dev_state.refs = dev_state.refs.saturating_sub(1);
            if dev_state.refs == 0 {
                cleanup_dev = st.devices.remove(&out_dev);
            }
        }
        if let Some(dev_state) = cleanup_dev {
            if dev_state.added_nat
                && let Some(pool_cidr) = self.pool_cidr
                && let Err(e) = self.ops.remove_nat_masquerade(pool_cidr, &out_dev)
            {
                warn!(
                    out_dev = %out_dev,
                    pool = %pool_cidr,
                    error = %e,
                    "failed to delete gateway MASQUERADE rule during cleanup"
                );
            }
            if let Some(orig) = dev_state.saved_rp_filter
                && let Err(e) = self.ops.write_rp_filter(&out_dev, orig)
            {
                warn!(
                    out_dev = %out_dev,
                    orig,
                    error = %e,
                    "failed to restore interface rp_filter during cleanup"
                );
            }
        }

        st.global_refs = st.global_refs.saturating_sub(1);
        if st.global_refs == 0
            && let Some(orig) = st.saved_all_rp_filter.take()
            && let Err(e) = self.ops.write_rp_filter("all", orig)
        {
            warn!(
                orig,
                error = %e,
                "failed to restore net.ipv4.conf.all.rp_filter during cleanup"
            );
        }

        debug!(
            gateway = %gateway,
            out_dev = %out_dev,
            table_id,
            tun = %tun_dev,
            client = %client_ip,
            "detached CONNECT-IP session from gateway routing"
        );
    }

    /// Snapshot counts for observability and testing.
    #[cfg(test)]
    fn snapshot(&self) -> ManagerSnapshot {
        let st = self.state.lock().unwrap();
        ManagerState::snapshot(&st)
    }
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ManagerSnapshot {
    global_refs: usize,
    saved_all_rp_filter: Option<u8>,
    device_refs: HashMap<String, usize>,
    gateway_tables: HashMap<Ipv4Addr, (u32, usize)>,
    used_tables: BTreeSet<u32>,
    active_sessions: HashMap<Ipv4Addr, (Ipv4Addr, u32)>,
}

#[cfg(test)]
impl ManagerState {
    fn snapshot(&self) -> ManagerSnapshot {
        ManagerSnapshot {
            global_refs: self.global_refs,
            saved_all_rp_filter: self.saved_all_rp_filter,
            device_refs: self
                .devices
                .iter()
                .map(|(k, v)| (k.clone(), v.refs))
                .collect(),
            gateway_tables: self
                .gateways
                .iter()
                .map(|(&gw, v)| (gw, (v.table_id, v.refs)))
                .collect(),
            used_tables: self.used_tables.clone(),
            active_sessions: self
                .active_sessions
                .iter()
                .map(|(&ip, s)| (ip, (s.gateway, s.table_id)))
                .collect(),
        }
    }
}

fn allocate_table_id(used: &BTreeSet<u32>) -> Option<u32> {
    (GATEWAY_TABLE_START..=GATEWAY_TABLE_END).find(|tid| !used.contains(tid))
}

// ---------------------------------------------------------------------------
// Linux OS backend (`ip`, `iptables`, `/proc/sys/net/ipv4/conf/*/rp_filter`)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub struct LinuxGatewayOps;

#[cfg(target_os = "linux")]
impl LinuxGatewayOps {
    fn resolve_tool(
        preferred: &'static str,
        fallback: &'static str,
        name: &'static str,
    ) -> &'static str {
        if std::path::Path::new(preferred).exists() {
            preferred
        } else if std::path::Path::new(fallback).exists() {
            fallback
        } else {
            name
        }
    }

    fn ip_bin() -> &'static str {
        Self::resolve_tool("/usr/sbin/ip", "/sbin/ip", "ip")
    }

    fn iptables_bin() -> &'static str {
        Self::resolve_tool("/usr/sbin/iptables", "/sbin/iptables", "iptables")
    }

    fn run_cmd(prog: &str, args: &[&str]) -> anyhow::Result<()> {
        let out = std::process::Command::new(prog)
            .args(args)
            .output()
            .with_context(|| format!("spawning {prog}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            bail!(
                "{prog} {:?} exited with status {}{}",
                args,
                out.status,
                if stderr.is_empty() {
                    String::new()
                } else {
                    format!(": {stderr}")
                }
            );
        }
        Ok(())
    }

    fn run_cmd_stdout(prog: &str, args: &[&str]) -> anyhow::Result<String> {
        let out = std::process::Command::new(prog)
            .args(args)
            .output()
            .with_context(|| format!("spawning {prog}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            bail!(
                "{prog} {:?} exited with status {}{}",
                args,
                out.status,
                if stderr.is_empty() {
                    String::new()
                } else {
                    format!(": {stderr}")
                }
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn rp_filter_path(iface: &str) -> anyhow::Result<String> {
        if iface.is_empty() || iface.contains('/') || iface.contains("..") || iface.contains('\0') {
            bail!("invalid interface name for rp_filter: {iface:?}");
        }
        Ok(format!("/proc/sys/net/ipv4/conf/{iface}/rp_filter"))
    }
}

#[cfg(target_os = "linux")]
impl GatewayNetOps for LinuxGatewayOps {
    fn resolve_route(&self, gateway: Ipv4Addr) -> anyhow::Result<ResolvedGatewayRoute> {
        let gw_str = gateway.to_string();
        let stdout = Self::run_cmd_stdout(Self::ip_bin(), &["-4", "route", "get", &gw_str])?;
        parse_ip_route_get(gateway, &stdout)
    }

    fn install_table_routes(
        &self,
        table_id: u32,
        gateway: Ipv4Addr,
        out_dev: &str,
        on_link: bool,
    ) -> anyhow::Result<()> {
        let ip = Self::ip_bin();
        let tid = table_id.to_string();
        let gw = gateway.to_string();
        let gw_host = format!("{gateway}/32");

        // Flush any stale routes left in this table (e.g. after a hard crash).
        let _ = Self::run_cmd(ip, &["-4", "route", "flush", "table", &tid]);

        if on_link {
            Self::run_cmd(
                ip,
                &[
                    "-4", "route", "replace", &gw_host, "dev", out_dev, "scope", "link", "table",
                    &tid,
                ],
            )?;
        }

        Self::run_cmd(
            ip,
            &[
                "-4", "route", "replace", "default", "via", &gw, "dev", out_dev, "onlink", "table",
                &tid,
            ],
        )?;
        Ok(())
    }

    fn has_table_routes(
        &self,
        table_id: u32,
        gateway: Ipv4Addr,
        out_dev: &str,
        on_link: bool,
    ) -> anyhow::Result<bool> {
        let tid = table_id.to_string();
        let out = std::process::Command::new(Self::ip_bin())
            .args(["-4", "route", "show", "table", &tid])
            .output()
            .with_context(|| format!("spawning {}", Self::ip_bin()))?;
        if !out.status.success() {
            return Ok(false);
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok(parse_table_has_gateway_routes(
            &stdout, gateway, out_dev, on_link,
        ))
    }

    fn flush_table(&self, table_id: u32) -> anyhow::Result<()> {
        let tid = table_id.to_string();
        Self::run_cmd(Self::ip_bin(), &["-4", "route", "flush", "table", &tid])
    }

    fn add_session_rule(&self, client_ip: Ipv4Addr, table_id: u32) -> anyhow::Result<()> {
        let ip = Self::ip_bin();
        let pref = GATEWAY_RULE_PREF.to_string();
        let src = format!("{client_ip}/32");
        let tid = table_id.to_string();

        // Remove any pre-existing rule for this client at our priority so we
        // never create duplicates (bounded loop in case multiple stale rules exist).
        for _ in 0..16 {
            if Self::run_cmd(ip, &["-4", "rule", "del", "pref", &pref, "from", &src]).is_err() {
                break;
            }
        }

        Self::run_cmd(
            ip,
            &[
                "-4", "rule", "add", "pref", &pref, "from", &src, "lookup", &tid,
            ],
        )
    }

    fn has_session_rule(&self, client_ip: Ipv4Addr, table_id: u32) -> anyhow::Result<bool> {
        let stdout = Self::run_cmd_stdout(Self::ip_bin(), &["-4", "rule", "show"])?;
        Ok(parse_rules_has_session(&stdout, client_ip, table_id))
    }

    fn del_session_rule(&self, client_ip: Ipv4Addr, table_id: u32) -> anyhow::Result<()> {
        let pref = GATEWAY_RULE_PREF.to_string();
        let src = format!("{client_ip}/32");
        let tid = table_id.to_string();
        Self::run_cmd(
            Self::ip_bin(),
            &[
                "-4", "rule", "del", "pref", &pref, "from", &src, "lookup", &tid,
            ],
        )
    }

    fn read_rp_filter(&self, iface: &str) -> anyhow::Result<u8> {
        let path = Self::rp_filter_path(iface)?;
        let raw = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
        let val = raw
            .trim()
            .parse::<u8>()
            .with_context(|| format!("parsing {path} ({raw:?})"))?;
        Ok(val)
    }

    fn write_rp_filter(&self, iface: &str, value: u8) -> anyhow::Result<()> {
        let path = Self::rp_filter_path(iface)?;
        std::fs::write(&path, value.to_string())
            .with_context(|| format!("writing {value} to {path}"))
    }

    fn ensure_nat_masquerade(&self, pool_cidr: Ipv4Net, out_dev: &str) -> anyhow::Result<bool> {
        let ipt = Self::iptables_bin();
        let pool = pool_cidr.to_string();
        let exists = std::process::Command::new(ipt)
            .args([
                "-t",
                "nat",
                "-C",
                "POSTROUTING",
                "-s",
                &pool,
                "-o",
                out_dev,
                "-j",
                "MASQUERADE",
            ])
            .output()
            .with_context(|| format!("spawning {ipt}"))?
            .status
            .success();
        if exists {
            return Ok(false);
        }
        Self::run_cmd(
            ipt,
            &[
                "-t",
                "nat",
                "-I",
                "POSTROUTING",
                "1",
                "-s",
                &pool,
                "-o",
                out_dev,
                "-j",
                "MASQUERADE",
            ],
        )?;
        Ok(true)
    }

    fn remove_nat_masquerade(&self, pool_cidr: Ipv4Net, out_dev: &str) -> anyhow::Result<()> {
        let pool = pool_cidr.to_string();
        Self::run_cmd(
            Self::iptables_bin(),
            &[
                "-t",
                "nat",
                "-D",
                "POSTROUTING",
                "-s",
                &pool,
                "-o",
                out_dev,
                "-j",
                "MASQUERADE",
            ],
        )
    }

    fn add_forward_rules(&self, tun_dev: &str, out_dev: &str) -> anyhow::Result<()> {
        let ipt = Self::iptables_bin();
        Self::run_cmd(
            ipt,
            &[
                "-I", "FORWARD", "1", "-i", tun_dev, "-o", out_dev, "-j", "ACCEPT",
            ],
        )?;
        if let Err(e) = Self::run_cmd(
            ipt,
            &[
                "-I",
                "FORWARD",
                "1",
                "-i",
                out_dev,
                "-o",
                tun_dev,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ],
        ) {
            let _ = Self::run_cmd(
                ipt,
                &[
                    "-D", "FORWARD", "-i", tun_dev, "-o", out_dev, "-j", "ACCEPT",
                ],
            );
            return Err(e);
        }
        Ok(())
    }

    fn ensure_forward_rules(&self, tun_dev: &str, out_dev: &str) -> anyhow::Result<bool> {
        let ipt = Self::iptables_bin();
        let mut added_any = false;

        let out_exists = std::process::Command::new(ipt)
            .args([
                "-C", "FORWARD", "-i", tun_dev, "-o", out_dev, "-j", "ACCEPT",
            ])
            .output()
            .with_context(|| format!("spawning {ipt}"))?
            .status
            .success();
        if !out_exists {
            Self::run_cmd(
                ipt,
                &[
                    "-I", "FORWARD", "1", "-i", tun_dev, "-o", out_dev, "-j", "ACCEPT",
                ],
            )?;
            added_any = true;
        }

        let ret_exists = std::process::Command::new(ipt)
            .args([
                "-C",
                "FORWARD",
                "-i",
                out_dev,
                "-o",
                tun_dev,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ])
            .output()
            .with_context(|| format!("spawning {ipt}"))?
            .status
            .success();
        if !ret_exists {
            Self::run_cmd(
                ipt,
                &[
                    "-I",
                    "FORWARD",
                    "1",
                    "-i",
                    out_dev,
                    "-o",
                    tun_dev,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "RELATED,ESTABLISHED",
                    "-j",
                    "ACCEPT",
                ],
            )?;
            added_any = true;
        }

        Ok(added_any)
    }

    fn remove_forward_rules(&self, tun_dev: &str, out_dev: &str) -> anyhow::Result<()> {
        let ipt = Self::iptables_bin();
        let r1 = Self::run_cmd(
            ipt,
            &[
                "-D", "FORWARD", "-i", tun_dev, "-o", out_dev, "-j", "ACCEPT",
            ],
        );
        let r2 = Self::run_cmd(
            ipt,
            &[
                "-D",
                "FORWARD",
                "-i",
                out_dev,
                "-o",
                tun_dev,
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ],
        );
        r1.and(r2)
    }
}

/// Convenience alias for the production Linux gateway manager.
#[cfg(target_os = "linux")]
pub type LinuxGatewayManager = GatewayManager<LinuxGatewayOps>;

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderValue, Method, Uri};

    fn make_req(uri: &str, gw_headers: &[&str]) -> Request<()> {
        let mut req = Request::builder()
            .method(Method::CONNECT)
            .uri(uri.parse::<Uri>().expect("valid uri"))
            .body(())
            .expect("valid request");
        for h in gw_headers {
            req.headers_mut().append(
                GATEWAY_HEADER,
                HeaderValue::from_str(h).expect("valid header value"),
            );
        }
        req
    }

    #[test]
    fn allowed_gateways_parses_repeatable_and_comma_separated() {
        let repeated =
            AllowedGateways::from_raw(&["10.200.0.0/24".into(), "172.16.10.5/32".into()]).unwrap();
        let comma = AllowedGateways::from_raw(&["10.200.0.0/24, 172.16.10.5/32".into()]).unwrap();
        assert_eq!(repeated, comma);
        assert!(repeated.contains(Ipv4Addr::new(10, 200, 0, 10)));
        assert!(repeated.contains(Ipv4Addr::new(172, 16, 10, 5)));
        assert!(!repeated.contains(Ipv4Addr::new(172, 16, 10, 6)));
        assert!(!repeated.contains(Ipv4Addr::new(192, 168, 1, 1)));

        // Non-canonical host bits are truncated to the network prefix.
        let host_bits = AllowedGateways::from_raw(&["10.200.0.42/24".into()]).unwrap();
        assert_eq!(
            host_bits.cidrs(),
            &["10.200.0.0/24".parse::<Ipv4Net>().unwrap()]
        );
    }

    #[test]
    fn allowed_gateways_rejects_malformed_cidrs() {
        for bad in [
            "not-a-cidr",
            "10.200.0.10",   // missing prefix
            "2001:db8::/32", // IPv6 not supported
            "10.200.0.0/33",
            "",
            "10.200.0.0/24,",
        ] {
            assert!(
                AllowedGateways::from_raw(&[bad.into()]).is_err(),
                "must reject {bad:?}"
            );
        }
    }

    #[test]
    fn unicast_gateway_ipv4_validation() {
        // Valid unicast IPv4 (private, CGNAT, public).
        for ok in [
            Ipv4Addr::new(10, 200, 0, 10),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(1, 1, 1, 1),
        ] {
            assert!(is_valid_unicast_gateway_ipv4(ok), "{ok} should be valid");
        }

        // Invalid: unspecified, 0/8, loopback, multicast, reserved/broadcast.
        for bad in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(127, 255, 255, 254),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(239, 255, 255, 255),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::BROADCAST,
        ] {
            assert!(
                !is_valid_unicast_gateway_ipv4(bad),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn extract_requested_gateway_header_and_query() {
        let base = "https://proxy.example.com:443/.well-known/masque/ip/";

        // Neither header nor query -> None.
        assert_eq!(extract_requested_gateway(&make_req(base, &[])), Ok(None));

        // Header present.
        assert_eq!(
            extract_requested_gateway(&make_req(base, &["10.200.0.10"])),
            Ok(Some(Ipv4Addr::new(10, 200, 0, 10)))
        );

        // Query param fallback when header absent.
        assert_eq!(
            extract_requested_gateway(&make_req(&format!("{base}?gateway=10.200.0.13"), &[])),
            Ok(Some(Ipv4Addr::new(10, 200, 0, 13)))
        );
        assert_eq!(
            extract_requested_gateway(&make_req(
                &format!("{base}?foo=bar&gateway=10.200.0.14&baz=1"),
                &[]
            )),
            Ok(Some(Ipv4Addr::new(10, 200, 0, 14)))
        );

        // Header takes precedence over query param.
        assert_eq!(
            extract_requested_gateway(&make_req(
                &format!("{base}?gateway=10.200.0.13"),
                &["10.200.0.10"]
            )),
            Ok(Some(Ipv4Addr::new(10, 200, 0, 10)))
        );

        // Invalid / malformed / duplicated -> 400 Bad Request.
        for req in [
            make_req(base, &[""]),
            make_req(base, &["   "]),
            make_req(base, &["not-an-ip"]),
            make_req(base, &["::1"]),
            make_req(base, &["127.0.0.1"]),
            make_req(base, &["0.0.0.0"]),
            make_req(base, &["224.0.0.1"]),
            make_req(base, &["255.255.255.255"]),
            make_req(base, &["10.200.0.10", "10.200.0.11"]),
            make_req(&format!("{base}?gateway="), &[]),
            make_req(&format!("{base}?gateway"), &[]),
            make_req(&format!("{base}?gateway=127.0.0.1"), &[]),
            make_req(
                &format!("{base}?gateway=10.200.0.10&gateway=10.200.0.11"),
                &[],
            ),
            // Bad header does NOT fall back to valid query param.
            make_req(&format!("{base}?gateway=10.200.0.10"), &["invalid"]),
        ] {
            assert_eq!(
                extract_requested_gateway(&req),
                Err(StatusCode::BAD_REQUEST),
                "expected 400 for {:?}",
                req.uri()
            );
        }
    }

    #[test]
    fn validate_requested_gateway_enforces_allowlist_and_pool() {
        let base = "https://proxy.example.com:443/.well-known/masque/ip/";
        let pool: IpNet = "10.240.0.0/16".parse().unwrap();

        // Empty allowlist (default) rejects ANY gateway with 403 Forbidden.
        let empty = AllowedGateways::default();
        assert_eq!(
            validate_requested_gateway(&make_req(base, &[]), &empty, pool),
            Ok(None)
        );
        assert_eq!(
            validate_requested_gateway(&make_req(base, &["10.200.0.10"]), &empty, pool),
            Err(StatusCode::FORBIDDEN)
        );

        // Non-empty allowlist accepts matching IP and rejects non-matching with 403.
        let allowed = AllowedGateways::from_raw(&["10.200.0.0/24".into()]).unwrap();
        assert_eq!(
            validate_requested_gateway(&make_req(base, &["10.200.0.10"]), &allowed, pool),
            Ok(Some(Ipv4Addr::new(10, 200, 0, 10)))
        );
        assert_eq!(
            validate_requested_gateway(&make_req(base, &["192.168.1.1"]), &allowed, pool),
            Err(StatusCode::FORBIDDEN)
        );

        // Reject gateway inside --ip-pool even if matched by --allowed-gateways.
        let wide = AllowedGateways::from_raw(&["10.0.0.0/8".into()]).unwrap();
        assert_eq!(
            validate_requested_gateway(&make_req(base, &["10.240.0.1"]), &wide, pool),
            Err(StatusCode::FORBIDDEN)
        );

        // Reject IPv4 gateway when --ip-pool is IPv6.
        let v6_pool: IpNet = "fd00::/48".parse().unwrap();
        assert_eq!(
            validate_requested_gateway(&make_req(base, &["10.200.0.10"]), &allowed, v6_pool),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn parse_and_validate_ip_route_get_outputs() {
        // On-link ZeroTier peer.
        let r = parse_ip_route_get(
            Ipv4Addr::new(10, 200, 0, 10),
            "10.200.0.10 dev zt0 src 10.200.0.2 uid 0 \n    cache \n",
        )
        .unwrap();
        assert_eq!(r.out_dev, "zt0");
        assert_eq!(r.src_ip, Some(Ipv4Addr::new(10, 200, 0, 2)));
        assert_eq!(r.via, None);
        assert!(!r.is_local);
        assert!(r.is_on_link());
        assert!(validate_resolved_route(&r, Some("masque0")).is_ok());

        // Local host IP.
        let local = parse_ip_route_get(
            Ipv4Addr::new(10, 200, 0, 2),
            "local 10.200.0.2 dev lo table local src 10.200.0.2 uid 0 \n    cache <local> \n",
        )
        .unwrap();
        assert!(local.is_local);
        assert!(matches!(
            validate_resolved_route(&local, None),
            Err(GatewayResolveError::Forbidden(_))
        ));

        // Resolves to masque0 tun interface -> forbidden.
        let tun = parse_ip_route_get(
            Ipv4Addr::new(10, 240, 0, 2),
            "10.240.0.2 dev masque0 src 10.240.0.1 uid 0\n",
        )
        .unwrap();
        assert!(matches!(
            validate_resolved_route(&tun, None),
            Err(GatewayResolveError::Forbidden(_))
        ));

        // Resolves to custom --tun-name template interface -> forbidden.
        let custom_tun = parse_ip_route_get(
            Ipv4Addr::new(10, 240, 0, 2),
            "10.240.0.2 dev vpn0 src 10.240.0.1 uid 0\n",
        )
        .unwrap();
        assert!(matches!(
            validate_resolved_route_with_template(&custom_tun, None, "vpn%d"),
            Err(GatewayResolveError::Forbidden(_))
        ));

        // Resolves via another router (not on-link) -> unreachable.
        let routed = parse_ip_route_get(
            Ipv4Addr::new(10, 200, 9, 10),
            "10.200.9.10 via 10.200.0.1 dev zt0 src 10.200.0.2 uid 0\n",
        )
        .unwrap();
        assert!(!routed.is_on_link());
        assert!(matches!(
            validate_resolved_route(&routed, None),
            Err(GatewayResolveError::Unreachable(_))
        ));

        // Server's own src IP even without `local` prefix -> forbidden.
        let self_src = ResolvedGatewayRoute {
            gateway: Ipv4Addr::new(10, 200, 0, 2),
            out_dev: "zt0".into(),
            src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
            via: None,
            is_local: false,
        };
        assert!(matches!(
            validate_resolved_route(&self_src, None),
            Err(GatewayResolveError::Forbidden(_))
        ));
    }

    #[test]
    fn managed_tun_name_detection() {
        assert!(is_managed_tun_name("masque0"));
        assert!(is_managed_tun_name("masque12"));
        assert!(!is_managed_tun_name("masque"));
        assert!(!is_managed_tun_name("masqueeth0"));
        // Legacy auto%d naming remains recognized as a managed TUN.
        assert!(is_managed_tun_name("auto0"));
        assert!(is_managed_tun_name("auto12"));
        assert!(!is_managed_tun_name("auto"));
        assert!(!is_managed_tun_name("autoeth0"));
        assert!(!is_managed_tun_name("zt0"));
        assert!(!is_managed_tun_name("eth0"));

        // Custom --tun-name template matching.
        assert!(matches_tun_name_template("vpn0", "vpn%d"));
        assert!(matches_tun_name_template("vpn42", "vpn%d"));
        assert!(!matches_tun_name_template("vpn", "vpn%d"));
        assert!(matches_tun_name_template("custom0", "custom0"));
        assert!(!matches_tun_name_template("custom1", "custom0"));
    }

    // -----------------------------------------------------------------------
    // Mock GatewayNetOps for refcount / table / RPF / NAT / rollback tests
    // -----------------------------------------------------------------------

    #[derive(Default)]
    struct MockState {
        routes: HashMap<Ipv4Addr, ResolvedGatewayRoute>,
        rp_filters: HashMap<String, u8>,
        preexisting_nat: BTreeSet<(Ipv4Net, String)>,
        installed_nat: BTreeSet<(Ipv4Net, String)>,
        installed_tables: HashMap<u32, (Ipv4Addr, String, bool)>,
        installed_rules: BTreeSet<(Ipv4Addr, u32)>,
        installed_forwards: BTreeSet<(String, String)>,
        fail_on_add_rule: bool,
        fail_on_add_forward: bool,
        fail_on_install_table: bool,
        ops_log: Vec<String>,
    }

    #[derive(Clone, Default)]
    struct MockNetOps {
        inner: Arc<Mutex<MockState>>,
    }

    impl MockNetOps {
        fn with_route(self, route: ResolvedGatewayRoute) -> Self {
            self.inner
                .lock()
                .unwrap()
                .routes
                .insert(route.gateway, route);
            self
        }

        fn with_rp_filter(self, iface: &str, val: u8) -> Self {
            self.inner
                .lock()
                .unwrap()
                .rp_filters
                .insert(iface.to_string(), val);
            self
        }
    }

    impl GatewayNetOps for MockNetOps {
        fn resolve_route(&self, gateway: Ipv4Addr) -> anyhow::Result<ResolvedGatewayRoute> {
            self.inner
                .lock()
                .unwrap()
                .routes
                .get(&gateway)
                .cloned()
                .ok_or_else(|| anyhow!("no mock route for {gateway}"))
        }

        fn install_table_routes(
            &self,
            table_id: u32,
            gateway: Ipv4Addr,
            out_dev: &str,
            on_link: bool,
        ) -> anyhow::Result<()> {
            let mut st = self.inner.lock().unwrap();
            if st.fail_on_install_table {
                bail!("injected install_table_routes failure");
            }
            st.installed_tables
                .insert(table_id, (gateway, out_dev.to_string(), on_link));
            st.ops_log
                .push(format!("install_table:{table_id}:{gateway}:{out_dev}"));
            Ok(())
        }

        fn has_table_routes(
            &self,
            table_id: u32,
            gateway: Ipv4Addr,
            out_dev: &str,
            on_link: bool,
        ) -> anyhow::Result<bool> {
            let st = self.inner.lock().unwrap();
            Ok(
                st.installed_tables.get(&table_id)
                    == Some(&(gateway, out_dev.to_string(), on_link)),
            )
        }

        fn flush_table(&self, table_id: u32) -> anyhow::Result<()> {
            let mut st = self.inner.lock().unwrap();
            st.installed_tables.remove(&table_id);
            st.ops_log.push(format!("flush_table:{table_id}"));
            Ok(())
        }

        fn add_session_rule(&self, client_ip: Ipv4Addr, table_id: u32) -> anyhow::Result<()> {
            let mut st = self.inner.lock().unwrap();
            if st.fail_on_add_rule {
                bail!("injected add_session_rule failure");
            }
            st.installed_rules.insert((client_ip, table_id));
            st.ops_log.push(format!("add_rule:{client_ip}:{table_id}"));
            Ok(())
        }

        fn has_session_rule(&self, client_ip: Ipv4Addr, table_id: u32) -> anyhow::Result<bool> {
            let st = self.inner.lock().unwrap();
            Ok(st.installed_rules.contains(&(client_ip, table_id)))
        }

        fn del_session_rule(&self, client_ip: Ipv4Addr, table_id: u32) -> anyhow::Result<()> {
            let mut st = self.inner.lock().unwrap();
            st.installed_rules.remove(&(client_ip, table_id));
            st.ops_log.push(format!("del_rule:{client_ip}:{table_id}"));
            Ok(())
        }

        fn read_rp_filter(&self, iface: &str) -> anyhow::Result<u8> {
            Ok(*self
                .inner
                .lock()
                .unwrap()
                .rp_filters
                .get(iface)
                .unwrap_or(&0))
        }

        fn write_rp_filter(&self, iface: &str, value: u8) -> anyhow::Result<()> {
            let mut st = self.inner.lock().unwrap();
            st.rp_filters.insert(iface.to_string(), value);
            st.ops_log.push(format!("rp_filter:{iface}={value}"));
            Ok(())
        }

        fn ensure_nat_masquerade(&self, pool_cidr: Ipv4Net, out_dev: &str) -> anyhow::Result<bool> {
            let mut st = self.inner.lock().unwrap();
            let key = (pool_cidr, out_dev.to_string());
            if st.preexisting_nat.contains(&key) || st.installed_nat.contains(&key) {
                return Ok(false);
            }
            st.installed_nat.insert(key);
            st.ops_log.push(format!("add_nat:{pool_cidr}:{out_dev}"));
            Ok(true)
        }

        fn remove_nat_masquerade(&self, pool_cidr: Ipv4Net, out_dev: &str) -> anyhow::Result<()> {
            let mut st = self.inner.lock().unwrap();
            st.installed_nat.remove(&(pool_cidr, out_dev.to_string()));
            st.ops_log.push(format!("del_nat:{pool_cidr}:{out_dev}"));
            Ok(())
        }

        fn add_forward_rules(&self, tun_dev: &str, out_dev: &str) -> anyhow::Result<()> {
            let mut st = self.inner.lock().unwrap();
            if st.fail_on_add_forward {
                bail!("injected add_forward_rules failure");
            }
            st.installed_forwards
                .insert((tun_dev.to_string(), out_dev.to_string()));
            st.ops_log.push(format!("add_fwd:{tun_dev}:{out_dev}"));
            Ok(())
        }

        fn ensure_forward_rules(&self, tun_dev: &str, out_dev: &str) -> anyhow::Result<bool> {
            let mut st = self.inner.lock().unwrap();
            if st.fail_on_add_forward {
                bail!("injected ensure_forward_rules failure");
            }
            let key = (tun_dev.to_string(), out_dev.to_string());
            if st.installed_forwards.contains(&key) {
                return Ok(false);
            }
            st.installed_forwards.insert(key);
            st.ops_log.push(format!("ensure_fwd:{tun_dev}:{out_dev}"));
            Ok(true)
        }

        fn remove_forward_rules(&self, tun_dev: &str, out_dev: &str) -> anyhow::Result<()> {
            let mut st = self.inner.lock().unwrap();
            st.installed_forwards
                .remove(&(tun_dev.to_string(), out_dev.to_string()));
            st.ops_log.push(format!("del_fwd:{tun_dev}:{out_dev}"));
            Ok(())
        }
    }

    #[test]
    fn lifecycle_refcount_multi_session_and_multi_gateway_cleanup() {
        let gw_a = Ipv4Addr::new(10, 200, 0, 10);
        let gw_b = Ipv4Addr::new(10, 200, 0, 13);
        let ops = MockNetOps::default()
            .with_route(ResolvedGatewayRoute {
                gateway: gw_a,
                out_dev: "zt0".into(),
                src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
                via: None,
                is_local: false,
            })
            .with_route(ResolvedGatewayRoute {
                gateway: gw_b,
                out_dev: "zt0".into(),
                src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
                via: None,
                is_local: false,
            })
            .with_rp_filter("all", 1)
            .with_rp_filter("zt0", 1);

        let pool: IpNet = "10.240.0.0/16".parse().unwrap();
        let mgr = Arc::new(GatewayManager::new(pool, ops.clone()));

        let route_a = mgr.resolve_and_validate(gw_a).unwrap();
        let route_b = mgr.resolve_and_validate(gw_b).unwrap();

        // Session 1 -> gw_a (allocates table 2100, lowers all+zt0 rp_filter 1->2, adds MASQUERADE).
        let g1 = mgr
            .attach_session(&route_a, Ipv4Addr::new(10, 240, 0, 2), "masque0")
            .unwrap();
        assert_eq!(g1.table_id(), GATEWAY_TABLE_START);
        {
            let ms = ops.inner.lock().unwrap();
            assert_eq!(ms.rp_filters["all"], 2);
            assert_eq!(ms.rp_filters["zt0"], 2);
            assert_eq!(ms.installed_nat.len(), 1);
            assert_eq!(ms.installed_tables.len(), 1);
            assert_eq!(ms.installed_rules.len(), 1);
            assert_eq!(ms.installed_forwards.len(), 1);
        }

        // Session 2 -> gw_a (reuses table 2100, bumps refcount to 2).
        let g2 = mgr
            .attach_session(&route_a, Ipv4Addr::new(10, 240, 0, 6), "masque1")
            .unwrap();
        assert_eq!(g2.table_id(), GATEWAY_TABLE_START);
        assert_eq!(mgr.snapshot().gateway_tables[&gw_a], (2100, 2));
        assert_eq!(mgr.snapshot().device_refs["zt0"], 2);
        assert_eq!(mgr.snapshot().global_refs, 2);

        // Session 3 -> gw_b on same zt0 (allocates table 2101, shares zt0 NAT & rp_filter).
        let g3 = mgr
            .attach_session(&route_b, Ipv4Addr::new(10, 240, 0, 10), "masque2")
            .unwrap();
        assert_eq!(g3.table_id(), GATEWAY_TABLE_START + 1);
        assert_eq!(mgr.snapshot().device_refs["zt0"], 3);
        assert_eq!(ops.inner.lock().unwrap().installed_nat.len(), 1);

        // Drop session 1: gw_a table 2100 must remain (refcount 1), zt0 & all rp_filter stay 2.
        drop(g1);
        assert_eq!(mgr.snapshot().gateway_tables[&gw_a], (2100, 1));
        assert!(
            ops.inner
                .lock()
                .unwrap()
                .installed_tables
                .contains_key(&2100)
        );
        assert_eq!(ops.inner.lock().unwrap().rp_filters["zt0"], 2);

        // Drop session 2: gw_a table 2100 flushed and freed, BUT zt0 NAT & rp_filter remain for g3!
        drop(g2);
        assert!(!mgr.snapshot().gateway_tables.contains_key(&gw_a));
        assert!(
            !ops.inner
                .lock()
                .unwrap()
                .installed_tables
                .contains_key(&2100)
        );
        assert!(
            ops.inner
                .lock()
                .unwrap()
                .installed_tables
                .contains_key(&2101)
        );
        assert_eq!(ops.inner.lock().unwrap().installed_nat.len(), 1);
        assert_eq!(ops.inner.lock().unwrap().rp_filters["zt0"], 2);
        assert_eq!(ops.inner.lock().unwrap().rp_filters["all"], 2);

        // New session for gw_a reuses freed lowest table ID 2100.
        let g4 = mgr
            .attach_session(&route_a, Ipv4Addr::new(10, 240, 0, 14), "masque3")
            .unwrap();
        assert_eq!(g4.table_id(), GATEWAY_TABLE_START);

        // Drop remaining sessions -> ZERO leaks, rp_filter restored 2->1, NAT removed.
        drop(g3);
        drop(g4);
        let snap = mgr.snapshot();
        assert_eq!(snap.global_refs, 0);
        assert!(snap.device_refs.is_empty());
        assert!(snap.gateway_tables.is_empty());
        assert!(snap.used_tables.is_empty());
        assert!(snap.active_sessions.is_empty());
        assert_eq!(snap.saved_all_rp_filter, None);

        let ms = ops.inner.lock().unwrap();
        assert!(ms.installed_tables.is_empty());
        assert!(ms.installed_rules.is_empty());
        assert!(ms.installed_forwards.is_empty());
        assert!(ms.installed_nat.is_empty());
        assert_eq!(ms.rp_filters["all"], 1);
        assert_eq!(ms.rp_filters["zt0"], 1);
    }

    #[test]
    fn rp_filter_already_permissive_is_not_modified() {
        let gw = Ipv4Addr::new(10, 200, 0, 10);
        let ops = MockNetOps::default()
            .with_route(ResolvedGatewayRoute {
                gateway: gw,
                out_dev: "zt0".into(),
                src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
                via: None,
                is_local: false,
            })
            .with_rp_filter("all", 0)
            .with_rp_filter("zt0", 2);

        let mgr = Arc::new(GatewayManager::new(
            "10.240.0.0/16".parse().unwrap(),
            ops.clone(),
        ));
        let route = mgr.resolve_and_validate(gw).unwrap();
        let g = mgr
            .attach_session(&route, Ipv4Addr::new(10, 240, 0, 2), "masque0")
            .unwrap();
        drop(g);

        let ms = ops.inner.lock().unwrap();
        assert_eq!(ms.rp_filters["all"], 0);
        assert_eq!(ms.rp_filters["zt0"], 2);
        assert!(!ms.ops_log.iter().any(|e| e.starts_with("rp_filter:")));
    }

    #[test]
    fn preexisting_nat_rule_is_preserved_on_teardown() {
        let gw = Ipv4Addr::new(10, 200, 0, 10);
        let pool_v4: Ipv4Net = "10.240.0.0/16".parse().unwrap();
        let ops = MockNetOps::default().with_route(ResolvedGatewayRoute {
            gateway: gw,
            out_dev: "zt0".into(),
            src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
            via: None,
            is_local: false,
        });
        ops.inner
            .lock()
            .unwrap()
            .preexisting_nat
            .insert((pool_v4, "zt0".into()));

        let mgr = Arc::new(GatewayManager::new(IpNet::V4(pool_v4), ops.clone()));
        let route = mgr.resolve_and_validate(gw).unwrap();
        let g = mgr
            .attach_session(&route, Ipv4Addr::new(10, 240, 0, 2), "masque0")
            .unwrap();
        drop(g);

        let ms = ops.inner.lock().unwrap();
        assert!(!ms.ops_log.iter().any(|e| e.starts_with("add_nat:")));
        assert!(!ms.ops_log.iter().any(|e| e.starts_with("del_nat:")));
    }

    #[test]
    fn attach_failure_rolls_back_all_partial_state() {
        let gw = Ipv4Addr::new(10, 200, 0, 10);
        let ops = MockNetOps::default()
            .with_route(ResolvedGatewayRoute {
                gateway: gw,
                out_dev: "zt0".into(),
                src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
                via: None,
                is_local: false,
            })
            .with_rp_filter("all", 1)
            .with_rp_filter("zt0", 1);
        ops.inner.lock().unwrap().fail_on_add_rule = true;

        let mgr = Arc::new(GatewayManager::new(
            "10.240.0.0/16".parse().unwrap(),
            ops.clone(),
        ));
        let route = mgr.resolve_and_validate(gw).unwrap();
        assert!(
            mgr.attach_session(&route, Ipv4Addr::new(10, 240, 0, 2), "masque0")
                .is_err()
        );

        // Everything must be rolled back cleanly.
        let snap = mgr.snapshot();
        assert_eq!(snap.global_refs, 0);
        assert!(snap.device_refs.is_empty());
        assert!(snap.gateway_tables.is_empty());
        assert!(snap.used_tables.is_empty());
        assert!(snap.active_sessions.is_empty());

        let ms = ops.inner.lock().unwrap();
        assert!(ms.installed_tables.is_empty());
        assert!(ms.installed_rules.is_empty());
        assert!(ms.installed_forwards.is_empty());
        assert!(ms.installed_nat.is_empty());
        assert_eq!(ms.rp_filters["all"], 1);
        assert_eq!(ms.rp_filters["zt0"], 1);
    }

    #[test]
    fn second_session_attach_failure_preserves_first_session_state() {
        let gw = Ipv4Addr::new(10, 200, 0, 10);
        let ops = MockNetOps::default()
            .with_route(ResolvedGatewayRoute {
                gateway: gw,
                out_dev: "zt0".into(),
                src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
                via: None,
                is_local: false,
            })
            .with_rp_filter("all", 1)
            .with_rp_filter("zt0", 1);

        let mgr = Arc::new(GatewayManager::new(
            "10.240.0.0/16".parse().unwrap(),
            ops.clone(),
        ));
        let route = mgr.resolve_and_validate(gw).unwrap();

        // Session 1 succeeds.
        let g1 = mgr
            .attach_session(&route, Ipv4Addr::new(10, 240, 0, 2), "masque0")
            .unwrap();

        // Session 2 fails on add_session_rule -> must NOT flush table 2100 or drop NAT/RPF!
        ops.inner.lock().unwrap().fail_on_add_rule = true;
        assert!(
            mgr.attach_session(&route, Ipv4Addr::new(10, 240, 0, 6), "masque1")
                .is_err()
        );

        {
            let ms = ops.inner.lock().unwrap();
            assert!(ms.installed_tables.contains_key(&2100));
            assert_eq!(ms.installed_nat.len(), 1);
            assert_eq!(ms.rp_filters["all"], 2);
            assert_eq!(ms.rp_filters["zt0"], 2);
            assert_eq!(ms.installed_rules.len(), 1);
            assert_eq!(ms.installed_forwards.len(), 1);
            assert!(
                ms.installed_forwards
                    .contains(&("masque0".into(), "zt0".into()))
            );
        }
        assert_eq!(mgr.snapshot().global_refs, 1);
        assert_eq!(mgr.snapshot().gateway_tables[&gw], (2100, 1));

        // Dropping session 1 now cleans everything cleanly.
        drop(g1);
        let ms = ops.inner.lock().unwrap();
        assert!(ms.installed_tables.is_empty());
        assert!(ms.installed_nat.is_empty());
        assert_eq!(ms.rp_filters["all"], 1);
        assert_eq!(ms.rp_filters["zt0"], 1);
    }

    #[test]
    fn multi_device_gateways_isolate_device_state_and_share_global_rpf() {
        let gw_zt = Ipv4Addr::new(10, 200, 0, 10);
        let gw_wg = Ipv4Addr::new(10, 201, 0, 10);
        let ops = MockNetOps::default()
            .with_route(ResolvedGatewayRoute {
                gateway: gw_zt,
                out_dev: "zt0".into(),
                src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
                via: None,
                is_local: false,
            })
            .with_route(ResolvedGatewayRoute {
                gateway: gw_wg,
                out_dev: "wg0".into(),
                src_ip: Some(Ipv4Addr::new(10, 201, 0, 2)),
                via: None,
                is_local: false,
            })
            .with_rp_filter("all", 1)
            .with_rp_filter("zt0", 1)
            .with_rp_filter("wg0", 1);

        let mgr = Arc::new(GatewayManager::new(
            "10.240.0.0/16".parse().unwrap(),
            ops.clone(),
        ));
        let r_zt = mgr.resolve_and_validate(gw_zt).unwrap();
        let r_wg = mgr.resolve_and_validate(gw_wg).unwrap();

        let g_zt = mgr
            .attach_session(&r_zt, Ipv4Addr::new(10, 240, 0, 2), "masque0")
            .unwrap();
        let g_wg = mgr
            .attach_session(&r_wg, Ipv4Addr::new(10, 240, 0, 6), "masque1")
            .unwrap();

        // Dropping zt session restores zt0 rp_filter & NAT, while wg0 & all stay at 2!
        drop(g_zt);
        {
            let ms = ops.inner.lock().unwrap();
            assert_eq!(ms.rp_filters["zt0"], 1);
            assert_eq!(ms.rp_filters["wg0"], 2);
            assert_eq!(ms.rp_filters["all"], 2);
            assert_eq!(ms.installed_nat.len(), 1);
        }

        // Dropping wg session restores wg0 AND all rp_filter to 1, removes wg0 NAT.
        drop(g_wg);
        {
            let ms = ops.inner.lock().unwrap();
            assert_eq!(ms.rp_filters["zt0"], 1);
            assert_eq!(ms.rp_filters["wg0"], 1);
            assert_eq!(ms.rp_filters["all"], 1);
            assert!(ms.installed_nat.is_empty());
            assert!(ms.installed_tables.is_empty());
        }
    }

    #[test]
    fn parse_ip_route_and_rule_show_outputs() {
        let gw = Ipv4Addr::new(10, 200, 0, 10);
        let full_table = "\
default via 10.200.0.10 dev zt0 onlink \n\
10.200.0.10 dev zt0 scope link \n";
        assert!(parse_table_has_gateway_routes(full_table, gw, "zt0", true));
        assert!(parse_table_has_gateway_routes(full_table, gw, "zt0", false));
        // Wrong outgoing device or empty table -> false.
        assert!(!parse_table_has_gateway_routes(full_table, gw, "zt1", true));
        assert!(!parse_table_has_gateway_routes("", gw, "zt0", true));
        // Missing host link route when on_link=true -> false.
        let default_only = "default via 10.200.0.10 dev zt0 onlink\n";
        assert!(!parse_table_has_gateway_routes(
            default_only,
            gw,
            "zt0",
            true
        ));
        assert!(parse_table_has_gateway_routes(
            default_only,
            gw,
            "zt0",
            false
        ));

        let rules = "\
0:\tfrom all lookup local\n\
1010:\tfrom 10.240.0.78 lookup 2100\n\
32766:\tfrom all lookup main\n\
32767:\tfrom all lookup default\n";
        assert!(parse_rules_has_session(
            rules,
            Ipv4Addr::new(10, 240, 0, 78),
            2100
        ));
        assert!(!parse_rules_has_session(
            rules,
            Ipv4Addr::new(10, 240, 0, 78),
            2101
        ));
        assert!(!parse_rules_has_session(
            rules,
            Ipv4Addr::new(10, 240, 0, 82),
            2100
        ));
        // Also accept explicit /32 notation.
        let rules_cidr = "1010:\tfrom 10.240.0.78/32 lookup 2100\n";
        assert!(parse_rules_has_session(
            rules_cidr,
            Ipv4Addr::new(10, 240, 0, 78),
            2100
        ));
    }

    #[test]
    fn reconcile_restores_wiped_routes_rules_rp_filter_nat_and_forward() {
        let gw = Ipv4Addr::new(10, 200, 0, 10);
        let client_ip = Ipv4Addr::new(10, 240, 0, 78);
        let ops = MockNetOps::default()
            .with_route(ResolvedGatewayRoute {
                gateway: gw,
                out_dev: "zt0".into(),
                src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
                via: None,
                is_local: false,
            })
            .with_rp_filter("all", 1)
            .with_rp_filter("zt0", 1);

        let mgr = Arc::new(GatewayManager::new(
            "10.240.0.0/16".parse().unwrap(),
            ops.clone(),
        ));

        // Idle reconcile is a pure no-op.
        assert_eq!(mgr.reconcile_once(), ReconcileReport::default());

        let route = mgr.resolve_and_validate(gw).unwrap();
        let guard = mgr.attach_session(&route, client_ip, "masque0").unwrap();
        assert_eq!(guard.table_id(), 2100);

        // Healthy reconcile makes zero mutations.
        assert_eq!(mgr.reconcile_once(), ReconcileReport::default());

        // Simulate systemd-networkd + zerotier-one + firewall restart wiping
        // external kernel state mid-session.
        {
            let mut ms = ops.inner.lock().unwrap();
            ms.installed_tables.clear();
            ms.installed_rules.clear();
            ms.installed_nat.clear();
            ms.installed_forwards.clear();
            ms.rp_filters.insert("all".into(), 1);
            ms.rp_filters.insert("zt0".into(), 1);
        }

        let report = mgr.reconcile_once();
        assert_eq!(
            report,
            ReconcileReport {
                tables_restored: 1,
                rules_restored: 1,
                rp_filters_restored: 2,
                nat_rules_restored: 1,
                forward_rules_restored: 1,
                out_dev_migrated: 0,
                errors: 0,
            }
        );

        // Verify everything is back in place and the next reconcile is a no-op.
        {
            let ms = ops.inner.lock().unwrap();
            assert_eq!(ms.installed_tables[&2100], (gw, "zt0".into(), true));
            assert!(ms.installed_rules.contains(&(client_ip, 2100)));
            assert_eq!(ms.installed_nat.len(), 1);
            assert!(
                ms.installed_forwards
                    .contains(&("masque0".into(), "zt0".into()))
            );
            assert_eq!(ms.rp_filters["all"], 2);
            assert_eq!(ms.rp_filters["zt0"], 2);
        }
        assert_eq!(mgr.reconcile_once(), ReconcileReport::default());

        // Clean teardown restores everything with zero leaks.
        drop(guard);
        let ms = ops.inner.lock().unwrap();
        assert!(ms.installed_tables.is_empty());
        assert!(ms.installed_rules.is_empty());
        assert!(ms.installed_nat.is_empty());
        assert!(ms.installed_forwards.is_empty());
        assert_eq!(ms.rp_filters["all"], 1);
        assert_eq!(ms.rp_filters["zt0"], 1);
    }

    #[test]
    fn reconcile_migrates_gateway_when_out_dev_changes_and_teardown_cleans_new_dev() {
        let gw = Ipv4Addr::new(10, 200, 0, 10);
        let client_ip = Ipv4Addr::new(10, 240, 0, 78);
        let ops = MockNetOps::default()
            .with_route(ResolvedGatewayRoute {
                gateway: gw,
                out_dev: "zt0".into(),
                src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
                via: None,
                is_local: false,
            })
            .with_rp_filter("all", 1)
            .with_rp_filter("zt0", 1)
            .with_rp_filter("zt1", 1);

        let mgr = Arc::new(GatewayManager::new(
            "10.240.0.0/16".parse().unwrap(),
            ops.clone(),
        ));
        let route = mgr.resolve_and_validate(gw).unwrap();
        let guard = mgr.attach_session(&route, client_ip, "masque0").unwrap();

        // Gateway's outgoing interface changes from zt0 -> zt1.
        ops.inner.lock().unwrap().routes.insert(
            gw,
            ResolvedGatewayRoute {
                gateway: gw,
                out_dev: "zt1".into(),
                src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
                via: None,
                is_local: false,
            },
        );

        let report = mgr.reconcile_once();
        assert_eq!(report.out_dev_migrated, 1);
        assert_eq!(report.tables_restored, 1);
        assert_eq!(report.rp_filters_restored, 1);
        assert_eq!(report.nat_rules_restored, 1);
        assert_eq!(report.forward_rules_restored, 1);
        assert_eq!(report.errors, 0);

        {
            let ms = ops.inner.lock().unwrap();
            assert_eq!(ms.installed_tables[&2100], (gw, "zt1".into(), true));
            assert_eq!(ms.rp_filters["zt0"], 1, "old zt0 rp_filter restored");
            assert_eq!(ms.rp_filters["zt1"], 2, "new zt1 rp_filter lowered");
            assert!(
                !ms.installed_forwards
                    .contains(&("masque0".into(), "zt0".into()))
            );
            assert!(
                ms.installed_forwards
                    .contains(&("masque0".into(), "zt1".into()))
            );
            assert!(
                ms.installed_nat
                    .contains(&("10.240.0.0/16".parse().unwrap(), "zt1".into()))
            );
            assert!(
                !ms.installed_nat
                    .contains(&("10.240.0.0/16".parse().unwrap(), "zt0".into()))
            );
        }

        // Dropping guard must clean up zt1 (NOT stale zt0) with zero leaks.
        drop(guard);
        let ms = ops.inner.lock().unwrap();
        assert!(ms.installed_tables.is_empty());
        assert!(ms.installed_rules.is_empty());
        assert!(ms.installed_nat.is_empty());
        assert!(ms.installed_forwards.is_empty());
        assert_eq!(ms.rp_filters["all"], 1);
        assert_eq!(ms.rp_filters["zt1"], 1);
    }

    #[test]
    fn reconcile_tolerates_transient_unreachable_gateway_and_heals_on_recovery() {
        let gw = Ipv4Addr::new(10, 200, 0, 10);
        let client_ip = Ipv4Addr::new(10, 240, 0, 78);
        let ops = MockNetOps::default().with_route(ResolvedGatewayRoute {
            gateway: gw,
            out_dev: "zt0".into(),
            src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
            via: None,
            is_local: false,
        });

        let mgr = Arc::new(GatewayManager::new(
            "10.240.0.0/16".parse().unwrap(),
            ops.clone(),
        ));
        let route = mgr.resolve_and_validate(gw).unwrap();
        let guard = mgr.attach_session(&route, client_ip, "masque0").unwrap();

        // Simulate zt0 momentarily down: route disappears and table 2100 + rule wiped.
        {
            let mut ms = ops.inner.lock().unwrap();
            ms.routes.remove(&gw);
            ms.installed_tables.clear();
            ms.installed_rules.clear();
        }

        let r1 = mgr.reconcile_once();
        assert_eq!(r1.errors, 1);
        assert_eq!(r1.tables_restored, 0);
        // Session rule is still restored so as soon as table 2100 returns traffic flows.
        assert_eq!(r1.rules_restored, 1);

        // zt0 comes back up: next reconcile restores table 2100 cleanly.
        ops.inner.lock().unwrap().routes.insert(
            gw,
            ResolvedGatewayRoute {
                gateway: gw,
                out_dev: "zt0".into(),
                src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
                via: None,
                is_local: false,
            },
        );

        let r2 = mgr.reconcile_once();
        assert_eq!(r2.errors, 0);
        assert_eq!(r2.tables_restored, 1);
        assert_eq!(r2.rules_restored, 0);

        drop(guard);
    }

    #[tokio::test]
    async fn reconcile_loop_heals_and_never_resurrects_torn_down_session() {
        let gw = Ipv4Addr::new(10, 200, 0, 10);
        let client_ip = Ipv4Addr::new(10, 240, 0, 78);
        let ops = MockNetOps::default().with_route(ResolvedGatewayRoute {
            gateway: gw,
            out_dev: "zt0".into(),
            src_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
            via: None,
            is_local: false,
        });

        let mgr = Arc::new(GatewayManager::new(
            "10.240.0.0/16".parse().unwrap(),
            ops.clone(),
        ));
        let shutdown = crate::shutdown::Shutdown::new();
        let handle = mgr.spawn_reconcile_loop(Duration::from_millis(20), shutdown.clone());

        let route = mgr.resolve_and_validate(gw).unwrap();
        let guard = mgr.attach_session(&route, client_ip, "masque0").unwrap();

        // Wipe table and rule while loop is running; verify loop self-heals.
        {
            let mut ms = ops.inner.lock().unwrap();
            ms.installed_tables.clear();
            ms.installed_rules.clear();
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        {
            let ms = ops.inner.lock().unwrap();
            assert!(
                ms.installed_tables.contains_key(&2100),
                "reconcile loop must restore wiped table 2100"
            );
            assert!(
                ms.installed_rules.contains(&(client_ip, 2100)),
                "reconcile loop must restore wiped ip rule"
            );
        }

        // Tear down session while loop keeps ticking -> must NEVER resurrect state.
        drop(guard);
        tokio::time::sleep(Duration::from_millis(80)).await;
        {
            let ms = ops.inner.lock().unwrap();
            assert!(ms.installed_tables.is_empty());
            assert!(ms.installed_rules.is_empty());
            assert!(ms.installed_nat.is_empty());
            assert!(ms.installed_forwards.is_empty());
        }

        shutdown.trigger();
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("reconcile loop should exit promptly on shutdown")
            .expect("reconcile loop task should not panic");
    }
}

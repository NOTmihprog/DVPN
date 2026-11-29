//! The node's single UDP socket (PLAN §9.1), shared by tracker and peer traffic: hole punching
//! only works if peers talk to each other from the port the tracker saw. Bound to `[::]` it is
//! dual-stack (`IPV6_V6ONLY` off): IPv4 peers show up as `::ffff:a.b.c.d`, which is turned back
//! into plain IPv4 here, so the rest of the code sees one address per peer. Bound to an IPv4
//! address it is IPv4-only, to a specific IPv6 address IPv6-only. It can be rebound to a new
//! random port from the configured range when every tracker becomes unreachable.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rand::RngExt;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

/// `::ffff:a.b.c.d` -> `a.b.c.d`, so a peer has one address whatever socket saw it.
pub fn normalize(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => a,
        },
        _ => a,
    }
}

/// Which address families a socket can send to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Families {
    pub v4: bool,
    pub v6: bool,
}

impl Families {
    pub fn reaches(&self, a: &SocketAddr) -> bool {
        if a.is_ipv4() { self.v4 } else { self.v6 }
    }
}

/// Socket buffers of the UDP transport: the default ~208 KB overflows in bursts of a
/// gigabit tunnel (RcvbufErrors, then TCP retransmits inside it).
const SOCKET_BUFFER: usize = 8 << 20;

/// Sets both buffers to `SOCKET_BUFFER`. Plain SO_RCVBUF is capped by net.core.rmem_max
/// (208 KB by default), so on Linux the *FORCE variants go first (they need CAP_NET_ADMIN,
/// which a node has anyway).
pub(crate) fn big_buffers(sock: &Socket) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let force = |opt: libc::c_int| {
            let v = SOCKET_BUFFER as libc::c_int;
            // SAFETY: a valid fd and a c_int option value of the right size
            unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&v as *const libc::c_int).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                ) == 0
            }
        };
        if !force(libc::SO_RCVBUFFORCE) {
            let _ = sock.set_recv_buffer_size(SOCKET_BUFFER);
        }
        if !force(libc::SO_SNDBUFFORCE) {
            let _ = sock.set_send_buffer_size(SOCKET_BUFFER);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = sock.set_recv_buffer_size(SOCKET_BUFFER);
        let _ = sock.set_send_buffer_size(SOCKET_BUFFER);
    }
    log::debug!(
        "Transport | socket buffers: recv {:?}, send {:?}",
        sock.recv_buffer_size().ok(),
        sock.send_buffer_size().ok()
    );
}

/// Binds a UDP socket: `::` gives a dual-stack socket. Returns it with its families.
pub fn bind_udp(addr: IpAddr, port: u16) -> io::Result<(UdpSocket, Families)> {
    let sa = SocketAddr::new(addr, port);
    let sock = Socket::new(Domain::for_address(sa), Type::DGRAM, Some(Protocol::UDP))?;
    let families = match addr {
        IpAddr::V4(_) => Families { v4: true, v6: false },
        IpAddr::V6(ip) => {
            let dual = ip.is_unspecified();
            sock.set_only_v6(!dual)?;
            Families { v4: dual, v6: true }
        }
    };
    sock.set_nonblocking(true)?;
    // our own packets bypass the overlay routes (sysroute.rs); needs CAP_NET_ADMIN
    #[cfg(target_os = "linux")]
    if let Err(e) = sock.set_mark(crate::sysroute::FWMARK) {
        log::debug!("Transport | no fwmark on the socket: {e}");
    }
    big_buffers(&sock);
    sock.bind(&sa.into())?;
    Ok((UdpSocket::from_std(sock.into())?, families))
}

/// The destination as the socket needs it: IPv4 addresses are mapped into IPv6 on a dual-stack
/// socket. `None` if the socket cannot reach it.
pub fn wire_addr(families: Families, a: SocketAddr) -> Option<SocketAddr> {
    let a = normalize(a);
    match a {
        SocketAddr::V4(v4) if families.v6 && families.v4 => {
            Some(SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()))
        }
        _ if families.reaches(&a) => Some(a),
        _ => None,
    }
}

/// Keeps a socket out of the overlay: on Android `VpnService.protect(fd)`, without which the
/// node's own packets would be routed into its own tunnel (PLAN 7.1). Returns false on failure.
#[cfg(unix)]
pub type Protect = Arc<dyn Fn(std::os::fd::RawFd) -> bool + Send + Sync>;
#[cfg(not(unix))]
pub type Protect = Arc<dyn Fn(usize) -> bool + Send + Sync>;

/// Calls `protect` on `sock`; a socket that could not be protected is an error, since its
/// traffic would loop into the tunnel.
pub fn protect_socket(sock: &UdpSocket, protect: Option<&Protect>) -> io::Result<()> {
    let Some(protect) = protect else { return Ok(()) };
    #[cfg(unix)]
    let ok = {
        use std::os::fd::AsRawFd;
        protect(sock.as_raw_fd())
    };
    #[cfg(not(unix))]
    let ok = {
        use std::os::windows::io::AsRawSocket;
        protect(sock.as_raw_socket() as usize)
    };
    if ok { Ok(()) } else { Err(io::Error::other("the socket could not be protected from the VPN")) }
}

/// A raw IP framing (`raw-ip-plan.md`): IP protocol number and what goes in front of the
/// datagram. ESP: SPI and sequence number; GRE: a header of 4 zero bytes; plain: nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RawKind {
    Esp(u8),
    Gre(u8),
    Plain(u8),
}

impl std::fmt::Display for RawKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            RawKind::Esp(50) => f.write_str("esp"),
            RawKind::Gre(47) => f.write_str("gre"),
            RawKind::Esp(p) => write!(f, "esp:{p}"),
            RawKind::Gre(p) => write!(f, "gre:{p}"),
            RawKind::Plain(p) => write!(f, "raw:{p}"),
        }
    }
}

impl std::str::FromStr for RawKind {
    type Err = String;

    /// `esp`, `esp:50`, `gre`, `gre:47`, `raw:253` (a protocol number is required for `raw`).
    fn from_str(s: &str) -> Result<Self, String> {
        let (name, num) = match s.trim().split_once(':') {
            Some((n, p)) => (n, Some(p.parse::<u8>().map_err(|_| format!("{s}: bad protocol number"))?)),
            None => (s.trim(), None),
        };
        match (name.to_ascii_lowercase().as_str(), num) {
            ("esp", p) => Ok(RawKind::Esp(p.unwrap_or(50))),
            ("gre", p) => Ok(RawKind::Gre(p.unwrap_or(47))),
            ("raw", Some(p)) => Ok(RawKind::Plain(p)),
            ("raw", None) => Err(format!("{s}: raw needs a protocol number, e.g. raw:253")),
            _ => Err(format!("{s}: expected esp[:N], gre[:N] or raw:N")),
        }
    }
}

/// Where a peer is reached: a UDP address, or an IP address over a raw IP framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Udp(SocketAddr),
    Raw(RawKind, IpAddr),
}

impl Endpoint {
    pub fn ip(&self) -> IpAddr {
        match self {
            Endpoint::Udp(a) => a.ip(),
            Endpoint::Raw(_, ip) => *ip,
        }
    }

    /// As an address for the API and the like: raw ones with port 0.
    pub fn addr(&self) -> SocketAddr {
        match self {
            Endpoint::Udp(a) => *a,
            Endpoint::Raw(_, ip) => SocketAddr::new(*ip, 0),
        }
    }

    /// `udp`, or the raw kind (`esp`, `gre`, `raw:253`), as the API and the CLI show it.
    pub fn transport(&self) -> String {
        match self {
            Endpoint::Udp(_) => "udp".into(),
            Endpoint::Raw(k, _) => k.to_string(),
        }
    }

    /// Whether this is the UDP address `a` or a raw path to its host.
    pub fn reaches_host_of(&self, a: &SocketAddr) -> bool {
        match self {
            Endpoint::Udp(e) => e == a,
            Endpoint::Raw(_, ip) => *ip == a.ip(),
        }
    }
}

impl PartialEq<SocketAddr> for Endpoint {
    fn eq(&self, a: &SocketAddr) -> bool {
        *self == Endpoint::Udp(*a)
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(a: SocketAddr) -> Self {
        Endpoint::Udp(a)
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Udp(a) => write!(f, "{a}"),
            Endpoint::Raw(k, ip) => write!(f, "{k} {ip}"),
        }
    }
}

pub struct Transport {
    /// None: `[transport] kinds` without "udp", no UDP socket at all (`raw_only`).
    sock: arc_swap::ArcSwapOption<UdpSocket>,
    families: Families,
    rebound: Notify,
    bind_addr: IpAddr,
    port_range: (u16, u16),
    protect: Option<Protect>,
    /// Windows: the interfaces our packets must leave by, IPv4 and IPv6 (0: any), while the
    /// overlay takes the default route (`sysroute_win.rs`).
    #[cfg(windows)]
    pinned: std::sync::Mutex<[u32; 2]>,
    /// Raw IP sockets (ESP, GRE, raw:N), once opened for a path where UDP does not get through.
    #[cfg(target_os = "linux")]
    raw: arc_swap::ArcSwapOption<crate::rawip::RawSockets>,
    /// `[transport] kinds` without "udp": nothing goes out over UDP.
    udp_off: std::sync::atomic::AtomicBool,
}

fn random_port(range: (u16, u16)) -> u16 {
    rand::rng().random_range(range.0..=range.1)
}

impl Transport {
    /// Binds a random port of `port_range`. If a dual-stack socket is asked for but the system
    /// has no IPv6, falls back to IPv4 only.
    pub async fn new(bind_addr: IpAddr, port_range: (u16, u16)) -> io::Result<Arc<Self>> {
        Self::new_protected(bind_addr, port_range, None).await
    }

    /// Without a UDP socket: the node uses raw IP only (`[transport] kinds` without "udp"). No
    /// port is taken, nothing is sent or received over UDP.
    pub fn raw_only() -> Arc<Self> {
        Arc::new(Transport {
            sock: arc_swap::ArcSwapOption::empty(),
            families: Families { v4: true, v6: true },
            rebound: Notify::new(),
            bind_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            port_range: (0, 0),
            protect: None,
            #[cfg(windows)]
            pinned: std::sync::Mutex::new([0, 0]),
            #[cfg(target_os = "linux")]
            raw: arc_swap::ArcSwapOption::empty(),
            udp_off: std::sync::atomic::AtomicBool::new(true),
        })
    }

    /// Like `new`, with every socket (also after `change_port`) passed through `protect`.
    pub async fn new_protected(
        bind_addr: IpAddr,
        port_range: (u16, u16),
        protect: Option<Protect>,
    ) -> io::Result<Arc<Self>> {
        let mut bind_addr = bind_addr;
        let mut last_err = None;
        for attempt in 0..16 {
            match bind_udp(bind_addr, random_port(port_range)) {
                Ok((sock, families)) => {
                    protect_socket(&sock, protect.as_ref())?;
                    return Ok(Arc::new(Transport {
                        sock: arc_swap::ArcSwapOption::from_pointee(sock),
                        families,
                        rebound: Notify::new(),
                        bind_addr,
                        port_range,
                        protect,
                        #[cfg(windows)]
                        pinned: std::sync::Mutex::new([0, 0]),
                        #[cfg(target_os = "linux")]
                        raw: arc_swap::ArcSwapOption::empty(),
                        udp_off: std::sync::atomic::AtomicBool::new(false),
                    }));
                }
                Err(e) if attempt == 0 && bind_addr == IpAddr::V6(Ipv6Addr::UNSPECIFIED) => {
                    log::warn!("Transport | no dual-stack socket ({e}), using IPv4 only");
                    bind_addr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap())
    }

    /// What keeps this transport's sockets out of the VPN, for other sockets of the node.
    pub fn protector(&self) -> Option<&Protect> {
        self.protect.as_ref()
    }

    /// The raw IP sockets, if opened.
    #[cfg(target_os = "linux")]
    pub fn raw(&self) -> Option<Arc<crate::rawip::RawSockets>> {
        self.raw.load_full()
    }

    #[cfg(target_os = "linux")]
    pub fn set_raw(&self, raw: Option<Arc<crate::rawip::RawSockets>>) {
        self.raw.store(raw);
    }

    /// Whether UDP is in use (`[transport] kinds`).
    pub fn udp(&self) -> bool {
        !self.udp_off.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set_udp(&self, on: bool) {
        self.udp_off.store(!on, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn families(&self) -> Families {
        self.families
    }

    pub fn can_change_port(&self) -> bool {
        self.port_range.0 != self.port_range.1 && self.sock.load().is_some()
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self.sock.load().as_ref() {
            Some(s) => s.local_addr(),
            None => Err(io::Error::other("no UDP socket (raw IP only)")),
        }
    }

    pub async fn send_to(&self, buf: &[u8], to: impl Into<Endpoint>) {
        let addr = match to.into() {
            // port 0: a peer that is reachable over raw IP only (a tracker saw it there)
            Endpoint::Udp(a) if a.port() == 0 || !self.udp() => return,
            Endpoint::Udp(a) => a,
            Endpoint::Raw(kind, ip) => {
                #[cfg(target_os = "linux")]
                if let Some(r) = self.raw.load_full() {
                    return r.send(kind, ip, buf).await;
                }
                log::trace!("Transport | no raw IP transport for {kind} {ip}");
                return;
            }
        };
        let Some(to) = wire_addr(self.families, addr) else {
            log::trace!("Transport | {addr} not reachable from this socket");
            return;
        };
        let Some(sock) = self.sock.load_full() else { return };
        if let Err(e) = sock.send_to(buf, to).await {
            log::debug!("Transport | send to {addr} error: {e}");
        }
    }

    /// Receives from whichever socket is current, switching over when it gets rebound.
    pub async fn recv_from(&self, buf: &mut [u8]) -> (usize, SocketAddr) {
        loop {
            let Some(sock) = self.sock.load_full() else {
                // no UDP socket: nothing ever comes
                return std::future::pending().await;
            };
            tokio::select! {
                r = sock.recv_from(buf) => match r {
                    Ok((n, from)) => return (n, normalize(from)),
                    Err(e) => {
                        // e.g. ICMP port unreachable surfaced as ECONNREFUSED / WSAECONNRESET; or
                        // the runtime shutting down, every time: no spinning on it
                        log::debug!("Transport | recv error: {e}");
                        tokio::task::yield_now().await;
                    }
                },
                _ = self.rebound.notified() => {}
            }
        }
    }

    /// Windows: sends our packets out of these interfaces (IPv4, IPv6; 0: as the routes say),
    /// now and after every change of port. Linux uses the fwmark instead.
    #[cfg(windows)]
    pub fn pin(&self, interfaces: [u32; 2]) {
        let mut p = self.pinned.lock().unwrap_or_else(|e| e.into_inner());
        if *p != interfaces {
            *p = interfaces;
            if let Some(s) = self.sock.load_full() {
                self.pin_socket(&s, interfaces);
            }
            log::info!(
                "Transport | own packets out of interface IPv4 {}, IPv6 {} (0: any)",
                interfaces[0],
                interfaces[1]
            );
        }
    }

    #[cfg(windows)]
    fn pin_socket(&self, sock: &UdpSocket, [v4, v6]: [u32; 2]) {
        use std::os::windows::io::AsRawSocket;
        let raw = sock.as_raw_socket() as windows_sys::Win32::Networking::WinSock::SOCKET;
        let r = if self.families.v6 {
            crate::winnet::pin_socket(raw, v4, v6, self.families.v4)
        } else {
            crate::winnet::pin_socket_v4(raw, v4)
        };
        if let Err(e) = r {
            log::warn!("Transport | cannot pin the socket to the physical interface: {e}");
        }
    }

    pub async fn change_port(&self) {
        if self.sock.load().is_none() {
            return;
        }
        let mut failures: u32 = 0;
        loop {
            let port = random_port(self.port_range);
            match bind_udp(self.bind_addr, port)
                .and_then(|(s, f)| protect_socket(&s, self.protect.as_ref()).map(|()| (s, f)))
            {
                Ok((sock, _)) => {
                    #[cfg(windows)]
                    self.pin_socket(&sock, *self.pinned.lock().unwrap_or_else(|e| e.into_inner()));
                    self.sock.store(Some(Arc::new(sock)));
                    self.rebound.notify_waiters();
                    log::warn!("Transport | Port changed, new port {port}");
                    return;
                }
                Err(e) => {
                    // a busy port clears at the next one; a protect that keeps failing (the VPN
                    // service is gone) does not: back off instead of waking every 100 ms
                    if failures < 4 || failures.is_power_of_two() {
                        log::warn!("Transport | Change port to {port} error: {e}");
                    }
                    tokio::time::sleep(change_port_backoff(failures)).await;
                    failures = failures.saturating_add(1);
                }
            }
        }
    }
}

/// The pause after `failures` failed attempts of `change_port`: 100 ms doubling up to 30 s.
fn change_port_backoff(failures: u32) -> Duration {
    Duration::from_millis(100u64.saturating_mul(1 << failures.min(9))).min(Duration::from_secs(30))
}

/// Addresses of this host's interfaces worth telling peers about (PLAN §9.1): not loopback,
/// not link-local IPv6 (needs a scope), not the overlay interface `tun_name`.
/// IPv6 addresses not to hand out as candidates, from `/proc/net/if_inet6` (address, index,
/// prefix, scope, flags, name): deprecated ones (preferred lifetime over, about to go: a
/// temporary test address handed out made peers knock on it long after), not yet or never
/// usable ones (DAD), and temporary privacy addresses (they rotate; the stable one stays).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn unusable_v6(table: &str) -> std::collections::HashSet<Ipv6Addr> {
    const TEMPORARY: u32 = 0x01;
    const DADFAILED: u32 = 0x08;
    const DEPRECATED: u32 = 0x20;
    const TENTATIVE: u32 = 0x40;
    table
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (hex, flags) = (f.first()?, u32::from_str_radix(f.get(4)?, 16).ok()?);
            if flags & (TEMPORARY | DADFAILED | DEPRECATED | TENTATIVE) == 0 {
                return None;
            }
            Some(Ipv6Addr::from(u128::from_str_radix(hex, 16).ok()?))
        })
        .collect()
}

pub fn local_candidates(port: u16, families: Families, tun_name: Option<&str>) -> Vec<SocketAddr> {
    let Ok(ifs) = if_addrs::get_if_addrs() else { return Vec::new() };
    let mut out: Vec<SocketAddr> = ifs
        .into_iter()
        .filter(|i| !i.is_loopback() && Some(i.name.as_str()) != tun_name)
        .map(|i| SocketAddr::new(i.ip(), port))
        .filter(|a| match a.ip() {
            IpAddr::V4(ip) => !ip.is_link_local(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local(),
        })
        .filter(|a| families.reaches(a))
        .collect();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Ok(table) = std::fs::read_to_string("/proc/net/if_inet6") {
        let skip = unusable_v6(&table);
        out.retain(|a| !matches!(a.ip(), IpAddr::V6(ip) if skip.contains(&ip)));
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_port_backs_off() {
        assert_eq!(change_port_backoff(0), Duration::from_millis(100));
        assert_eq!(change_port_backoff(3), Duration::from_millis(800));
        assert_eq!(change_port_backoff(9), Duration::from_secs(30));
        assert_eq!(change_port_backoff(u32::MAX), Duration::from_secs(30));
    }

    #[tokio::test]
    async fn protect_sees_every_socket_and_a_refusal_fails() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let protect: Protect = {
            let calls = calls.clone();
            Arc::new(move |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                true
            })
        };
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let t = Transport::new_protected(lo, (0, 0), Some(protect)).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        t.change_port().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2, "the new socket after a port change too");
        assert!(t.protector().is_some());

        let refuse: Protect = Arc::new(|_| false);
        assert!(Transport::new_protected(lo, (0, 0), Some(refuse)).await.is_err());
        assert!(Transport::new(lo, (0, 0)).await.unwrap().protector().is_none());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn deprecated_and_temporary_v6_are_not_candidates() {
        let table = "\
20010db8000000000000000000000020 02 40 00 80     eth0
20010db8000000005f0f000000000006 02 80 00 20     eth0
20010db800000000aaaabbbbccccdddd 02 40 00 01     eth0
20010db8000000000000000000000021 02 40 00 c0     eth0
20010db8000000000000000000000022 02 40 00 88     eth0
fe800000000000000000000000000001 02 40 20 80     eth0
";
        let skip = unusable_v6(table);
        let ip = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        assert!(!skip.contains(&ip("2001:db8::20")), "permanent stays");
        assert!(!skip.contains(&ip("fe80::1")));
        for gone in ["2001:db8::5f0f:0:0:6", "2001:db8::aaaa:bbbb:cccc:dddd", "2001:db8::21", "2001:db8::22"] {
            assert!(skip.contains(&ip(gone)), "{gone}");
        }
        assert!(unusable_v6("garbage\n\n").is_empty());
    }

    #[test]
    fn raw_kinds_parse_and_print() {
        for (s, k) in [
            ("esp", RawKind::Esp(50)),
            ("gre", RawKind::Gre(47)),
            ("raw:253", RawKind::Plain(253)),
            ("esp:99", RawKind::Esp(99)),
        ] {
            assert_eq!(s.parse::<RawKind>().unwrap(), k);
            assert_eq!(k.to_string(), s);
        }
        assert_eq!("GRE:47".parse::<RawKind>().unwrap(), RawKind::Gre(47));
        for bad in ["raw", "esp:300", "udp", ""] {
            assert!(bad.parse::<RawKind>().is_err(), "{bad}");
        }
    }

    #[test]
    fn mapped_addresses_normalized() {
        let mapped: SocketAddr = "[::ffff:203.0.113.5]:7000".parse().unwrap();
        assert_eq!(normalize(mapped), "203.0.113.5:7000".parse().unwrap());
        let v6: SocketAddr = "[2001:db8::5]:7000".parse().unwrap();
        assert_eq!(normalize(v6), v6);
    }

    #[test]
    fn wire_addresses() {
        let dual = Families { v4: true, v6: true };
        let v4only = Families { v4: true, v6: false };
        let v6only = Families { v4: false, v6: true };
        let a4: SocketAddr = "203.0.113.5:7000".parse().unwrap();
        let a6: SocketAddr = "[2001:db8::5]:7000".parse().unwrap();
        assert_eq!(wire_addr(dual, a4), Some("[::ffff:203.0.113.5]:7000".parse().unwrap()));
        assert_eq!(wire_addr(dual, a6), Some(a6));
        assert_eq!(wire_addr(v4only, a4), Some(a4));
        assert_eq!(wire_addr(v4only, a6), None);
        assert_eq!(wire_addr(v6only, a4), None);
    }

    #[tokio::test]
    async fn dual_stack_socket_talks_both_families() {
        let Ok((server, fam)) = bind_udp("::".parse().unwrap(), 0) else { return }; // no IPv6 here
        assert_eq!(fam, Families { v4: true, v6: true });
        let port = server.local_addr().unwrap().port();
        let (c4, _) = bind_udp("127.0.0.1".parse().unwrap(), 0).unwrap();
        c4.send_to(b"four", ("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"four");
        let from = normalize(from);
        assert!(from.is_ipv4(), "{from}");
        server.send_to(b"back", wire_addr(fam, from).unwrap()).await.unwrap();
        let (n, _) = c4.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"back");
        if let Ok((c6, _)) = bind_udp("::1".parse().unwrap(), 0) {
            c6.send_to(b"six", ("::1", port)).await.unwrap();
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!((&buf[..n], from.is_ipv6()), (&b"six"[..], true));
        }
    }
}

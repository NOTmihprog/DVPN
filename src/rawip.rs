//! Raw IP transport (Linux): DVPN datagrams straight in IP packets of protocol N, bare, behind an
//! ESP-looking header or a GRE header (`raw-ip-plan.md`). For paths where UDP is filtered but
//! these protocols pass.
//!
//! No ports and no header of our own: every raw socket of a protocol gets a copy of each packet
//! of that protocol arriving at the host, and ours are told apart by the layer above (header
//! protection and session index, `link.rs`). On the wire there is nothing beyond what the
//! protocol itself needs: an ESP SPI (random per destination) and sequence number, the 4 zero
//! bytes of GRE.
//!
//! The kernel builds the IP header (no `IP_HDRINCL`). IPv4 sockets deliver packets with it,
//! IPv6 ones without.

use std::collections::HashMap;
use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;

use parking_lot::Mutex;
use rand::RngExt;
use socket2::{Domain, SockAddr, SockFilter, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use crate::transport::RawKind;

/// GRE header: no flags, version 0, protocol type 0x0000 (a GRE that says IPv4 inside and
/// carries ciphertext is dropped on some paths, `raw_ip_result.md` 3.3).
const GRE_HDR: [u8; 4] = [0; 4];
const ESP_HDR: usize = 8;

/// SPI and the next sequence number of the ESP-looking stream to one destination.
struct EspStream {
    spi: u32,
    seq: u32,
}

struct RawSock {
    kind: RawKind,
    v6: bool,
    fd: AsyncFd<Socket>,
}

/// The raw sockets of the enabled kinds, IPv4 and IPv6 each.
pub struct RawSockets {
    socks: Vec<RawSock>,
    esp: Mutex<HashMap<(u8, IpAddr), EspStream>>,
}

impl RawKind {
    pub fn proto(self) -> u8 {
        match self {
            RawKind::Esp(p) | RawKind::Gre(p) | RawKind::Plain(p) => p,
        }
    }

    /// Bytes in front of the datagram.
    pub fn overhead(self) -> usize {
        match self {
            RawKind::Esp(_) => ESP_HDR,
            RawKind::Gre(_) => GRE_HDR.len(),
            RawKind::Plain(_) => 0,
        }
    }
}

/// Only GRE packets with our all-zero header reach the socket: GRE tunnels of the host (type
/// 0x0800, 0x86dd, ...) are not copied to us. IPv4 packets come with their IP header.
fn gre_filter(v6: bool) -> Vec<SockFilter> {
    const LDX_MSH: u16 = 0xb1; // X = 4 * (P[k] & 0xf)
    const LD_IND_W: u16 = 0x40; // A = P[X + k], 32 bits
    const LD_ABS_W: u16 = 0x20; // A = P[k], 32 bits
    const JEQ_K: u16 = 0x15;
    const RET_K: u16 = 0x06;
    let mut f = Vec::new();
    if v6 {
        f.push(SockFilter::new(LD_ABS_W, 0, 0, 0));
    } else {
        f.push(SockFilter::new(LDX_MSH, 0, 0, 0));
        f.push(SockFilter::new(LD_IND_W, 0, 0, 0));
    }
    f.push(SockFilter::new(JEQ_K, 0, 1, 0));
    f.push(SockFilter::new(RET_K, 0, 0, u32::MAX));
    f.push(SockFilter::new(RET_K, 0, 0, 0));
    f
}

fn open_one(kind: RawKind, v6: bool) -> io::Result<RawSock> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    // IPv6 raw sockets never see IPv4: no IPV6_V6ONLY (they refuse it)
    let sock = Socket::new(domain, Type::RAW, Some((kind.proto() as i32).into()))?;
    sock.set_nonblocking(true)?;
    // like the UDP socket: our packets bypass the overlay routes (sysroute.rs)
    if let Err(e) = sock.set_mark(crate::sysroute::FWMARK) {
        log::debug!("Raw IP | no fwmark on the socket: {e}");
    }
    crate::transport::big_buffers(&sock);
    // DF: too large is an error here, not fragments on the path
    let (level, opt, val) = if v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_DO)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_DO)
    };
    set_int(&sock, level, opt, val);
    if let RawKind::Gre(_) = kind {
        sock.attach_filter(&gre_filter(v6))?;
    }
    // SAFETY: the socket is owned by the AsyncFd from here on, its fd stays open and the same
    let fd = unsafe { AsyncFd::register(sock) }.map_err(io::Error::from)?;
    Ok(RawSock { kind, v6, fd })
}

fn set_int(sock: &Socket, level: libc::c_int, opt: libc::c_int, v: libc::c_int) {
    use std::os::fd::AsRawFd;
    // SAFETY: a valid fd and a c_int option value of the right size
    let r = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            opt,
            (&v as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r != 0 {
        log::debug!("Raw IP | setsockopt {level}/{opt}: {}", io::Error::last_os_error());
    }
}

/// The datagram in a received packet of `kind`: past the IPv4 header and the framing.
fn strip(kind: RawKind, v6: bool, d: &[u8]) -> Option<Range<usize>> {
    let mut start = 0;
    if !v6 {
        start = (*d.first()? & 0x0f) as usize * 4;
    }
    match kind {
        RawKind::Esp(_) => start += ESP_HDR,
        RawKind::Gre(_) => {
            if d.get(start..start + GRE_HDR.len())? != GRE_HDR {
                return None;
            }
            start += GRE_HDR.len();
        }
        RawKind::Plain(_) => {}
    }
    (start < d.len()).then_some(start..d.len())
}

impl RawSockets {
    /// Opens a socket per kind for IPv4 and IPv6. Fails only if none could be opened (no
    /// CAP_NET_RAW): the first error.
    pub fn open(kinds: &[RawKind]) -> io::Result<Self> {
        let mut socks = Vec::new();
        let mut first_err = None;
        for &kind in kinds {
            for v6 in [false, true] {
                match open_one(kind, v6) {
                    Ok(s) => socks.push(s),
                    Err(e) => {
                        log::debug!("Raw IP | {kind} {}: {e}", if v6 { "IPv6" } else { "IPv4" });
                        first_err.get_or_insert(e);
                    }
                }
            }
        }
        if socks.is_empty() {
            return Err(first_err.unwrap_or_else(|| io::Error::other("no raw IP kinds")));
        }
        Ok(RawSockets { socks, esp: Mutex::new(HashMap::new()) })
    }

    /// How many sockets there are, for one receive loop each (`recv(i)`).
    pub fn len(&self) -> usize {
        self.socks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.socks.is_empty()
    }

    pub fn kinds(&self) -> Vec<RawKind> {
        let mut k: Vec<RawKind> = self.socks.iter().map(|s| s.kind).collect();
        k.dedup();
        k
    }

    fn esp_header(&self, proto: u8, ip: IpAddr) -> [u8; ESP_HDR] {
        let mut streams = self.esp.lock();
        let s = streams.entry((proto, ip)).or_insert_with(|| EspStream {
            // 0 is local only and 1-255 are reserved (RFC 4303)
            spi: rand::rng().random_range(256..=u32::MAX),
            seq: 1,
        });
        let mut h = [0u8; ESP_HDR];
        h[..4].copy_from_slice(&s.spi.to_be_bytes());
        h[4..].copy_from_slice(&s.seq.to_be_bytes());
        s.seq = s.seq.checked_add(1).unwrap_or(1);
        h
    }

    pub async fn send(&self, kind: RawKind, ip: IpAddr, buf: &[u8]) {
        let v6 = ip.is_ipv6();
        let Some(s) = self.socks.iter().find(|s| s.kind == kind && s.v6 == v6) else {
            log::trace!("Raw IP | no {kind} socket for {ip}");
            return;
        };
        let esp;
        let head: &[u8] = match kind {
            RawKind::Esp(p) => {
                esp = self.esp_header(p, ip);
                &esp
            }
            RawKind::Gre(_) => &GRE_HDR,
            RawKind::Plain(_) => &[],
        };
        let to = SockAddr::from(SocketAddr::new(ip, 0));
        let iov = [IoSlice::new(head), IoSlice::new(buf)];
        if let Err(e) = s.fd.async_io(Interest::WRITABLE, |sock| sock.send_to_vectored(&iov, &to)).await {
            log::debug!("Raw IP | send {kind} to {ip}: {e}");
        }
    }

    /// The next packet on socket `i`: the datagram's range in `buf`, its kind and source.
    pub async fn recv(&self, i: usize, buf: &mut [u8]) -> io::Result<(Range<usize>, RawKind, IpAddr)> {
        let s = &self.socks[i];
        loop {
            // SAFETY: recv_from only writes into the buffer; u8 has no invalid values
            let uninit = unsafe { &mut *(buf as *mut [u8] as *mut [MaybeUninit<u8>]) };
            let (n, from) = s.fd.async_io(Interest::READABLE, |sock| sock.recv_from(uninit)).await?;
            let Some(ip) = from.as_socket().map(|a| a.ip()) else { continue };
            if let Some(r) = strip(s.kind, s.v6, &buf[..n]) {
                return Ok((r, s.kind, ip));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_is_stripped() {
        let mut v4 = vec![0x45u8; 20];
        v4.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(strip(RawKind::Esp(50), false, &v4), Some(28..29));
        assert_eq!(strip(RawKind::Plain(253), false, &v4), Some(20..29));
        assert_eq!(strip(RawKind::Gre(47), false, &v4), None, "not our GRE header");
        let gre6 = [0, 0, 0, 0, 7];
        assert_eq!(strip(RawKind::Gre(47), true, &gre6), Some(4..5));
        assert_eq!(strip(RawKind::Esp(50), true, &[0; 8]), None, "nothing after the header");
        assert_eq!(strip(RawKind::Plain(253), false, &[]), None);
        // IHL 6: options in the IPv4 header
        let mut opt = vec![0x46u8; 24];
        opt.push(9);
        assert_eq!(strip(RawKind::Plain(253), false, &opt), Some(24..25));
    }

    /// Needs CAP_NET_RAW: `unshare -rn sh -c 'ip link set lo up && cargo test --release
    /// rawip -- --ignored'`.
    #[tokio::test]
    #[ignore]
    async fn loopback_roundtrip() {
        let kinds = [RawKind::Esp(50), RawKind::Gre(47), RawKind::Plain(253)];
        let r = RawSockets::open(&kinds).expect("CAP_NET_RAW");
        let mut buf = vec![0u8; 2048];
        for (ip, v6) in [("127.0.0.1".parse::<IpAddr>().unwrap(), false), ("::1".parse().unwrap(), true)] {
            for kind in kinds {
                let i = r.socks.iter().position(|s| s.kind == kind && s.v6 == v6).unwrap();
                let msg = format!("hello {kind} {ip}");
                r.send(kind, ip, msg.as_bytes()).await;
                let (range, k, from) = tokio::time::timeout(std::time::Duration::from_secs(2), r.recv(i, &mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!((k, from), (kind, ip));
                assert_eq!(&buf[range], msg.as_bytes());
            }
        }
        // the host's own GRE (type 0x0800) does not reach our GRE socket
        let other = RawSockets::open(&[RawKind::Plain(47)]).unwrap();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let i = r.socks.iter().position(|s| s.kind == RawKind::Gre(47) && !s.v6).unwrap();
        other.send(RawKind::Plain(47), lo, &[0, 0, 0x08, 0, 0x45, 1, 2, 3]).await;
        let short = std::time::Duration::from_millis(300);
        assert!(tokio::time::timeout(short, r.recv(i, &mut buf)).await.is_err(), "a tunnel's GRE passed the filter");
        other.send(RawKind::Plain(47), lo, &[0, 0, 0, 0, 7]).await;
        let (range, ..) = tokio::time::timeout(short, r.recv(i, &mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[range], &[7]);
        // ESP: one SPI per destination, sequence numbers from 1
        let a = r.esp_header(50, "192.0.2.1".parse().unwrap());
        let b = r.esp_header(50, "192.0.2.1".parse().unwrap());
        assert_eq!((a[..4] == b[..4], u32::from_be_bytes(b[4..].try_into().unwrap())), (true, 2));
    }
}

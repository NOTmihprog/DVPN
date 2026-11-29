//! `[transport.raw] firewall = "insert"` (Linux, nftables): lets raw IP packets of our peers
//! past the host's own firewall. An `accept` in a table of our own would not do: every base
//! chain on a hook decides for itself, so a `drop` in the user's chain still drops. So the rule
//! goes into the user's chain (`firewall_chain`), at its top, with a set of peer addresses next
//! to it in the same table:
//!
//! ```text
//! ip saddr @dvpn_raw4 meta l4proto { 50, 47, 253 } accept comment "dvpn-raw"
//! ip6 saddr @dvpn_raw6 meta l4proto { 50, 47, 253 } accept comment "dvpn-raw"
//! ```
//!
//! Peer addresses are added as raw paths are tried to them. Rules and sets are removed on exit,
//! and leftovers of a process that died are removed at start (found by the comment).

use std::collections::HashSet;
use std::net::IpAddr;
use std::process::{Command, Stdio};

use parking_lot::Mutex;

const COMMENT: &str = "dvpn-raw";
const SET4: &str = "dvpn_raw4";
const SET6: &str = "dvpn_raw6";

pub struct RawFirewall {
    /// `insert_any`: one rule for every source, no sets.
    any: bool,
    removed: std::sync::atomic::AtomicBool,
    family: String,
    table: String,
    chain: String,
    v4: bool,
    v6: bool,
    allowed: Mutex<HashSet<IpAddr>>,
}

fn nft_script(script: &str) -> Result<(), String> {
    let child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run nft: {e}"))?;
    let mut child = child;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let _ = stdin.write_all(script.as_bytes());
    }
    match child.wait_with_output() {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_owned()),
        Err(e) => Err(e.to_string()),
    }
}

/// The handles of our rules in `nft -a list chain` output.
fn our_handles(listing: &str) -> Vec<u64> {
    listing
        .lines()
        .filter(|l| l.contains(&format!("comment \"{COMMENT}\"")))
        .filter_map(|l| l.rsplit_once("# handle ")?.1.trim().parse().ok())
        .collect()
}

impl RawFirewall {
    /// Inserts the rules for `protos` into `family table chain`; `None` (with a warning) if nft
    /// refuses, the node then works as with `conntrack`.
    pub fn insert(family: &str, table: &str, chain: &str, protos: &[u8]) -> Option<Self> {
        Self::insert_with(family, table, chain, protos, false)
    }

    /// For the server: clients come from anywhere, so the rule takes every source.
    pub fn insert_any(family: &str, table: &str, chain: &str, protos: &[u8]) -> Option<Self> {
        Self::insert_with(family, table, chain, protos, true)
    }

    fn insert_with(family: &str, table: &str, chain: &str, protos: &[u8], any: bool) -> Option<Self> {
        let fw = RawFirewall {
            any,
            removed: std::sync::atomic::AtomicBool::new(false),
            family: family.into(),
            table: table.into(),
            chain: chain.into(),
            v4: family != "ip6",
            v6: family != "ip",
            allowed: Mutex::new(HashSet::new()),
        };
        fw.remove();
        let mut protos = protos.to_vec();
        protos.sort_unstable();
        protos.dedup();
        let protos: Vec<String> = protos.iter().map(|p| p.to_string()).collect();
        let protos = protos.join(", ");
        let (f, t, c) = (&fw.family, &fw.table, &fw.chain);
        let mut s = String::new();
        if any {
            s += &format!("insert rule {f} {t} {c} meta l4proto {{ {protos} }} accept comment \"{COMMENT}\"\n");
        } else if fw.v4 {
            s += &format!("add set {f} {t} {SET4} {{ type ipv4_addr; }}\n");
            s += &format!(
                "insert rule {f} {t} {c} ip saddr @{SET4} meta l4proto {{ {protos} }} accept comment \"{COMMENT}\"\n"
            );
        }
        if fw.v6 && !any {
            s += &format!("add set {f} {t} {SET6} {{ type ipv6_addr; }}\n");
            s += &format!(
                "insert rule {f} {t} {c} ip6 saddr @{SET6} meta l4proto {{ {protos} }} accept comment \"{COMMENT}\"\n"
            );
        }
        match nft_script(&s) {
            Ok(()) => {
                log::info!("Raw IP | firewall: accepting protocols {protos} of peers in {f} {t} {c}");
                Some(fw)
            }
            Err(e) => {
                log::warn!("Raw IP | firewall: cannot insert into {f} {t} {c}: {e}");
                None
            }
        }
    }

    /// Lets raw packets from `ip` in.
    pub fn allow(&self, ip: IpAddr) {
        if self.any {
            return;
        }
        let set = match ip {
            IpAddr::V4(_) if self.v4 => SET4,
            IpAddr::V6(_) if self.v6 => SET6,
            _ => return,
        };
        if !self.allowed.lock().insert(ip) {
            return;
        }
        let (f, t) = (&self.family, &self.table);
        if let Err(e) = nft_script(&format!("add element {f} {t} {set} {{ {ip} }}\n")) {
            log::warn!("Raw IP | firewall: cannot add {ip}: {e}");
            self.allowed.lock().remove(&ip);
        }
    }

    /// Removes our rules and sets (also those of an earlier process).
    pub fn remove(&self) {
        self.removed.store(true, std::sync::atomic::Ordering::Relaxed);
        let (f, t, c) = (&self.family, &self.table, &self.chain);
        let Ok(o) = Command::new("nft").args(["-a", "list", "chain", f, t, c]).stderr(Stdio::null()).output() else {
            return;
        };
        let mut s: String = our_handles(&String::from_utf8_lossy(&o.stdout))
            .iter()
            .map(|h| format!("delete rule {f} {t} {c} handle {h}\n"))
            .collect();
        if !s.is_empty() {
            let _ = nft_script(&s);
        }
        // one by one: a set that is not there must not stop the other
        for set in [SET4, SET6] {
            s = format!("delete set {f} {t} {set}\n");
            let _ = nft_script(&s);
        }
        self.allowed.lock().clear();
    }
}

impl Drop for RawFirewall {
    fn drop(&mut self) {
        if !self.removed.load(std::sync::atomic::Ordering::Relaxed) {
            self.remove();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_of_our_rules() {
        let listing = r#"table inet filter {
	chain input { # handle 1
		type filter hook input priority filter; policy drop;
		ip6 saddr @dvpn_raw6 meta l4proto { esp, gre, 253 } accept comment "dvpn-raw" # handle 12
		ip saddr @dvpn_raw4 meta l4proto { esp, gre, 253 } accept comment "dvpn-raw" # handle 11
		ct state established,related accept # handle 4
		tcp dport 22 accept comment "ssh" # handle 5
	}
}"#;
        assert_eq!(our_handles(listing), vec![12, 11]);
        assert!(our_handles("").is_empty());
    }
}

//! `runman-agent detect-ipv6`: suggest the `[network]` IPv6 settings.
//!
//! - Multiple static addresses in one /64 may be individually assigned.
//!   Never probe or claim additional addresses in that case.
//! - The uplink (interface of the IPv6 default route) holds a global /64 (or
//!   larger) and the provider really delivers the whole prefix there: verified
//!   by temporarily adding an unused address from it and checking that the
//!   internet sees that address as our source → `subnet` with NDP proxying.
//! - Otherwise, with any IPv6 default route → `snat`.
//! - No IPv6 default route → `none`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::process::Command;

use crate::config::NetworkConfig;

#[derive(Debug, PartialEq)]
pub enum Ipv6Plan {
    None,
    Snat { uplink: String },
    Subnet { prefix: String, uplink: String },
}

impl Ipv6Plan {
    /// Lines for the `[network]` table of config.toml.
    pub fn toml(&self) -> String {
        match self {
            Self::None => "ipv6_mode = \"none\"\n".into(),
            Self::Snat { .. } => "ipv6_mode = \"snat\"\n".into(),
            Self::Subnet { prefix, uplink } => {
                format!(
                    "ipv6_mode = \"subnet\"\nipv6_prefix = \"{prefix}\"\nipv6_ndp_uplink = \"{uplink}\"\n"
                )
            }
        }
    }
}

fn address(line: &str) -> Option<(Ipv6Addr, u32)> {
    let cidr = word_after(line, "inet6")?;
    let (addr, len) = cidr.split_once('/')?;
    Some((addr.parse().ok()?, len.parse().ok()?))
}

// A static alias with preferred_lft=0 is still owned by the host. It cannot be
// used as a guest address until the operator hands it off. Do not count privacy
// addresses, incomplete DAD or dynamically acquired addresses as static aliases.
fn has_static_aliases(addrs: &str, uplink: &str) -> bool {
    let mut seen = BTreeMap::new();
    for line in addrs.lines() {
        let Some((addr, _)) = address(line) else {
            continue;
        };
        if line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.split('@').next())
            != Some(uplink)
            || addr.segments()[0] & 0xe000 != 0x2000
            || line
                .split_whitespace()
                .any(|w| matches!(w, "temporary" | "dynamic" | "tentative" | "dadfailed"))
        {
            continue;
        }
        let prefix = u128::from(addr) >> 64;
        if seen.insert(prefix, addr).is_some_and(|other| other != addr) {
            return true;
        }
    }
    false
}

const ALIAS_WARNING: &str = "Multiple static IPv6 addresses share an uplink /64. Verify the provider's assignment, keep the host address and move only confirmed guest addresses off the host before configuring --ipv6-pool.";

fn warnings(net: &NetworkConfig, routes: &str, addrs: &str) -> Vec<String> {
    let mut notices = Vec::new();
    let uplink = routes.lines().find_map(|l| word_after(l, "dev"));
    if !net.ipv6_pool.is_empty() {
        let host: BTreeSet<_> = addrs.lines().filter_map(address).map(|(a, _)| a).collect();
        let conflicts = net
            .ipv6_pool
            .iter()
            .filter_map(|s| s.parse::<Ipv6Addr>().ok())
            .filter(|a| host.contains(a))
            .count();
        if conflicts > 0 {
            notices.push(format!("{conflicts} ipv6_pool address(es) still bound to the host; check persistent host network configuration before assigning guests."));
        }
    } else if let Some(dev) = uplink.as_deref()
        && has_static_aliases(addrs, dev)
    {
        notices.push(ALIAS_WARNING.to_owned());
    }
    if matches!(net.ipv6_mode.as_str(), "none" | "") && uplink.is_some() {
        notices.push("Host has an IPv6 default route but automatic guest IPv6 allocation is disabled (ipv6_mode=none).".to_owned());
    }
    notices
}

/// Read only. In particular, doctor must never run the active prefix probe.
pub async fn ipv6_warnings(net: &NetworkConfig) -> Vec<String> {
    let (routes, addrs) = tokio::join!(
        output(&["-6", "route", "show", "default"]),
        output(&["-6", "-o", "addr", "show", "scope", "global"]),
    );
    match (routes, addrs) {
        (Ok(routes), Ok(addrs)) => warnings(net, &routes, &addrs),
        _ => vec!["Unable to inspect host IPv6 routes and addresses.".to_owned()],
    }
}

pub async fn detect_ipv6() -> Result<Ipv6Plan> {
    let routes = output(&["-6", "route", "show", "default"]).await?;
    let Some(uplink) = routes.lines().find_map(|l| word_after(l, "dev")) else {
        return Ok(Ipv6Plan::None);
    };
    let addrs = output(&[
        "-6", "-o", "addr", "show", "dev", &uplink, "scope", "global",
    ])
    .await?;
    if has_static_aliases(&addrs, &uplink) {
        eprintln!("IPv6 auto selected snat. {ALIAS_WARNING}");
        return Ok(Ipv6Plan::Snat { uplink });
    }
    for line in addrs.lines() {
        let Some((addr, len)) = address(line) else {
            continue;
        };
        if len > 64
            || addr.segments()[0] & 0xe000 != 0x2000
            || line
                .split_whitespace()
                .any(|w| matches!(w, "temporary" | "deprecated" | "tentative" | "dadfailed"))
        {
            continue;
        }
        let net = u128::from(addr) & (u128::MAX << 64);
        let probe = Ipv6Addr::from(net | 0xffff_ffff);
        if probe_source(&uplink, probe).await {
            return Ok(Ipv6Plan::Subnet {
                prefix: format!("{}/64", Ipv6Addr::from(net)),
                uplink,
            });
        }
    }
    Ok(Ipv6Plan::Snat { uplink })
}

/// Does traffic sourced from `addr` (inside our prefix) get out and back?
async fn probe_source(uplink: &str, addr: Ipv6Addr) -> bool {
    let a = format!("{addr}/128");
    // preferred_lft 0 (deprecated): usable when bound explicitly, but never
    // picked as the host's default source address, so the host's own IPv6
    // keeps working while the probe runs.
    if !run(&[
        "ip",
        "-6",
        "addr",
        "add",
        &a,
        "dev",
        uplink,
        "nodad",
        "preferred_lft",
        "0",
    ])
    .await
    {
        return false;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut seen = String::new();
    for url in ["https://api64.ipify.org", "https://api-ipv6.ip.sb/ip"] {
        let out = Command::new("curl")
            .args([
                "-6",
                "-fsS",
                "--max-time",
                "8",
                "--interface",
                &addr.to_string(),
                url,
            ])
            .output()
            .await;
        if let Ok(o) = out
            && o.status.success()
        {
            seen = String::from_utf8_lossy(&o.stdout).trim().to_owned();
            break;
        }
    }
    run(&["ip", "-6", "addr", "del", &a, "dev", uplink]).await;
    seen.parse::<Ipv6Addr>().ok() == Some(addr)
}

fn word_after(line: &str, key: &str) -> Option<String> {
    let mut words = line.split_whitespace();
    while let Some(w) = words.next() {
        if w == key {
            return words.next().map(str::to_owned);
        }
    }
    None
}

async fn output(args: &[&str]) -> Result<String> {
    let mut cmd = Command::new("ip");
    cmd.args(args).kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .context("timeout inspecting host IPv6")??;
    ensure!(out.status.success(), "ip failed to inspect host IPv6");
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

async fn run(argv: &[&str]) -> bool {
    Command::new(argv[0])
        .args(&argv[1..])
        .status()
        .await
        .is_ok_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str = "default via fe80::1 dev eth0 metric 1024";
    const PRIMARY: &str = "2: eth0    inet6 2001:db8:1::1/64 scope global";
    const ALIAS: &str = "2: eth0    inet6 2001:db8:1::2/64 scope global deprecated \\ valid_lft forever preferred_lft 0sec";

    #[test]
    fn disabled_with_static_aliases_is_visible_even_when_deprecated() {
        let addrs = format!("{ALIAS}\n{PRIMARY} mngtmpaddr");
        let net = NetworkConfig::default();
        let notices = warnings(&net, ROUTES, &addrs);
        assert!(notices.iter().any(|s| s.contains("--ipv6-pool")));
        assert!(notices.iter().any(|s| s.contains("ipv6_mode=none")));
        assert!(warnings(&net, "", &addrs).is_empty());
    }

    #[test]
    fn distinct_static_addresses_must_share_uplink_and_prefix() {
        for other in [
            PRIMARY.to_owned(),
            ALIAS.replace("eth0", "eth1"),
            ALIAS.replace(":1::2", ":2::2"),
            ALIAS.replace("deprecated", "dynamic"),
            ALIAS.replace("deprecated", "temporary"),
            ALIAS.replace("deprecated", "tentative"),
            ALIAS.replace("deprecated", "dadfailed"),
        ] {
            assert!(!has_static_aliases(&format!("{PRIMARY}\n{other}"), "eth0"));
        }
        assert!(has_static_aliases(
            &format!("{PRIMARY}\n{}", ALIAS.replace("eth0", "eth0@if42")),
            "eth0"
        ));
    }

    #[test]
    fn pool_ownership_checks_all_host_interfaces_without_disclosing_addresses() {
        let net = NetworkConfig {
            ipv6_mode: "subnet".into(),
            ipv6_pool: vec!["2001:0db8:1:0:0::2".into()],
            ..Default::default()
        };
        assert!(warnings(&net, ROUTES, PRIMARY).is_empty());
        let notices = warnings(&net, ROUTES, &ALIAS.replace("eth0", "eth1"));
        assert_eq!(notices.len(), 1);
        assert!(notices[0].contains("still bound"));
        assert!(!notices[0].contains("2001:"));
    }

    #[test]
    fn toml_output() {
        let p = Ipv6Plan::Subnet {
            prefix: "2001:db8:1:2::/64".into(),
            uplink: "enp1s0".into(),
        };
        assert_eq!(
            p.toml(),
            "ipv6_mode = \"subnet\"\nipv6_prefix = \"2001:db8:1:2::/64\"\nipv6_ndp_uplink = \"enp1s0\"\n"
        );
        assert_eq!(
            word_after("default via fe80::1 dev eth0 proto ra", "dev").as_deref(),
            Some("eth0")
        );
    }
}

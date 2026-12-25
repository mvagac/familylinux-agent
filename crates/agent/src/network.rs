//! Network controller: the `inet familylinux` nftables table. Built from the policy as nft JSON and
//! applied atomically with `nft -j -f -` (the batch deletes the old table and adds the new one in a single
//! transaction). Checked every 20 s for schedules, and at once when the policy changes.
//!
//! For each child (`meta skuid` = one of the child's uids):
//! - DNS (udp/tcp 53, to any address) is redirected to the child's DNS proxy port (`dns::port`);
//! - DoT/DoQ (port 853) and the addresses of known DoH resolvers are rejected (a bypass of the proxy);
//! - internet off: everything except loopback is rejected, also connections that are already open.
//!
//! Traffic with `OWN_MARK` (the DNS proxy's upstream queries) is never touched. On a clean stop the table
//! is removed. If the agent dies, the table stays: DNS then goes to a closed port, and the child has no DNS
//! (fail closed).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use familylinux_common::clock;
use familylinux_common::policy::Policy;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tracing::{error, info, warn};

use crate::dns;
use crate::procfs;
use crate::state::{AgentState, Shutdown};

/// Packet mark of the agent's own traffic ("FL").
pub const OWN_MARK: u32 = 0x464c;
const TABLE: &str = "familylinux";
const RECHECK: Duration = Duration::from_secs(20);
const NFT: &[&str] = &["/usr/sbin/nft", "/sbin/nft"];

/// Public DoH/DoT resolvers (they also answer plain DNS, which is redirected anyway). The server will ship
/// this list later.
const DOH_V4: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "1.1.1.2",
    "1.0.0.2",
    "1.1.1.3",
    "1.0.0.3",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "9.9.9.10",
    "149.112.112.10",
    "9.9.9.11",
    "149.112.112.11",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
    "94.140.14.15",
    "94.140.15.16",
    "185.228.168.168",
    "185.228.169.168",
    "185.228.168.9",
    "185.228.169.9",
    "194.242.2.2",
];
const DOH_V6: &[&str] = &[
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2606:4700:4700::1112",
    "2606:4700:4700::1002",
    "2606:4700:4700::1113",
    "2606:4700:4700::1003",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2620:fe::fe",
    "2620:fe::9",
    "2620:119:35::35",
    "2620:119:53::53",
];

/// What the rules need to know about a child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildRules {
    pub child_id: String,
    pub uids: Vec<u32>,
    pub dns_port: u16,
    pub internet: bool,
}

pub fn child_rules(policy: &Policy) -> Vec<ChildRules> {
    let (day, time) = clock::day_and_time();
    policy
        .children
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.uids.is_empty())
        .map(|(index, c)| ChildRules {
            child_id: c.child_id.clone(),
            uids: c.uids.clone(),
            dns_port: dns::port(index),
            internet: c.internet.allowed_at(day, time),
        })
        .collect()
}

fn table() -> Value {
    json!({"table": {"family": "inet", "name": TABLE}})
}

fn rule(chain: &str, expr: Vec<Value>) -> Value {
    json!({"add": {"rule": {"family": "inet", "table": TABLE, "chain": chain, "expr": expr}}})
}

fn equals(left: Value, right: Value) -> Value {
    json!({"match": {"op": "==", "left": left, "right": right}})
}

fn meta(key: &str) -> Value {
    json!({"meta": {"key": key}})
}

fn port_of(protocol: &str) -> Value {
    json!({"payload": {"protocol": protocol, "field": "dport"}})
}

fn address_of(protocol: &str) -> Value {
    json!({"payload": {"protocol": protocol, "field": "daddr"}})
}

fn uids(child: &ChildRules) -> Value {
    equals(meta("skuid"), json!({"set": child.uids}))
}

fn reject() -> Value {
    json!({"reject": {"type": "icmpx", "expr": "admin-prohibited"}})
}

/// The whole table for these children, as one nft JSON batch.
pub fn ruleset(children: &[ChildRules]) -> Value {
    let mut commands = vec![
        // add + delete: no error when the table does not exist yet
        json!({"add": table()}),
        json!({"delete": table()}),
        json!({"add": table()}),
        json!({"add": {"set": {"family": "inet", "table": TABLE, "name": "doh4", "type": "ipv4_addr",
            "elem": DOH_V4}}}),
        json!({"add": {"set": {"family": "inet", "table": TABLE, "name": "doh6", "type": "ipv6_addr",
            "elem": DOH_V6}}}),
        json!({"add": {"chain": {"family": "inet", "table": TABLE, "name": "filter", "type": "filter",
            "hook": "output", "prio": 0, "policy": "accept"}}}),
        json!({"add": {"chain": {"family": "inet", "table": TABLE, "name": "dns", "type": "nat",
            "hook": "output", "prio": -100, "policy": "accept"}}}),
    ];
    let own = equals(meta("mark"), json!(OWN_MARK));
    commands.push(rule("filter", vec![own.clone(), json!({"accept": null})]));
    commands.push(rule("dns", vec![own, json!({"accept": null})]));

    for (index, child) in children.iter().enumerate() {
        let chain = format!("child{index}");
        commands.push(json!({"add": {"chain": {"family": "inet", "table": TABLE, "name": chain}}}));
        commands.push(rule(
            "filter",
            vec![uids(child), json!({"jump": {"target": chain}})],
        ));
        for protocol in ["udp", "tcp"] {
            commands.push(rule(
                "dns",
                vec![
                    uids(child),
                    equals(port_of(protocol), json!(53)),
                    json!({"redirect": {"port": child.dns_port}}),
                ],
            ));
        }
        // local services, and the redirected DNS: right after the redirect the packet already goes to
        // 127.0.0.1, but its output interface is still the real one (tested), so match the address too
        commands.push(rule(
            &chain,
            vec![
                equals(meta("oifname"), json!("lo")),
                json!({"accept": null}),
            ],
        ));
        commands.push(rule(
            &chain,
            vec![
                equals(
                    address_of("ip"),
                    json!({"prefix": {"addr": "127.0.0.0", "len": 8}}),
                ),
                json!({"accept": null}),
            ],
        ));
        commands.push(rule(
            &chain,
            vec![
                equals(address_of("ip6"), json!("::1")),
                json!({"accept": null}),
            ],
        ));
        for protocol in ["tcp", "udp"] {
            commands.push(rule(
                &chain,
                vec![equals(port_of(protocol), json!(853)), reject()],
            ));
        }
        commands.push(rule(
            &chain,
            vec![equals(address_of("ip"), json!("@doh4")), reject()],
        ));
        commands.push(rule(
            &chain,
            vec![equals(address_of("ip6"), json!("@doh6")), reject()],
        ));
        if !child.internet {
            commands.push(rule(&chain, vec![reject()]));
        }
    }
    json!({"nftables": commands})
}

/// Removes the table (no error when it is not there).
pub fn removal() -> Value {
    json!({"nftables": [{"add": table()}, {"delete": table()}]})
}

/// Whether the `inet familylinux` table is there (an error running nft counts as there: nothing to report).
async fn table_exists() -> bool {
    let Some(nft) = NFT.iter().find(|p| std::path::Path::new(p).exists()) else {
        return true;
    };
    let run = tokio::process::Command::new(nft)
        .args(["list", "table", "inet", TABLE])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    match tokio::time::timeout(Duration::from_secs(10), run).await {
        Ok(Ok(status)) => status.success(),
        _ => true,
    }
}

async fn apply(batch: &Value) -> anyhow::Result<()> {
    let nft = NFT
        .iter()
        .find(|p| std::path::Path::new(p).exists())
        .context("nft not found: install the nftables package")?;
    let mut child = tokio::process::Command::new(nft)
        .args(["-j", "-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("cannot run nft")?;
    let mut stdin = child.stdin.take().context("no stdin")?;
    stdin.write_all(batch.to_string().as_bytes()).await?;
    drop(stdin);
    let output = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .context("nft timed out")??;
    if !output.status.success() {
        bail!(
            "nft failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    if procfs::own_uid() != Some(0) {
        warn!("not running as root: no firewall rules (internet filtering is off)");
        shutdown.wait().await;
        return Ok(());
    }
    let mut changes = state.policy_changes.subscribe();
    let mut tick = tokio::time::interval(RECHECK);
    let mut applied: Option<Vec<ChildRules>> = None;
    loop {
        let children = state.policy().map(|p| child_rules(&p)).unwrap_or_default();
        // our table removed from outside (e.g. `nft flush ruleset`): report it, then build it again
        if applied.as_ref().is_some_and(|a| !a.is_empty()) && !table_exists().await {
            crate::tamper::report(
                &state,
                "nft_missing",
                "the firewall rules were removed; restored",
            );
            applied = None;
        }
        if applied.as_ref() != Some(&children) {
            match apply(&ruleset(&children)).await {
                Ok(()) => {
                    for c in &children {
                        info!(child = %c.child_id, internet = c.internet, dns_port = c.dns_port, "firewall rules applied");
                    }
                    applied = Some(children);
                }
                // retried at the next tick
                Err(e) => error!("{e:#}"),
            }
        }
        tokio::select! {
            _ = shutdown.wait() => break,
            changed = changes.changed() => if changed.is_err() { break },
            _ = tick.tick() => {}
        }
    }
    match apply(&removal()).await {
        Ok(()) => info!("firewall rules removed"),
        Err(e) => error!("cannot remove the firewall rules: {e:#}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child(internet: bool) -> ChildRules {
        ChildRules {
            child_id: "c1".into(),
            uids: vec![1001, 1002],
            dns_port: 5301,
            internet,
        }
    }

    #[test]
    fn internet_off_adds_a_final_reject() {
        let rules = |internet| ruleset(&[child(internet)]).to_string();
        assert!(rules(true).contains(r#""redirect":{"port":5301}"#));
        assert!(rules(true).contains(r#""set":[1001,1002]"#));
        let count = |s: String| s.matches("admin-prohibited").count();
        assert_eq!(count(rules(false)), count(rules(true)) + 1);
    }

    #[test]
    fn example_policy() {
        let policy =
            Policy::from_json(include_str!("../../../examples/policy.json")).expect("example");
        let children = child_rules(&policy);
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].uids, vec![1001]);
        assert_eq!(children[0].dns_port, 5301);
    }
}

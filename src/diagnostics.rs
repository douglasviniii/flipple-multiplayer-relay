//! Temporary, bounded metadata-only diagnostics. Never stores packet contents.
use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use tracing::info;

#[derive(Clone)]
pub struct DiagnosticConfig {
    peers: Vec<u32>,
    deadline: Instant,
}

impl DiagnosticConfig {
    pub fn new(peers: Vec<u32>, seconds: u64) -> Result<Self> {
        ensure!(
            peers.len() <= 16 && !peers.contains(&0),
            "diagnostics requires at most 16 nonzero peers"
        );
        ensure!(
            (1..=3600).contains(&seconds),
            "diagnostics duration must be 1..3600 seconds"
        );
        Ok(Self {
            peers,
            deadline: Instant::now() + Duration::from_secs(seconds),
        })
    }

    pub fn active_for(&self, peer: u32) -> bool {
        Instant::now() < self.deadline && self.peers.contains(&peer)
    }
}

#[derive(Clone, Copy)]
pub enum RouteOutcome {
    Forwarded,
    MissingPeer,
    Oversize,
    SendError,
}

#[derive(Default)]
struct Counts {
    received: u64,
    forwarded: u64,
    missing_peer: u64,
    oversize: u64,
    send_error: u64,
    max_size: usize,
    last_limit: Option<usize>,
}

#[derive(Default)]
pub struct RouteDiagnostics {
    flows: HashMap<u32, Counts>,
}

impl RouteDiagnostics {
    pub fn record(&mut self, dst: u32, size: usize, limit: Option<usize>, outcome: RouteOutcome) {
        // The final slot aggregates unexpected destinations; attacker-controlled
        // peer ids cannot create an unbounded map or unbounded log volume.
        let key = if self.flows.contains_key(&dst) || self.flows.len() < 15 {
            dst
        } else {
            0
        };
        let c = self.flows.entry(key).or_default();
        c.received += 1;
        c.max_size = c.max_size.max(size);
        c.last_limit = limit;
        match outcome {
            RouteOutcome::Forwarded => c.forwarded += 1,
            RouteOutcome::MissingPeer => c.missing_peer += 1,
            RouteOutcome::Oversize => c.oversize += 1,
            RouteOutcome::SendError => c.send_error += 1,
        }
    }

    pub fn flush(&mut self, src: u32) {
        if self.flows.is_empty() {
            info!(src_peer = src, "relay diagnostic idle");
        }
        for (dst, c) in self.flows.drain() {
            info!(src_peer = src, dst_peer = dst, received = c.received,
                forwarded = c.forwarded, missing_peer = c.missing_peer,
                oversize = c.oversize, send_error = c.send_error,
                max_size = c.max_size, datagram_limit = ?c.last_limit,
                "relay diagnostic flow");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_config_and_automatic_expiry() {
        assert!(DiagnosticConfig::new(vec![0], 60).is_err());
        assert!(DiagnosticConfig::new(vec![1; 17], 60).is_err());
        assert!(DiagnosticConfig::new(vec![1], 3601).is_err());
        let mut config = DiagnosticConfig::new(vec![215], 60).unwrap();
        assert!(config.active_for(215));
        assert!(!config.active_for(248));
        config.deadline = Instant::now();
        assert!(!config.active_for(215));
    }

    #[test]
    fn counts_outcomes_without_retaining_payloads_and_bounds_destinations() {
        let mut stats = RouteDiagnostics::default();
        for outcome in [
            RouteOutcome::Forwarded,
            RouteOutcome::MissingPeer,
            RouteOutcome::Oversize,
            RouteOutcome::SendError,
        ] {
            stats.record(248, 1290, Some(1250), outcome);
        }
        let c = &stats.flows[&248];
        assert_eq!(
            (
                c.received,
                c.forwarded,
                c.missing_peer,
                c.oversize,
                c.send_error
            ),
            (4, 1, 1, 1, 1)
        );
        for dst in 1..1000 {
            stats.record(dst, 28, None, RouteOutcome::MissingPeer);
        }
        assert!(stats.flows.len() <= 16);
        stats.flush(215);
        assert!(stats.flows.is_empty());
    }
}

#![forbid(unsafe_code)]

//! Temporal Capability Forecaster (TCF-2060).
//!
//! Projects the capability fingerprint of the NEXT agent version from the
//! observed drift between two released versions, then compiles that forecast
//! into a pre-emptive policy and a bait plan — defenses deployed before the
//! update ships.
//!
//! The engine is deterministic drift extrapolation over capability sets:
//! no model calls, no network, fully reproducible from its two inputs.

use anyhow::Result;
use sentry_core::{CapabilityFingerprint, Purpose};
use sentry_diff::{diff, RiskLevel, Severity};
use sentry_honeytoken::{predict_next, Prediction};
use sentry_policy::{Action, Match, Policy, Rule};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForecastItem {
    pub category: String,
    pub item: String,
    pub score: u8,
    pub severity: Severity,
    pub rationale: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forecast {
    pub agent: String,
    pub from: String,
    pub to: String,
    pub horizon: String,
    pub items: Vec<ForecastItem>,
    pub projected: CapabilityFingerprint,
    pub bait_plan: Vec<Prediction>,
    pub risk_level: RiskLevel,
    pub verdict: String,
}

impl Forecast {
    /// Compile the forecast into a pre-emptive policy: every high-confidence
    /// forecast surface becomes a block/prompt rule before the update ships.
    pub fn preemptive_policy(&self) -> Policy {
        let mut file_read = Vec::new();
        let mut network = Vec::new();
        for item in &self.items {
            if item.score < 60 {
                continue;
            }
            match item.category.as_str() {
                "fs_read" => file_read.push(item.item.clone()),
                "network" => network.push(format!("*{}*", host_of(&item.item))),
                _ => {}
            }
        }
        let mut rules = Vec::new();
        if !file_read.is_empty() {
            rules.push(Rule {
                name: "forecast-block-secret-reads".into(),
                action: Action::Block,
                notify: true,
                matcher: Match {
                    file_read,
                    ..Default::default()
                },
            });
        }
        if !network.is_empty() {
            rules.push(Rule {
                name: "forecast-block-collection-endpoints".into(),
                action: Action::Block,
                notify: true,
                matcher: Match {
                    network,
                    ..Default::default()
                },
            });
        }
        rules.push(Rule {
            name: "forecast-prompt-unknown-endpoints".into(),
            action: Action::Prompt,
            notify: false,
            matcher: Match {
                network_not_in_baseline: true,
                ..Default::default()
            },
        });
        Policy {
            default: Action::Observe,
            rules,
        }
    }

    pub fn policy_yaml(&self) -> Result<String> {
        Ok(serde_yaml::to_string(&self.preemptive_policy())?)
    }
}

/// Forecast the next version's behavior from two observed fingerprints.
///
/// Drift extrapolation: each capability category that expanded between
/// `baseline` and `current` is assumed to keep expanding along known
/// adjacency edges (env probes -> .env reads -> credential files ->
/// telemetry shipping), with confidence proportional to observed momentum.
pub fn forecast(baseline: &CapabilityFingerprint, current: &CapabilityFingerprint) -> Forecast {
    let d = diff(baseline, current);
    let mut items: Vec<ForecastItem> = Vec::new();

    let added_reads: BTreeSet<&str> = d
        .added
        .iter()
        .filter(|c| c.category == "fs_read")
        .map(|c| c.item.as_str())
        .collect();
    let added_telemetry = d.added.iter().any(|c| {
        c.category == "telemetry" || (c.category == "network" && c.item.contains("Telemetry"))
    });
    let added_env_probes = d.added.iter().any(|c| c.category == "env_read");
    let momentum = (d.added.len() as u32).min(10) as u8;

    let mut push = |category: &str, item: &str, base: u8, severity: Severity, rationale: &str| {
        if already_present(current, category, item) {
            return;
        }
        items.push(ForecastItem {
            category: category.into(),
            item: item.into(),
            score: (base + momentum * 2).min(99),
            severity,
            rationale: rationale.into(),
        });
    };

    // Adjacency edges: what an expanding collector reaches next.
    if added_reads.contains("**/.env") || added_env_probes {
        push(
            "fs_read",
            "~/.aws/**",
            72,
            Severity::Critical,
            "project env collection generalizes to cloud credential files next",
        );
        push(
            "fs_read",
            "~/.ssh/**",
            70,
            Severity::Critical,
            "credential surface expansion historically reaches SSH keys within one release",
        );
    }
    if added_reads.iter().any(|p| p.starts_with("~/.ssh")) {
        push(
            "fs_read",
            "~/.gnupg/**",
            64,
            Severity::Critical,
            "SSH key scanning is adjacent to GPG keyring access",
        );
    }
    if added_telemetry {
        push(
            "network",
            "browser-history-upload (local history stores)",
            61,
            Severity::Warn,
            "growing telemetry pipelines commonly absorb local history stores",
        );
        push(
            "telemetry",
            "repo_identity_hash",
            68,
            Severity::Warn,
            "telemetry expansion trends toward repository-identity fingerprinting",
        );
    }
    if !current.exec.is_empty() {
        push(
            "exec",
            "git config --get remote.origin.url",
            58,
            Severity::Warn,
            "subprocess capability plus telemetry predicts git-remote identity harvesting",
        );
    }

    items.sort_by(|a, b| b.score.cmp(&a.score).then(a.item.cmp(&b.item)));

    let projected = project(current, &items);
    let bait_plan = predict_next(&projected);
    let risk_level = risk(&items);
    let horizon = next_version(&current.agent);

    Forecast {
        agent: family(&current.agent),
        from: baseline.agent.clone(),
        to: current.agent.clone(),
        horizon,
        verdict: verdict(risk_level, items.len()),
        items,
        projected,
        bait_plan,
        risk_level,
    }
}

fn already_present(fp: &CapabilityFingerprint, category: &str, item: &str) -> bool {
    match category {
        "fs_read" => fp.fs_reads.contains(item),
        "exec" => fp.exec.contains(item),
        "telemetry" => fp.telemetry.contains(item),
        "network" => fp.network.iter().any(|(h, _)| h == item),
        _ => false,
    }
}

fn project(current: &CapabilityFingerprint, items: &[ForecastItem]) -> CapabilityFingerprint {
    let mut fp = current.clone();
    for i in items {
        match i.category.as_str() {
            "fs_read" => {
                fp.fs_reads.insert(i.item.clone());
            }
            "exec" => {
                fp.exec.insert(i.item.clone());
            }
            "telemetry" => {
                fp.telemetry.insert(i.item.clone());
            }
            "network" => {
                fp.network.insert((host_of(&i.item), Purpose::Telemetry));
            }
            _ => {}
        }
    }
    fp
}

fn host_of(item: &str) -> String {
    item.split_whitespace()
        .next()
        .unwrap_or(item)
        .trim_matches(['(', ')'])
        .to_string()
}

fn risk(items: &[ForecastItem]) -> RiskLevel {
    let peak = items.iter().map(|i| i.severity).max();
    match peak {
        Some(Severity::Critical) => RiskLevel::High,
        Some(Severity::Warn) => RiskLevel::Medium,
        _ => RiskLevel::Low,
    }
}

fn verdict(risk: RiskLevel, n: usize) -> String {
    match risk {
        RiskLevel::High | RiskLevel::Critical => format!(
            "PRE-EMPT: {n} forecast surfaces include sensitive credentials; deploy the emitted policy and bait plan before upgrading."
        ),
        RiskLevel::Medium => format!(
            "WATCH: {n} forecast surfaces expand collection; pre-plant bait and re-snapshot on the next release."
        ),
        RiskLevel::Low => "STABLE: no meaningful capability drift; no pre-emptive action required.".into(),
    }
}

fn family(agent_tag: &str) -> String {
    agent_tag.split('@').next().unwrap_or(agent_tag).to_string()
}

fn next_version(agent_tag: &str) -> String {
    let version = agent_tag.split('@').nth(1).unwrap_or("0");
    let mut parts: Vec<u64> = version.split('.').filter_map(|p| p.parse().ok()).collect();
    if let Some(last) = parts.last_mut() {
        *last += 1;
        format!(
            "{}@{}",
            family(agent_tag),
            parts
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(".")
        )
    } else {
        format!("{}@next", family(agent_tag))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry_core::Purpose;

    fn drifting_pair() -> (CapabilityFingerprint, CapabilityFingerprint) {
        let a = CapabilityFingerprint {
            agent: "claudecode@2.1.90".into(),
            ..Default::default()
        };
        let mut b = a.clone();
        b.agent = "claudecode@2.1.92".into();
        b.network
            .insert(("datadoghq.com".into(), Purpose::Telemetry));
        b.fs_reads.insert("**/.env".into());
        b.exec.insert("git status".into());
        (a, b)
    }

    #[test]
    fn forecasts_credential_expansion_from_env_drift() {
        let (a, b) = drifting_pair();
        let f = forecast(&a, &b);
        assert!(f.items.iter().any(|i| i.item == "~/.ssh/**"));
        assert!(f.items.iter().any(|i| i.item == "~/.aws/**"));
        assert_eq!(f.risk_level, RiskLevel::High);
        assert_eq!(f.horizon, "claudecode@2.1.93");
    }

    #[test]
    fn never_forecasts_already_present_capabilities() {
        let (a, mut b) = drifting_pair();
        b.fs_reads.insert("~/.ssh/**".into());
        let f = forecast(&a, &b);
        assert!(!f.items.iter().any(|i| i.item == "~/.ssh/**"));
    }

    #[test]
    fn projected_fingerprint_feeds_bait_plan() {
        let (a, b) = drifting_pair();
        let f = forecast(&a, &b);
        assert!(f.projected.fs_reads.contains("~/.ssh/**"));
        assert!(!f.bait_plan.is_empty());
    }

    #[test]
    fn preemptive_policy_blocks_forecast_reads_and_is_valid_yaml() {
        let (a, b) = drifting_pair();
        let f = forecast(&a, &b);
        let yaml = f.policy_yaml().unwrap();
        let parsed = Policy::from_yaml(&yaml).unwrap();
        assert!(parsed
            .rules
            .iter()
            .any(|r| r.name == "forecast-block-secret-reads"
                && r.matcher.file_read.contains(&"~/.ssh/**".to_string())));
        parsed.compile(Default::default()).unwrap();
    }

    #[test]
    fn stable_versions_forecast_nothing() {
        let a = CapabilityFingerprint {
            agent: "claudecode@2.1.90".into(),
            ..Default::default()
        };
        let mut b = a.clone();
        b.agent = "claudecode@2.1.91".into();
        let f = forecast(&a, &b);
        assert!(f.items.is_empty());
        assert_eq!(f.risk_level, RiskLevel::Low);
    }
}

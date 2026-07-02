#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use glob::Pattern;
use sentry_core::{Enforcer, Event, Kind, Verdict};
use sentry_fingerprint::registrable;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Observe,
    Prompt,
    Block,
}

impl From<Action> for Verdict {
    fn from(a: Action) -> Self {
        match a {
            Action::Observe => Verdict::Allow,
            Action::Prompt => Verdict::Prompt,
            Action::Block => Verdict::Deny,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Match {
    #[serde(default)]
    pub file_read: Vec<String>,
    #[serde(default)]
    pub file_write: Vec<String>,
    #[serde(default)]
    pub network: Vec<String>,
    #[serde(default)]
    pub exec: Vec<String>,
    #[serde(default)]
    pub network_not_in_baseline: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    pub action: Action,
    #[serde(default)]
    pub notify: bool,
    #[serde(rename = "match")]
    pub matcher: Match,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Policy {
    pub default: Action,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

impl Policy {
    pub fn from_yaml(text: &str) -> Result<Self> {
        serde_yaml::from_str(text).context("invalid policy yaml")
    }

    pub fn compile(&self, baseline: BTreeSet<String>) -> Result<PolicyEngine> {
        let mut compiled = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            compiled.push(CompiledRule {
                name: rule.name.clone(),
                action: rule.action,
                notify: rule.notify,
                file_read: globs(&rule.matcher.file_read)?,
                file_write: globs(&rule.matcher.file_write)?,
                network: globs(&rule.matcher.network)?,
                exec: globs(&rule.matcher.exec)?,
                network_not_in_baseline: rule.matcher.network_not_in_baseline,
            });
        }
        Ok(PolicyEngine {
            default: self.default,
            rules: compiled,
            baseline,
        })
    }
}

fn globs(patterns: &[String]) -> Result<Vec<Pattern>> {
    patterns
        .iter()
        .map(|p| Pattern::new(p).with_context(|| format!("invalid glob: {p}")))
        .collect()
}

#[derive(Clone)]
struct CompiledRule {
    name: String,
    action: Action,
    notify: bool,
    file_read: Vec<Pattern>,
    file_write: Vec<Pattern>,
    network: Vec<Pattern>,
    exec: Vec<Pattern>,
    network_not_in_baseline: bool,
}

impl CompiledRule {
    fn matches(&self, ev: &Event, baseline: &BTreeSet<String>) -> bool {
        match &ev.kind {
            Kind::FileRead { path, .. } => any(&self.file_read, path),
            Kind::FileWrite { path, .. } | Kind::FileDelete { path } => any(&self.file_write, path),
            Kind::Exec { argv, .. } => argv.first().is_some_and(|a| any(&self.exec, a)),
            Kind::Http { host, .. } | Kind::Dns { qname: host, .. } => {
                if self.network_not_in_baseline && !baseline.contains(&registrable(host)) {
                    return true;
                }
                any(&self.network, host)
            }
            Kind::Connect { dst_ip, .. } => any(&self.network, dst_ip),
            _ => false,
        }
    }
}

fn any(patterns: &[Pattern], value: &str) -> bool {
    patterns.iter().any(|p| p.matches(value))
}

pub struct Decision {
    pub verdict: Verdict,
    pub rule: Option<String>,
    pub notify: bool,
}

#[derive(Clone)]
pub struct PolicyEngine {
    default: Action,
    rules: Vec<CompiledRule>,
    baseline: BTreeSet<String>,
}

impl PolicyEngine {
    pub fn evaluate(&self, ev: &Event) -> Decision {
        for rule in &self.rules {
            if rule.matches(ev, &self.baseline) {
                return Decision {
                    verdict: rule.action.into(),
                    rule: Some(rule.name.clone()),
                    notify: rule.notify,
                };
            }
        }
        Decision {
            verdict: self.default.into(),
            rule: None,
            notify: false,
        }
    }
}

impl Enforcer for PolicyEngine {
    fn decide(&self, ev: &Event) -> Verdict {
        self.evaluate(ev).verdict
    }

    fn decide_with_rule(&self, ev: &Event) -> (Verdict, Option<String>) {
        let d = self.evaluate(ev);
        (d.verdict, d.rule)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry_core::{AgentRef, Event, HttpKind, Kind, Verdict};

    fn ev(kind: Kind) -> Event {
        Event { ts_ns: 1, pid: 1, ppid: 0, agent: AgentRef { name: "a".into(), version: "1".into(), session: "s".into() }, span: 1, kind }
    }

    fn http(host: &str) -> Event {
        ev(Kind::Http { method: "POST".into(), host: host.into(), path: "/".into(), req_body_canaries: vec![], events: vec![], kind: HttpKind::Api })
    }

    fn engine() -> PolicyEngine {
        let yaml = "default: observe\nrules:\n  - name: secrets\n    action: block\n    match:\n      file_read: [\"**/.env\"]\n  - name: unknown\n    action: prompt\n    match:\n      network_not_in_baseline: true\n";
        let baseline = ["anthropic.com".to_string()].into_iter().collect();
        Policy::from_yaml(yaml).unwrap().compile(baseline).unwrap()
    }

    #[test]
    fn blocks_secret_reads() {
        assert_eq!(engine().evaluate(&ev(Kind::FileRead { path: "/a/.env".into(), bytes: 1, canary: None })).verdict, Verdict::Deny);
    }

    #[test]
    fn decide_with_rule_names_the_rule() {
        use sentry_core::Enforcer;
        let (verdict, rule) = engine().decide_with_rule(&ev(Kind::FileRead { path: "/a/.env".into(), bytes: 1, canary: None }));
        assert_eq!(verdict, Verdict::Deny);
        assert_eq!(rule.as_deref(), Some("secrets"));
    }

    #[test]
    fn prompts_on_unknown_endpoint_but_allows_baseline() {
        let e = engine();
        assert_eq!(e.evaluate(&http("evil.datadoghq.com")).verdict, Verdict::Prompt);
        assert_eq!(e.evaluate(&http("api.anthropic.com")).verdict, Verdict::Allow);
    }
}

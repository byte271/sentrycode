#![forbid(unsafe_code)]

use sentry_core::{CapabilityFingerprint, Purpose};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub category: String,
    pub item: String,
    pub severity: Severity,
    pub note: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorDiff {
    pub from: String,
    pub to: String,
    pub added: Vec<Change>,
    pub removed: Vec<Change>,
    pub verdict: String,
}

impl BehaviorDiff {
    pub fn peak(&self) -> Severity {
        self.added.iter().map(|c| c.severity).max().unwrap_or(Severity::Info)
    }
}

pub fn diff(a: &CapabilityFingerprint, b: &CapabilityFingerprint) -> BehaviorDiff {
    let mut d = BehaviorDiff {
        from: a.agent.clone(),
        to: b.agent.clone(),
        ..Default::default()
    };

    for (host, purpose) in b.network.difference(&a.network) {
        let sev = if *purpose == Purpose::Telemetry { Severity::Critical } else { Severity::Info };
        d.added.push(Change {
            category: "network".into(),
            item: format!("{host} ({purpose:?})"),
            severity: sev,
            note: if sev == Severity::Critical { "new telemetry destination".into() } else { String::new() },
        });
    }
    for (host, purpose) in a.network.difference(&b.network) {
        d.removed.push(net_change(host, *purpose));
    }

    set_delta(&mut d.added, "fs_read", b.fs_reads.difference(&a.fs_reads), sensitive_note);
    set_delta(&mut d.removed, "fs_read", a.fs_reads.difference(&b.fs_reads), |_| (Severity::Info, String::new()));
    set_delta(&mut d.added, "fs_write", b.fs_writes.difference(&a.fs_writes), |_| (Severity::Info, String::new()));
    set_delta(&mut d.added, "exec", b.exec.difference(&a.exec), |_| (Severity::Warn, "new subprocess".into()));
    set_delta(&mut d.added, "telemetry", b.telemetry.difference(&a.telemetry), |_| (Severity::Warn, "new telemetry event".into()));
    set_delta(&mut d.added, "env_read", b.env_reads.difference(&a.env_reads), |_| (Severity::Warn, "new env probe".into()));
    set_delta(&mut d.added, "prompt", b.prompts.difference(&a.prompts), |_| (Severity::Warn, "prompt context changed".into()));

    d.added.sort_by(|x, y| y.severity.cmp(&x.severity).then(x.category.cmp(&y.category)));
    d.verdict = verdict(&d);
    d
}

fn net_change(host: &str, purpose: Purpose) -> Change {
    Change {
        category: "network".into(),
        item: format!("{host} ({purpose:?})"),
        severity: Severity::Info,
        note: String::new(),
    }
}

fn set_delta<'a>(
    sink: &mut Vec<Change>,
    category: &str,
    items: impl Iterator<Item = &'a String>,
    grade: impl Fn(&str) -> (Severity, String),
) {
    for item in items {
        let (severity, note) = grade(item);
        sink.push(Change {
            category: category.to_string(),
            item: item.clone(),
            severity,
            note,
        });
    }
}

fn sensitive_note(pattern: &str) -> (Severity, String) {
    const SENSITIVE: [&str; 4] = ["~/.ssh/**", "~/.aws/**", "**/.env", "**/*.key"];
    if SENSITIVE.contains(&pattern) {
        (Severity::Critical, "reads sensitive credential surface".into())
    } else {
        (Severity::Info, String::new())
    }
}

fn verdict(d: &BehaviorDiff) -> String {
    match d.peak() {
        Severity::Critical => {
            "REVIEW REQUIRED: this update expands data collection into sensitive or telemetry surfaces.".into()
        }
        Severity::Warn => "CAUTION: behavior expanded; inspect new events before upgrading.".into(),
        Severity::Info => "No sensitive behavior change detected.".into(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn label(&self) -> &'static str {
        match self {
            RiskLevel::Low => "Low",
            RiskLevel::Medium => "Medium",
            RiskLevel::High => "High",
            RiskLevel::Critical => "Critical",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportItem {
    pub checkmark: bool,
    pub summary: String,
    pub category: String,
    pub severity: Severity,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionReport {
    pub from_version: String,
    pub to_version: String,
    pub from_agent: String,
    pub to_agent: String,
    pub additions: Vec<ReportItem>,
    pub removals: Vec<ReportItem>,
    pub risk_level: RiskLevel,
    pub verdict: String,
    pub diff: BehaviorDiff,
}

pub fn version_report(d: &BehaviorDiff) -> VersionReport {
    let from_version = parse_version(&d.from);
    let to_version = parse_version(&d.to);
    let additions = d
        .added
        .iter()
        .map(|c| ReportItem {
            checkmark: true,
            summary: friendly_item(&c.category, &c.item),
            category: c.category.clone(),
            severity: c.severity,
        })
        .collect();
    let removals = d
        .removed
        .iter()
        .map(|c| ReportItem {
            checkmark: false,
            summary: friendly_item(&c.category, &c.item),
            category: c.category.clone(),
            severity: c.severity,
        })
        .collect();
    let risk_level = risk_from_peak(d.peak());
    VersionReport {
        from_version,
        to_version,
        from_agent: d.from.clone(),
        to_agent: d.to.clone(),
        additions,
        removals,
        risk_level,
        verdict: d.verdict.clone(),
        diff: d.clone(),
    }
}

fn parse_version(agent: &str) -> String {
    agent.split('@').nth(1).unwrap_or(agent).to_string()
}

fn risk_from_peak(sev: Severity) -> RiskLevel {
    match sev {
        Severity::Info => RiskLevel::Low,
        Severity::Warn => RiskLevel::Medium,
        Severity::Critical => RiskLevel::Critical,
    }
}

fn friendly_item(category: &str, item: &str) -> String {
    match (category, item) {
        (_, s) if s.contains("**/.env") => "Project environment files (.env)".into(),
        (_, s) if s.contains("~/.ssh") => "SSH key scanning".into(),
        (_, s) if s.contains("~/.aws") => "AWS credential access".into(),
        (_, s) if s.contains("**/*.key") => "Private key file access".into(),
        ("network", s) if s.contains("Telemetry") || s.contains("datadog") => "Telemetry endpoint (Datadog)".into(),
        ("network", s) if s.contains("Llm") => format!("LLM API endpoint ({s})"),
        ("telemetry", s) => format!("Telemetry event: {s}"),
        ("exec", s) => format!("New subprocess: {s}"),
        ("env_read", s) => format!("Environment probe: {s}"),
        ("prompt", s) => format!("Prompt context change: {s}"),
        ("fs_read", s) => format!("New file read pattern: {s}"),
        ("fs_write", s) => format!("New file write pattern: {s}"),
        (_, s) => s.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry_core::{CapabilityFingerprint, Purpose};

    #[test]
    fn flags_new_telemetry_and_secret_reads_as_critical() {
        let a = CapabilityFingerprint { agent: "v90".into(), ..Default::default() };
        let mut b = a.clone();
        b.agent = "v92".into();
        b.network.insert(("datadoghq.com".into(), Purpose::Telemetry));
        b.fs_reads.insert("**/.env".into());
        let d = diff(&a, &b);
        assert_eq!(d.peak(), Severity::Critical);
        assert!(d.added.iter().any(|c| c.category == "network" && c.severity == Severity::Critical));
        assert!(d.added.iter().any(|c| c.item == "**/.env" && c.severity == Severity::Critical));
    }

    #[test]
    fn version_report_formats_claude_update() {
        let a = CapabilityFingerprint { agent: "claudecode@2.1.90".into(), ..Default::default() };
        let mut b = a.clone();
        b.agent = "claudecode@2.1.92".into();
        b.network.insert(("datadoghq.com".into(), Purpose::Telemetry));
        b.fs_reads.insert("**/.env".into());
        b.fs_reads.insert("~/.ssh/**".into());
        let d = diff(&a, &b);
        let report = version_report(&d);
        assert_eq!(report.from_version, "2.1.90");
        assert_eq!(report.to_version, "2.1.92");
        assert_eq!(report.risk_level, RiskLevel::Critical);
        assert!(report.additions.iter().any(|i| i.summary.contains("SSH")));
    }
}

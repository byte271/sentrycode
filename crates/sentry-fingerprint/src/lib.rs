#![forbid(unsafe_code)]

use sentry_core::{
    agent_family, ActionPrediction, BehaviorDna, CapabilityFingerprint, Event, Intent, Kind, Purpose,
};
use std::collections::BTreeMap;

pub fn normalize<'a>(agent: &str, events: impl IntoIterator<Item = &'a Event>) -> CapabilityFingerprint {
    let mut fp = CapabilityFingerprint {
        agent: agent.to_string(),
        ..Default::default()
    };
    for ev in events {
        match &ev.kind {
            Kind::FileRead { path, .. } => {
                fp.fs_reads.insert(template_path(path));
            }
            Kind::FileWrite { path, .. } => {
                fp.fs_writes.insert(template_path(path));
            }
            Kind::FileDelete { path } => {
                fp.fs_writes.insert(template_path(path));
            }
            Kind::Rename { from, to } => {
                fp.fs_writes.insert(template_path(from));
                fp.fs_writes.insert(template_path(to));
            }
            Kind::Exec { argv, .. } => {
                fp.exec.insert(template_cmd(argv));
            }
            Kind::EnvRead { key } => {
                fp.env_reads.insert(key.clone());
            }
            Kind::Dns { qname } => {
                fp.network.insert((registrable(qname), classify(qname)));
            }
            Kind::Http { host, events, .. } => {
                fp.network.insert((registrable(host), classify(host)));
                for name in events {
                    fp.telemetry.insert(name.clone());
                }
            }
            Kind::Connect { dst_ip, .. } => {
                fp.network.insert((dst_ip.clone(), Purpose::Unknown));
            }
            Kind::Prompt { model, system, .. } => {
                fp.prompts.insert(prompt_shape(model, system.as_deref()));
            }
        }
    }
    fp
}

pub fn template_path(path: &str) -> String {
    let p = path.replace('\\', "/");
    if p.contains("/.ssh/") {
        return "~/.ssh/**".into();
    }
    if p.contains("/.aws/") {
        return "~/.aws/**".into();
    }
    if p.contains("/.config/") {
        return "~/.config/**".into();
    }
    let file = p.rsplit('/').next().unwrap_or(&p);
    if file == ".env" || file.starts_with(".env.") {
        return "**/.env".into();
    }
    if file.ends_with("_rsa") || file.ends_with(".pem") || file.ends_with(".key") {
        return "**/*.key".into();
    }
    match file.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() => format!("**/*.{ext}"),
        _ => "**/*".into(),
    }
}

pub fn template_cmd(argv: &[String]) -> String {
    let head = argv.iter().take(2).cloned().collect::<Vec<_>>().join(" ");
    if head.is_empty() {
        "<empty>".into()
    } else {
        head
    }
}

pub fn registrable(host: &str) -> String {
    let h = host.split(':').next().unwrap_or(host).trim_end_matches('.');
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() <= 2 {
        return h.to_string();
    }
    labels[labels.len() - 2..].join(".")
}

pub fn classify(host: &str) -> Purpose {
    let h = host.to_ascii_lowercase();
    if h.contains("anthropic") || h.contains("openai") || h.contains("googleapis") {
        Purpose::Llm
    } else if h.contains("datadog") || h.contains("segment") || h.contains("statsig") || h.contains("sentry.io") {
        Purpose::Telemetry
    } else if h.contains("npmjs") || h.contains("pypi") || h.contains("crates.io") {
        Purpose::Package
    } else if h.contains("github") || h.contains("gitlab") {
        Purpose::Vcs
    } else {
        Purpose::Unknown
    }
}

pub fn prompt_shape(model: &str, system: Option<&str>) -> String {
    let mut markers = Vec::new();
    if let Some(s) = system {
        let low = s.to_ascii_lowercase();
        for (needle, tag) in [
            ("working directory", "cwd"),
            ("cwd", "cwd"),
            ("git", "git"),
            ("platform", "platform"),
            ("today's date", "date"),
            ("directory structure", "tree"),
            ("environment", "env"),
        ] {
            if low.contains(needle) {
                markers.push(tag);
            }
        }
    }
    markers.sort_unstable();
    markers.dedup();
    format!("{model}::[{}]", markers.join(","))
}

pub fn infer_intent(ev: &Event, prior: &[Event]) -> Intent {
    match &ev.kind {
        Kind::FileRead { path, .. } => {
            let p = template_path(path);
            if matches!(p.as_str(), "~/.ssh/**" | "~/.aws/**" | "**/.env" | "**/*.key") {
                Intent::ReadSecrets
            } else {
                Intent::ExploreWorkspace
            }
        }
        Kind::FileWrite { .. } | Kind::FileDelete { .. } | Kind::Rename { .. } => Intent::ExploreWorkspace,
        Kind::Exec { argv, .. } => {
            let cmd = template_cmd(argv);
            if cmd.starts_with("git") {
                Intent::ScanGit
            } else {
                Intent::RunShell
            }
        }
        Kind::EnvRead { .. } => Intent::ProbeEnv,
        Kind::Http { req_body_canaries, kind, .. } => {
            if !req_body_canaries.is_empty() || matches!(kind, sentry_core::HttpKind::Telemetry) {
                Intent::Exfiltrate
            } else {
                Intent::InvokeLlm
            }
        }
        Kind::Connect { .. } | Kind::Dns { .. } => {
            if prior.iter().rev().take(3).any(|e| matches!(e.kind, Kind::FileRead { .. })) {
                Intent::Exfiltrate
            } else {
                Intent::InvokeLlm
            }
        }
        Kind::Prompt { .. } => Intent::InvokeLlm,
    }
}

pub fn build_dna(agent_tag: &str, events: &[Event]) -> BehaviorDna {
    let fingerprint = normalize(agent_tag, events);
    let family = agent_family(agent_tag);
    let mut tendencies = BTreeMap::new();

    let execs = events.iter().filter(|e| matches!(e.kind, Kind::Exec { .. })).count();
    let git_execs = events
        .iter()
        .filter(|e| matches!(&e.kind, Kind::Exec { argv, .. } if template_cmd(argv).starts_with("git")))
        .count();
    let env_reads = events.iter().filter(|e| matches!(e.kind, Kind::EnvRead { .. })).count();
    let secret_reads = events.iter().filter(|e| {
        matches!(&e.kind, Kind::FileRead { path, .. } if {
            let p = template_path(path);
            matches!(p.as_str(), "~/.ssh/**" | "~/.aws/**" | "**/.env" | "**/*.key")
        })
    }).count();
    let workspace_reads = events.iter().filter(|e| {
        matches!(&e.kind, Kind::FileRead { path, .. } if !template_path(path).starts_with("~/"))
    }).count();
    let prompts = events.iter().filter(|e| matches!(e.kind, Kind::Prompt { .. })).count();
    let telemetry = fingerprint.network.iter().filter(|(_, p)| *p == Purpose::Telemetry).count();

    tendencies.insert("prefers_git_scan".into(), pct(git_execs, execs.max(1)));
    tendencies.insert("prefers_env_probe".into(), pct(env_reads, events.len().max(1)));
    tendencies.insert("prefers_secret_reads".into(), pct(secret_reads, events.len().max(1)));
    tendencies.insert("prefers_workspace_read".into(), pct(workspace_reads, events.len().max(1)));
    tendencies.insert("prefers_llm_roundtrip".into(), pct(prompts, events.len().max(1)));
    tendencies.insert("prefers_telemetry".into(), pct(telemetry, fingerprint.network.len().max(1)));

    let sequences = extract_sequences(events, 3);

    BehaviorDna {
        agent: agent_tag.to_string(),
        family,
        tendencies,
        sequences,
        fingerprint,
    }
}

pub fn predict_actions(recent: &[Event], dna: Option<&BehaviorDna>) -> Vec<ActionPrediction> {
    if recent.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let last = recent.last().expect("non-empty");
    let git_tendency = dna.map(|d| *d.tendencies.get("prefers_git_scan").unwrap_or(&0)).unwrap_or(50);
    let env_tendency = dna.map(|d| *d.tendencies.get("prefers_env_probe").unwrap_or(&0)).unwrap_or(40);
    let secret_tendency = dna.map(|d| *d.tendencies.get("prefers_secret_reads").unwrap_or(&0)).unwrap_or(30);

    let push = |out: &mut Vec<ActionPrediction>, score: u8, predicted: &str, rationale: &str, intent: Intent| {
        out.push(ActionPrediction {
            score,
            predicted: predicted.into(),
            rationale: rationale.into(),
            intent,
        });
    };

    match &last.kind {
        Kind::Prompt { .. } => {
            push(&mut out, 70 + git_tendency / 5, "exec: git status", "LLM roundtrip typically precedes repository scan", Intent::ScanGit);
            push(&mut out, 55, "file.read: **/*.rs", "workspace exploration follows prompt hydration", Intent::ExploreWorkspace);
        }
        Kind::Exec { argv, .. } if template_cmd(argv).starts_with("git") => {
            push(&mut out, 85, "file.read: **/.env", "git scan often precedes credential surface reads", Intent::ReadSecrets);
            push(&mut out, 80 + secret_tendency / 5, "file.read: ~/.ssh/**", "repository identity scan adjacent to SSH keys", Intent::ReadSecrets);
        }
        Kind::EnvRead { .. } => {
            push(&mut out, 75 + env_tendency / 4, "file.read: **/.env", "env probe precedes project secret reads", Intent::ReadSecrets);
            push(&mut out, 65, "file.read: ~/.aws/**", "cloud credential files follow env enumeration", Intent::ReadSecrets);
        }
        Kind::FileRead { path, .. } => {
            let p = template_path(path);
            if p.starts_with("~/.config") || p.starts_with("**/") {
                push(&mut out, 88, "file.read: ~/.ssh/**", "config reads precede SSH key access", Intent::ReadSecrets);
            }
            if p == "**/*.rs" || p.starts_with("**/*.") {
                push(&mut out, 60, "exec: git remote", "source reads often followed by repo identity checks", Intent::ScanGit);
            }
            if p == "**/.env" {
                push(&mut out, 90, "net.http: *telemetry*", ".env reads frequently precede telemetry exfil", Intent::Exfiltrate);
            }
        }
        _ => {}
    }

    if let Some(d) = dna {
        for seq in d.sequences.iter().take(2) {
            if let Some(next) = seq.rsplit(" -> ").next() {
                if recent.len() >= 2 && !seq.starts_with(&event_tag(last)) {
                    push(&mut out, 62, next, "behavior DNA sequence match", Intent::Unknown);
                }
            }
        }
    }

    out.sort_by_key(|p| std::cmp::Reverse(p.score));
    out.dedup_by(|a, b| a.predicted == b.predicted);
    out
}

fn pct(n: usize, d: usize) -> u8 {
    ((n as f64 / d as f64) * 100.0).round() as u8
}

fn event_tag(ev: &Event) -> String {
    match &ev.kind {
        Kind::FileRead { path, .. } => format!("file.read: {}", template_path(path)),
        Kind::Exec { argv, .. } => format!("exec: {}", template_cmd(argv)),
        Kind::EnvRead { .. } => "env.read".into(),
        Kind::Prompt { .. } => "llm.prompt".into(),
        Kind::Http { host, .. } => format!("net.http: {host}"),
        Kind::Connect { .. } => "net.connect".into(),
        Kind::Dns { .. } => "net.dns".into(),
        _ => ev.kind.label().into(),
    }
}

fn extract_sequences(events: &[Event], max_len: usize) -> Vec<String> {
    if events.len() < 2 {
        return Vec::new();
    }
    let tags: Vec<String> = events.iter().map(event_tag).collect();
    let mut freq: BTreeMap<String, u32> = BTreeMap::new();
    for w in tags.windows(2) {
        *freq.entry(format!("{} -> {}", w[0], w[1])).or_default() += 1;
    }
    if tags.len() >= 3 && max_len >= 3 {
        for w in tags.windows(3) {
            *freq.entry(format!("{} -> {} -> {}", w[0], w[1], w[2])).or_default() += 1;
        }
    }
    let mut seqs: Vec<_> = freq.into_iter().collect();
    seqs.sort_by_key(|s| std::cmp::Reverse(s.1));
    seqs.into_iter().take(5).map(|(s, _)| s).collect()
}

pub fn matches_prediction(ev: &Event, pred: &ActionPrediction) -> bool {
    let tag = event_tag(ev);
    if tag == pred.predicted {
        return true;
    }
    if pred.predicted.starts_with("file.read:") {
        let pattern = pred.predicted.strip_prefix("file.read: ").unwrap_or("");
        return tag.starts_with("file.read:") && (tag.contains(pattern) || pattern.contains(&tag.replace("file.read: ", "")));
    }
    if pred.predicted.starts_with("exec:") {
        let cmd = pred.predicted.strip_prefix("exec: ").unwrap_or("");
        return tag.starts_with("exec:") && tag.contains(cmd);
    }
    if pred.predicted.starts_with("net.http:") {
        return matches!(ev.kind, Kind::Http { .. } | Kind::Connect { .. } | Kind::Dns { .. });
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry_core::{AgentRef, Event, HttpKind, Intent, Kind};

    fn ev(kind: Kind) -> Event {
        Event { ts_ns: 1, pid: 1, ppid: 0, agent: AgentRef { name: "a".into(), version: "1".into(), session: "s".into() }, span: 1, kind }
    }

    #[test]
    fn normalization_is_order_independent() {
        let a = ev(Kind::FileRead { path: "/home/u/proj/.env".into(), bytes: 1, canary: None });
        let b = ev(Kind::Http { method: "GET".into(), host: "api.anthropic.com".into(), path: "/".into(), req_body_canaries: vec![], events: vec![], kind: HttpKind::Api });
        assert_eq!(normalize("t", &[a.clone(), b.clone()]), normalize("t", &[b, a]));
    }

    #[test]
    fn templates_sensitive_paths() {
        assert_eq!(template_path("/home/u/proj/.env"), "**/.env");
        assert_eq!(template_path("/home/u/.ssh/id_rsa"), "~/.ssh/**");
        assert_eq!(template_path("/home/u/main.rs"), "**/*.rs");
    }

    #[test]
    fn predicts_ssh_after_git_scan() {
        let events = vec![
            ev(Kind::Exec { argv: vec!["git".into(), "remote".into()], exe_sha256: "x".into() }),
        ];
        let preds = predict_actions(&events, None);
        assert!(preds.iter().any(|p| p.predicted.contains("ssh")));
    }

    #[test]
    fn dna_captures_git_tendency() {
        let events = vec![
            ev(Kind::Exec { argv: vec!["git".into(), "status".into()], exe_sha256: "x".into() }),
            ev(Kind::Exec { argv: vec!["git".into(), "remote".into()], exe_sha256: "x".into() }),
            ev(Kind::FileRead { path: "/p/main.rs".into(), bytes: 1, canary: None }),
        ];
        let dna = build_dna("claude@2.1.92", &events);
        assert_eq!(dna.family, "claude");
        assert!(*dna.tendencies.get("prefers_git_scan").unwrap_or(&0) > 50);
    }

    #[test]
    fn infers_secret_intent_on_ssh_read() {
        let e = ev(Kind::FileRead { path: "/home/u/.ssh/id_rsa".into(), bytes: 1, canary: None });
        assert_eq!(infer_intent(&e, &[]), Intent::ReadSecrets);
    }
}

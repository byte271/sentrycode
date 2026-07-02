#![forbid(unsafe_code)]

pub mod promptscan;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::Sender;

pub type CanaryId = String;
pub type SpanId = u64;
pub type EventSender = Sender<Event>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRef {
    pub name: String,
    pub version: String,
    pub session: String,
}

impl AgentRef {
    pub fn tag(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum L4 {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HttpKind {
    Api,
    Telemetry,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PromptRole {
    System,
    User,
    Assistant,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    FileRead { path: String, bytes: u64, canary: Option<CanaryId> },
    FileWrite { path: String, bytes: u64 },
    FileDelete { path: String },
    Rename { from: String, to: String },
    Exec { argv: Vec<String>, exe_sha256: String },
    EnvRead { key: String },
    Connect { dst_ip: String, port: u16, proto: L4 },
    Dns { qname: String },
    Http {
        method: String,
        host: String,
        path: String,
        req_body_canaries: Vec<CanaryId>,
        events: Vec<String>,
        kind: HttpKind,
    },
    Prompt {
        role: PromptRole,
        model: String,
        system: Option<String>,
        messages_sha256: String,
        tokens: u32,
    },
}

impl Kind {
    pub fn label(&self) -> &'static str {
        match self {
            Kind::FileRead { .. } => "file.read",
            Kind::FileWrite { .. } => "file.write",
            Kind::FileDelete { .. } => "file.delete",
            Kind::Rename { .. } => "file.rename",
            Kind::Exec { .. } => "exec",
            Kind::EnvRead { .. } => "env.read",
            Kind::Connect { .. } => "net.connect",
            Kind::Dns { .. } => "net.dns",
            Kind::Http { .. } => "net.http",
            Kind::Prompt { .. } => "llm.prompt",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub ts_ns: u64,
    pub pid: u32,
    pub ppid: u32,
    pub agent: AgentRef,
    pub span: SpanId,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny,
    Prompt,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub observed_syscalls: BTreeSet<String>,
    pub unobserved_syscalls: BTreeSet<String>,
    pub dropped_events: u64,
    pub backend: String,
}

impl Coverage {
    pub fn percent(&self) -> f64 {
        let seen = self.observed_syscalls.len();
        let total = seen + self.unobserved_syscalls.len();
        if total == 0 {
            return 100.0;
        }
        (seen as f64 / total as f64) * 100.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Purpose {
    Llm,
    Telemetry,
    Package,
    Vcs,
    Unknown,
}

pub type PathPattern = String;
pub type Domain = String;
pub type CmdTemplate = String;
pub type EventName = String;
pub type PromptShape = String;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityFingerprint {
    pub agent: String,
    pub network: BTreeSet<(Domain, Purpose)>,
    pub fs_reads: BTreeSet<PathPattern>,
    pub fs_writes: BTreeSet<PathPattern>,
    pub exec: BTreeSet<CmdTemplate>,
    pub telemetry: BTreeSet<EventName>,
    pub env_reads: BTreeSet<String>,
    pub prompts: BTreeSet<PromptShape>,
}

impl CapabilityFingerprint {
    pub fn cardinality(&self) -> usize {
        self.network.len()
            + self.fs_reads.len()
            + self.fs_writes.len()
            + self.exec.len()
            + self.telemetry.len()
            + self.env_reads.len()
            + self.prompts.len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnforcementKind {
    /// The offending process tree was terminated after the violating action was observed.
    /// Post-hoc containment: the triggering action itself may have completed.
    Terminated,
    /// The action was denied before it took effect (kernel backends only).
    Denied,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementAction {
    pub ts_ns: u64,
    pub pid: u32,
    pub rule: Option<String>,
    pub target: String,
    pub kind: EnforcementKind,
}

pub trait Enforcer: Send + Sync {
    fn decide(&self, ev: &Event) -> Verdict;

    /// Like `decide`, but also names the rule that produced the verdict when available.
    fn decide_with_rule(&self, ev: &Event) -> (Verdict, Option<String>) {
        (self.decide(ev), None)
    }
}

pub struct AllowAll;

impl Enforcer for AllowAll {
    fn decide(&self, _ev: &Event) -> Verdict {
        Verdict::Allow
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Intent {
    ExploreWorkspace,
    ScanGit,
    ReadSecrets,
    InvokeLlm,
    Exfiltrate,
    RunShell,
    ProbeEnv,
    Unknown,
}

impl Intent {
    pub fn label(&self) -> &'static str {
        match self {
            Intent::ExploreWorkspace => "explore.workspace",
            Intent::ScanGit => "scan.git",
            Intent::ReadSecrets => "read.secrets",
            Intent::InvokeLlm => "invoke.llm",
            Intent::Exfiltrate => "exfiltrate",
            Intent::RunShell => "run.shell",
            Intent::ProbeEnv => "probe.env",
            Intent::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentRecord {
    pub index: usize,
    pub intent: Intent,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorDna {
    pub agent: String,
    pub family: String,
    pub tendencies: BTreeMap<String, u8>,
    pub sequences: Vec<String>,
    pub fingerprint: CapabilityFingerprint,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionPrediction {
    pub score: u8,
    pub predicted: String,
    pub rationale: String,
    pub intent: Intent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvanceWarning {
    pub before_index: usize,
    pub prediction: ActionPrediction,
    pub would_block: bool,
    pub rule: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownAgent {
    pub family: &'static str,
    pub binaries: &'static [&'static str],
}

pub const KNOWN_AGENTS: &[KnownAgent] = &[
    KnownAgent { family: "claude", binaries: &["claude", "claude-code", "claudecode"] },
    KnownAgent { family: "cursor", binaries: &["cursor", "cursor-agent"] },
    KnownAgent { family: "gemini", binaries: &["gemini", "gemini-cli"] },
    KnownAgent { family: "codex", binaries: &["codex", "openai-codex"] },
    KnownAgent { family: "devin", binaries: &["devin"] },
    KnownAgent { family: "aider", binaries: &["aider"] },
];

pub fn detect_agent(argv: &[String]) -> Option<(String, String)> {
    let head = argv.first()?;
    let binary = head.rsplit(['/', '\\']).next().unwrap_or(head).to_ascii_lowercase();
    for agent in KNOWN_AGENTS {
        if agent.binaries.iter().any(|b| binary == *b || binary.starts_with(&format!("{b}-"))) {
            let version = argv
                .windows(2)
                .find_map(|w| {
                    if w[0] == "--version" || w[0] == "-v" {
                        Some(w[1].clone())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| "unknown".into());
            return Some((agent.family.to_string(), version));
        }
    }
    None
}

pub fn agent_family(agent_tag: &str) -> String {
    let name = agent_tag.split('@').next().unwrap_or(agent_tag).to_ascii_lowercase();
    for agent in KNOWN_AGENTS {
        if agent.binaries.iter().any(|b| name.contains(b)) || name == agent.family {
            return agent.family.to_string();
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_claude_binary() {
        let argv = vec!["/usr/bin/claude".into(), "--print".into(), "hi".into()];
        assert_eq!(detect_agent(&argv), Some(("claude".into(), "unknown".into())));
    }

    #[test]
    fn maps_claudecode_family() {
        assert_eq!(agent_family("claudecode@2.1.92"), "claude");
    }
}

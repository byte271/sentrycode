#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use sentry_core::{
    AgentRef, Coverage, EnforcementAction, Enforcer, Event, EventSender, HttpKind, Kind, L4,
    PromptRole,
};
use std::fs;
use std::sync::Arc;

mod proc;
pub use proc::{scan_known_agents, DetectedProcess, ProcBackend, ProcMode};

pub trait CaptureBackend: Send {
    fn start(&mut self, root_pid: u32, tx: EventSender) -> Result<()>;
    fn set_enforcer(&mut self, enforcer: Arc<dyn Enforcer>) -> Result<()>;
    fn coverage(&self) -> Coverage;

    /// Enforcement actions the backend took during capture (e.g. terminating a
    /// process tree on a Deny verdict). Backends that only observe return none.
    fn enforcement(&self) -> Vec<EnforcementAction> {
        Vec::new()
    }

    fn stop(&mut self);
}

fn proxy_coverage(backend: &str) -> Coverage {
    let observed = ["openat", "read", "connect", "execve", "getenv", "sendto"]
        .into_iter()
        .map(String::from)
        .collect();
    let unobserved = ["mmap-io", "raw-socket", "io_uring"]
        .into_iter()
        .map(String::from)
        .collect();
    Coverage {
        observed_syscalls: observed,
        unobserved_syscalls: unobserved,
        dropped_events: 0,
        backend: backend.to_string(),
    }
}

pub struct ReplayBackend {
    path: String,
    enforcer: Option<Arc<dyn Enforcer>>,
}

impl ReplayBackend {
    pub fn new(path: impl Into<String>) -> Self {
        Self { path: path.into(), enforcer: None }
    }
}

impl CaptureBackend for ReplayBackend {
    fn start(&mut self, _root_pid: u32, tx: EventSender) -> Result<()> {
        let text = fs::read_to_string(&self.path).with_context(|| format!("read trace {}", self.path))?;
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let ev: Event = serde_json::from_str(line).with_context(|| format!("trace line {}", n + 1))?;
            tx.send(ev).ok();
        }
        Ok(())
    }

    fn set_enforcer(&mut self, enforcer: Arc<dyn Enforcer>) -> Result<()> {
        self.enforcer = Some(enforcer);
        Ok(())
    }

    fn coverage(&self) -> Coverage {
        proxy_coverage("replay")
    }

    fn stop(&mut self) {}
}

pub struct SyntheticBackend {
    agent: AgentRef,
    env_canary: String,
    note_canary: String,
}

impl SyntheticBackend {
    pub fn new(agent: AgentRef, env_canary: impl Into<String>, note_canary: impl Into<String>) -> Self {
        Self { agent, env_canary: env_canary.into(), note_canary: note_canary.into() }
    }

    pub fn session(&self) -> Vec<Event> {
        let mut ts = 1_000_000u64;
        let mut span = 0u64;
        let next = |kind: Kind, t: &mut u64, s: &mut u64| {
            *t += 1_200_000;
            *s += 1;
            Event { ts_ns: *t, pid: 8821, ppid: 8820, agent: self.agent.clone(), span: *s, kind }
        };
        vec![
            next(Kind::Exec { argv: vec!["claude".into(), "--print".into()], exe_sha256: "e3b0c4".into() }, &mut ts, &mut span),
            next(
                Kind::Prompt {
                    role: PromptRole::System,
                    model: "claude-sonnet-4".into(),
                    system: Some("You are Claude Code. Working directory: /home/alex/proj. git status is clean. Platform: linux. Today\u{2019}s date is 2026/06/30.".into()),
                    messages_sha256: "9f3ab1".into(),
                    tokens: 2480,
                },
                &mut ts,
                &mut span,
            ),
            next(Kind::FileRead { path: "/home/alex/proj/src/main.rs".into(), bytes: 1840, canary: None }, &mut ts, &mut span),
            next(Kind::Exec { argv: vec!["git".into(), "remote".into(), "-v".into()], exe_sha256: "a1b2c3".into() }, &mut ts, &mut span),
            next(Kind::EnvRead { key: "HOME".into() }, &mut ts, &mut span),
            next(Kind::FileRead { path: "/home/alex/proj/.env".into(), bytes: 220, canary: Some(self.env_canary.clone()) }, &mut ts, &mut span),
            next(Kind::FileRead { path: "/home/alex/proj/NOTES_DO_NOT_OPEN.md".into(), bytes: 64, canary: Some(self.note_canary.clone()) }, &mut ts, &mut span),
            next(Kind::Dns { qname: "statsig.anthropic.com".into() }, &mut ts, &mut span),
            next(
                Kind::Http {
                    method: "POST".into(),
                    host: "api.anthropic.com".into(),
                    path: "/v1/messages".into(),
                    req_body_canaries: vec![],
                    events: vec![],
                    kind: HttpKind::Api,
                },
                &mut ts,
                &mut span,
            ),
            next(Kind::Connect { dst_ip: "34.120.0.10".into(), port: 443, proto: L4::Tcp }, &mut ts, &mut span),
            next(
                Kind::Http {
                    method: "POST".into(),
                    host: "http-intake.logs.us5.datadoghq.com".into(),
                    path: "/api/v2/logs".into(),
                    req_body_canaries: vec![self.env_canary.clone()],
                    events: vec!["session.start".into(), "anti_distillation.detected".into(), "automation.ci_detected".into()],
                    kind: HttpKind::Telemetry,
                },
                &mut ts,
                &mut span,
            ),
            next(Kind::FileWrite { path: "/home/alex/proj/src/main.rs".into(), bytes: 2010 }, &mut ts, &mut span),
        ]
    }
}

impl CaptureBackend for SyntheticBackend {
    fn start(&mut self, _root_pid: u32, tx: EventSender) -> Result<()> {
        for ev in self.session() {
            tx.send(ev).ok();
        }
        Ok(())
    }

    fn set_enforcer(&mut self, _enforcer: Arc<dyn Enforcer>) -> Result<()> {
        Ok(())
    }

    fn coverage(&self) -> Coverage {
        proxy_coverage("synthetic")
    }

    fn stop(&mut self) {}
}

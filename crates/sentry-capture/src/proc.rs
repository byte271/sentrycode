// Everything below the trait impls is procfs machinery; on non-Linux targets
// only the honest "unsupported" impl is compiled, so silence the fallout.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use crate::CaptureBackend;
use anyhow::Result;
use sentry_core::{detect_agent, AgentRef, Coverage, EnforcementAction, Enforcer, EventSender};
#[cfg(target_os = "linux")]
use sentry_core::{EnforcementKind, Event, Kind, Verdict, L4};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub enum ProcMode {
    Spawn { argv: Vec<String> },
    Attach { root_pid: u32, agent: AgentRef },
}

pub struct ProcBackend {
    mode: ProcMode,
    poll: Duration,
    dropped: u64,
    enforcer: Option<Arc<dyn Enforcer>>,
    enforced: Vec<EnforcementAction>,
}

impl ProcBackend {
    pub fn new(argv: Vec<String>) -> Self {
        Self {
            mode: ProcMode::Spawn { argv },
            poll: Duration::from_millis(20),
            dropped: 0,
            enforcer: None,
            enforced: Vec::new(),
        }
    }

    pub fn attach(root_pid: u32, agent: AgentRef) -> Self {
        Self {
            mode: ProcMode::Attach { root_pid, agent },
            poll: Duration::from_millis(20),
            dropped: 0,
            enforcer: None,
            enforced: Vec::new(),
        }
    }

    #[cfg(target_os = "linux")]
    fn agent_for_spawn(&self, pid: u32) -> AgentRef {
        if let ProcMode::Spawn { argv } = &self.mode {
            if let Some((name, version)) = detect_agent(argv) {
                return AgentRef { name, version, session: pid.to_string() };
            }
            let name = argv
                .first()
                .map(|c| c.rsplit(['/', '\\']).next().unwrap_or(c).to_string())
                .unwrap_or_else(|| "process".into());
            return AgentRef { name, version: "unknown".into(), session: pid.to_string() };
        }
        AgentRef { name: "process".into(), version: "unknown".into(), session: pid.to_string() }
    }
}

#[cfg(target_os = "linux")]
impl CaptureBackend for ProcBackend {
    fn start(&mut self, _root_pid: u32, tx: EventSender) -> Result<()> {
        use std::process::{Child, Command};

        let (mut child, root, agent): (Option<Child>, u32, AgentRef) = match &self.mode {
            ProcMode::Spawn { argv } => {
                let (head, tail) = argv.split_first().ok_or_else(|| anyhow::anyhow!("empty command"))?;
                let child = Command::new(head).args(tail).spawn()?;
                let root = child.id();
                (Some(child), root, self.agent_for_spawn(root))
            }
            ProcMode::Attach { root_pid, agent } => (None, *root_pid, agent.clone()),
        };

        let mut span = 0u64;
        let mut make = |kind: Kind, pid: u32| {
            span += 1;
            Event {
                ts_ns: now_ns(),
                pid,
                ppid: root,
                agent: agent.clone(),
                span,
                kind,
            }
        };

        if let ProcMode::Spawn { argv } = &self.mode {
            let ev = make(
                Kind::Exec {
                    argv: argv.clone(),
                    exe_sha256: String::new(),
                },
                root,
            );
            tx.send(ev).ok();
        }

        let mut seen_files: HashSet<String> = HashSet::new();
        let mut seen_conns: HashSet<(String, u16)> = HashSet::new();
        'poll: loop {
            let tree = proc_tree(root);
            if tree.is_empty() {
                break;
            }
            let sockets = socket_map();
            for &pid in &tree {
                for (path, bytes) in file_reads(pid) {
                    if seen_files.insert(path.clone()) {
                        let ev = make(Kind::FileRead { path, bytes, canary: None }, pid);
                        let violation = self.check(&ev);
                        if tx.send(ev).is_err() {
                            self.dropped += 1;
                        }
                        if violation {
                            self.contain(&tree, &mut child);
                            break 'poll;
                        }
                    }
                }
                for inode in socket_inodes(pid) {
                    if let Some((ip, port)) = sockets.get(&inode) {
                        if ip != "0.0.0.0" && seen_conns.insert((ip.clone(), *port)) {
                            let ev = make(
                                Kind::Connect {
                                    dst_ip: ip.clone(),
                                    port: *port,
                                    proto: L4::Tcp,
                                },
                                pid,
                            );
                            let violation = self.check(&ev);
                            if tx.send(ev).is_err() {
                                self.dropped += 1;
                            }
                            if violation {
                                self.contain(&tree, &mut child);
                                break 'poll;
                            }
                        }
                    }
                }
            }
            if let Some(ref mut c) = child {
                if c.try_wait()?.is_some() {
                    break;
                }
            } else if !tree.contains(&root) {
                break;
            }
            std::thread::sleep(self.poll);
        }
        if let Some(ref mut c) = child {
            c.wait()?;
        }
        Ok(())
    }

    fn set_enforcer(&mut self, enforcer: Arc<dyn Enforcer>) -> Result<()> {
        self.enforcer = Some(enforcer);
        Ok(())
    }

    fn coverage(&self) -> Coverage {
        Coverage {
            observed_syscalls: ["execve", "openat(via /proc/fd)", "mmap(via /proc/maps)", "connect(via /proc/net)"]
                .into_iter()
                .map(String::from)
                .collect(),
            unobserved_syscalls: ["short-lived-open", "getenv", "unlink", "udp"]
                .into_iter()
                .map(String::from)
                .collect(),
            dropped_events: self.dropped,
            backend: match &self.mode {
                ProcMode::Spawn { .. } => "proc",
                ProcMode::Attach { .. } => "proc-attach",
            }
            .into(),
        }
    }

    fn enforcement(&self) -> Vec<EnforcementAction> {
        self.enforced.clone()
    }

    fn stop(&mut self) {}
}

#[cfg(target_os = "linux")]
impl ProcBackend {
    /// Evaluate an event against the attached enforcer. Returns true when the
    /// verdict is Deny and the process tree must be contained.
    fn check(&mut self, ev: &Event) -> bool {
        let Some(enforcer) = &self.enforcer else { return false };
        let (verdict, rule) = enforcer.decide_with_rule(ev);
        if verdict != Verdict::Deny {
            return false;
        }
        self.enforced.push(EnforcementAction {
            ts_ns: ev.ts_ns,
            pid: ev.pid,
            rule,
            target: target_of(ev),
            kind: EnforcementKind::Terminated,
        });
        true
    }

    /// SIGKILL every process in the captured tree. Containment is post-hoc by
    /// nature of procfs polling: the violating action was observed, so the
    /// process is stopped before it can act further.
    fn contain(&mut self, tree: &HashSet<u32>, child: &mut Option<std::process::Child>) {
        use rustix::process::{kill_process, Pid, Signal};
        for &pid in tree {
            if let Some(p) = Pid::from_raw(pid as i32) {
                let _ = kill_process(p, Signal::Kill);
            }
        }
        if let Some(c) = child {
            let _ = c.kill();
        }
    }
}

#[cfg(target_os = "linux")]
fn target_of(ev: &Event) -> String {
    match &ev.kind {
        Kind::FileRead { path, .. } => path.clone(),
        Kind::Connect { dst_ip, port, .. } => format!("{dst_ip}:{port}"),
        other => other.label().to_string(),
    }
}

#[cfg(not(target_os = "linux"))]
impl CaptureBackend for ProcBackend {
    fn start(&mut self, _root_pid: u32, _tx: EventSender) -> Result<()> {
        anyhow::bail!("ProcBackend requires Linux procfs; use ReplayBackend on this platform")
    }
    fn set_enforcer(&mut self, _enforcer: Arc<dyn Enforcer>) -> Result<()> {
        Ok(())
    }
    fn coverage(&self) -> Coverage {
        Coverage {
            backend: "proc(unsupported)".into(),
            ..Default::default()
        }
    }
    fn stop(&mut self) {}
}

pub struct DetectedProcess {
    pub pid: u32,
    pub agent: AgentRef,
    pub argv: Vec<String>,
}

#[cfg(target_os = "linux")]
pub fn scan_known_agents() -> Vec<DetectedProcess> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for entry in rd.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Some(argv) = read_cmdline(pid) else { continue };
            if argv.is_empty() {
                continue;
            }
            if let Some((name, version)) = detect_agent(&argv) {
                out.push(DetectedProcess {
                    pid,
                    agent: AgentRef {
                        name,
                        version,
                        session: pid.to_string(),
                    },
                    argv,
                });
            }
        }
    }
    out.sort_by_key(|d| d.pid);
    out.dedup_by_key(|d| d.agent.name.clone());
    out
}

#[cfg(not(target_os = "linux"))]
pub fn scan_known_agents() -> Vec<DetectedProcess> {
    Vec::new()
}

#[cfg(target_os = "linux")]
fn read_cmdline(pid: u32) -> Option<Vec<String>> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() {
        return None;
    }
    Some(
        raw.split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect(),
    )
}

#[cfg(target_os = "linux")]
fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn proc_tree(root: u32) -> HashSet<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for entry in rd.flatten() {
            if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
                if let Some(ppid) = read_ppid(pid) {
                    children.entry(ppid).or_default().push(pid);
                }
            }
        }
    }
    let mut set = HashSet::new();
    let mut stack = vec![root];
    while let Some(pid) = stack.pop() {
        if set.insert(pid) {
            if let Some(kids) = children.get(&pid) {
                stack.extend(kids);
            }
        }
    }
    set
}

#[cfg(target_os = "linux")]
fn read_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = &stat[stat.rfind(')')? + 2..];
    after_comm.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(target_os = "linux")]
fn file_reads(pid: u32) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    if let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) {
        for line in maps.lines() {
            if let Some(path) = line.split_whitespace().nth(5) {
                if keep(path) {
                    out.push((path.to_string(), file_size(path)));
                }
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
        for entry in rd.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                let t = target.to_string_lossy();
                if keep(&t) {
                    let size = file_size(&t);
                    out.push((t.into_owned(), size));
                }
            }
        }
    }
    out
}

fn file_size(path: &str) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn socket_inodes(pid: u32) -> Vec<u64> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
        for entry in rd.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                let t = target.to_string_lossy();
                if let Some(rest) = t.strip_prefix("socket:[") {
                    if let Ok(inode) = rest.trim_end_matches(']').parse::<u64>() {
                        out.push(inode);
                    }
                }
            }
        }
    }
    out
}

fn socket_map() -> HashMap<u64, (String, u16)> {
    let mut map = HashMap::new();
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(file) {
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() > 9 {
                    if let (Ok(inode), Some(addr)) = (cols[9].parse::<u64>(), parse_hex_addr(cols[2])) {
                        map.insert(inode, addr);
                    }
                }
            }
        }
    }
    map
}

fn parse_hex_addr(s: &str) -> Option<(String, u16)> {
    let (ip, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if ip.len() == 8 {
        let b = u32::from_str_radix(ip, 16).ok()?.to_le_bytes();
        Some((format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]), port))
    } else {
        Some(("[ipv6]".into(), port))
    }
}

fn keep(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("/dev")
        && !path.starts_with("/proc")
        && !path.starts_with("/sys")
        && !path.contains("(deleted)")
}

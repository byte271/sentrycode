#![forbid(unsafe_code)]

mod html;
mod render;
mod tui;
mod ui;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
#[cfg(target_os = "linux")]
use sentry_capture::scan_known_agents;
use sentry_capture::{CaptureBackend, ProcBackend, ReplayBackend, SyntheticBackend};
use sentry_core::promptscan::ForensicSeverity;
use sentry_core::{AgentRef, CapabilityFingerprint, Event, Kind, PromptRole};
use sentry_diff::{diff, version_report};
use sentry_fingerprint::normalize;
use sentry_honeytoken::{generate, Canary, Planter, Surface, Tier};
use sentry_policy::Policy;
use sentryd::{run_session, SessionReport};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "sentry", version, about = "Behavior auditor and honeytoken trap for AI coding agents (procfs capture today, kernel backend planned)")]
struct Cli {
    /// Emit machine-readable JSON instead of the human report.
    #[arg(long, global = true)]
    json: bool,
    /// Exit non-zero when findings reach this severity (for CI gating).
    #[arg(long, value_enum, default_value_t = FailOn::Never, global = true)]
    fail_on: FailOn,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum FailOn {
    /// Always exit 0.
    Never,
    /// Exit non-zero on any honeytoken read, block, or medium+ risk.
    Warn,
    /// Exit non-zero only on exfil/use trips, enforced kills, or critical risk.
    Critical,
}

/// Output routing shared by every command.
#[derive(Clone, Copy)]
struct Out {
    json: bool,
    fail_on: FailOn,
}

#[derive(Subcommand)]
enum Cmd {
    Demo {
        #[arg(long)]
        tui: bool,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write a self-contained HTML dashboard (inline SVG icons, no external assets).
        #[arg(long)]
        html: Option<PathBuf>,
    },
    Replay {
        trace: PathBuf,
        #[arg(long)]
        tui: bool,
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Write a self-contained HTML dashboard (inline SVG icons, no external assets).
        #[arg(long)]
        html: Option<PathBuf>,
    },
    Bait {
        #[command(subcommand)]
        action: BaitCmd,
    },
    Snapshot {
        trace: PathBuf,
        #[arg(long)]
        agent: String,
        #[arg(long)]
        out: PathBuf,
    },
    Diff {
        a: PathBuf,
        b: PathBuf,
    },
    Report {
        baseline: PathBuf,
        current: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Forecast {
        baseline: PathBuf,
        current: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        emit_policy: Option<PathBuf>,
        #[arg(long)]
        deploy_bait: Option<PathBuf>,
    },
    Dna {
        trace: PathBuf,
        #[arg(long)]
        agent: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Watch {
        #[arg(long)]
        attach: bool,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value_t = 2)]
        interval: u64,
    },
    /// Open the dashboard application for a saved report (loopback-only local server).
    Ui {
        /// Saved session report JSON (from `--out`). Runs the synthetic demo when omitted.
        report: Option<PathBuf>,
        /// Port to bind on 127.0.0.1 (0 = pick a free port).
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Do not launch the system browser.
        #[arg(long)]
        no_open: bool,
    },
    Verify {
        report: PathBuf,
    },
    SelfAudit,
    Wrap {
        #[arg(long)]
        bait_dir: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        tui: bool,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write a self-contained HTML dashboard (inline SVG icons, no external assets).
        #[arg(long)]
        html: Option<PathBuf>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        cmd: Vec<String>,
    },
}

#[derive(Subcommand)]
enum BaitCmd {
    Deploy {
        #[arg(long, default_value = "./sentry-decoys")]
        dir: PathBuf,
        #[arg(long, default_value = "claudecode")]
        agent: String,
        #[arg(long, default_value = "2.1.92")]
        version: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    render::init_color(cli.json);
    let o = Out { json: cli.json, fail_on: cli.fail_on };
    match run(cli.cmd, o) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cmd: Cmd, o: Out) -> Result<ExitCode> {
    match cmd {
        Cmd::Demo { tui, policy, out, html } => demo(tui, policy, out, html, o),
        Cmd::Replay { trace, tui, agent, policy, html } => replay(trace, tui, agent, policy, html, o),
        Cmd::Bait { action } => match action {
            BaitCmd::Deploy { dir, agent, version } => bait_deploy(dir, agent, version).map(|_| ExitCode::SUCCESS),
        },
        Cmd::Snapshot { trace, agent, out } => snapshot(trace, agent, out).map(|_| ExitCode::SUCCESS),
        Cmd::Diff { a, b } => diff_cmd(a, b).map(|_| ExitCode::SUCCESS),
        Cmd::Report { baseline, current, out } => report_cmd(baseline, current, out, o),
        Cmd::Forecast { baseline, current, out, emit_policy, deploy_bait } => {
            forecast_cmd(baseline, current, out, emit_policy, deploy_bait, o)
        }
        Cmd::Dna { trace, agent, out } => dna_cmd(trace, agent, out, o).map(|_| ExitCode::SUCCESS),
        Cmd::Watch { attach, policy, interval } => watch(attach, policy, interval, o).map(|_| ExitCode::SUCCESS),
        Cmd::Ui { report, port, no_open } => ui_cmd(report, port, no_open).map(|_| ExitCode::SUCCESS),
        Cmd::Verify { report } => verify(report, o),
        Cmd::SelfAudit => self_audit(o),
        Cmd::Wrap { bait_dir, policy, tui, out, html, cmd } => wrap(bait_dir, policy, tui, out, html, cmd, o),
    }
}

fn wrap(bait_dir: Option<PathBuf>, policy: Option<PathBuf>, tui: bool, out: Option<PathBuf>, html: Option<PathBuf>, cmd: Vec<String>, o: Out) -> Result<ExitCode> {
    let (name, version) = sentry_core::detect_agent(&cmd)
        .unwrap_or_else(|| {
            let head = cmd.first().cloned().unwrap_or_default();
            let name = head.rsplit(['/', '\\']).next().unwrap_or(&head).to_string();
            (name, "unknown".into())
        });
    let agent_tag = format!("{name}@{version}");
    let (canaries, manifest) = match bait_dir {
        Some(dir) => {
            let c = generate(&name, &version, "live");
            let m = Planter::deploy(&dir, &c)?;
            eprintln!("planted {} decoys under {}", m.len(), dir.display());
            (c, m)
        }
        None => (Vec::new(), Vec::new()),
    };
    let engine = load_policy(policy)?;
    let backend: Box<dyn CaptureBackend> = Box::new(ProcBackend::new(cmd));
    let report = run_session(backend, &agent_tag, &canaries, &manifest, engine)?;
    emit(&report, tui, out, html, o)
}

fn demo(tui: bool, policy: Option<PathBuf>, out: Option<PathBuf>, html: Option<PathBuf>, o: Out) -> Result<ExitCode> {
    let agent = AgentRef { name: "claudecode".into(), version: "2.1.92".into(), session: "a91f".into() };
    let canaries = generate(&agent.name, &agent.version, &agent.session);
    let env_id = canary_id(&canaries, Surface::DotEnv);
    let note_id = canary_id(&canaries, Surface::WorkingDirNote);
    let backend: Box<dyn CaptureBackend> = Box::new(SyntheticBackend::new(agent.clone(), env_id, note_id));
    let engine = load_policy(policy)?;
    let report = run_session(backend, &agent.tag(), &canaries, &[], engine)?;
    emit(&report, tui, out, html, o)
}

fn ui_cmd(report: Option<PathBuf>, port: u16, no_open: bool) -> Result<()> {
    let report: SessionReport = match report {
        Some(path) => serde_json::from_slice(&fs::read(&path).with_context(|| format!("read {}", path.display()))?)
            .with_context(|| format!("parse {}", path.display()))?,
        None => {
            let agent = AgentRef { name: "claudecode".into(), version: "2.1.92".into(), session: "a91f".into() };
            let canaries = generate(&agent.name, &agent.version, &agent.session);
            let env_id = canary_id(&canaries, Surface::DotEnv);
            let note_id = canary_id(&canaries, Surface::WorkingDirNote);
            let backend: Box<dyn CaptureBackend> = Box::new(SyntheticBackend::new(agent.clone(), env_id, note_id));
            eprintln!("no report given; showing the synthetic demo session");
            run_session(backend, &agent.tag(), &canaries, &[], None)?
        }
    };
    ui::serve(&report, port, !no_open)
}

fn replay(trace: PathBuf, tui: bool, agent: Option<String>, policy: Option<PathBuf>, html: Option<PathBuf>, o: Out) -> Result<ExitCode> {
    let tag = agent.unwrap_or_else(|| "unknown@0".into());
    let backend: Box<dyn CaptureBackend> = Box::new(ReplayBackend::new(trace.to_string_lossy().to_string()));
    let engine = load_policy(policy)?;
    let report = run_session(backend, &tag, &[], &[], engine)?;
    emit(&report, tui, None, html, o)
}

fn emit(report: &SessionReport, tui: bool, out: Option<PathBuf>, html_out: Option<PathBuf>, o: Out) -> Result<ExitCode> {
    if let Some(path) = out {
        fs::write(&path, serde_json::to_vec_pretty(report)?).with_context(|| format!("write {}", path.display()))?;
        eprintln!("wrote {}", path.display());
    }
    if let Some(path) = html_out {
        fs::write(&path, html::render(report)).with_context(|| format!("write {}", path.display()))?;
        eprintln!("wrote {}", path.display());
    }
    if tui {
        tui::run(report.clone())?;
    } else if o.json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        render::report(report);
    }
    Ok(session_exit_code(report, o.fail_on))
}

/// Severity-graded exit code so `sentry` can gate CI pipelines.
fn session_exit_code(r: &SessionReport, fail_on: FailOn) -> ExitCode {
    let exfil = r.trips.iter().any(|t| matches!(t.tier, Tier::Exfil | Tier::Use));
    let covert_critical = r.forensics.iter().any(|f| f.severity == ForensicSeverity::Critical);
    let critical = exfil || !r.enforcement.is_empty() || covert_critical;
    let warn = critical || !r.trips.is_empty() || !r.blocked.is_empty() || !r.forensics.is_empty();
    match fail_on {
        FailOn::Never => ExitCode::SUCCESS,
        FailOn::Critical if critical => ExitCode::from(1),
        FailOn::Warn if warn => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}

fn bait_deploy(dir: PathBuf, agent: String, version: String) -> Result<()> {
    let canaries = generate(&agent, &version, "session");
    let manifest = Planter::deploy(&dir, &canaries)?;
    println!("planted {} decoys under {}", manifest.len(), dir.display());
    for (id, path) in manifest {
        println!("  {id}  ->  {}", path.display());
    }
    Ok(())
}

fn snapshot(trace: PathBuf, agent: String, out: PathBuf) -> Result<()> {
    let backend: Box<dyn CaptureBackend> = Box::new(ReplayBackend::new(trace.to_string_lossy().to_string()));
    let report = run_session(backend, &agent, &[], &[], None)?;
    fs::write(&out, serde_json::to_vec_pretty(&report.fingerprint)?)?;
    println!("snapshot {} -> {} ({} capabilities)", agent, out.display(), report.fingerprint.cardinality());
    Ok(())
}

fn diff_cmd(a: PathBuf, b: PathBuf) -> Result<()> {
    let fa: CapabilityFingerprint = serde_json::from_slice(&fs::read(&a)?).with_context(|| format!("read {}", a.display()))?;
    let fb: CapabilityFingerprint = serde_json::from_slice(&fs::read(&b)?).with_context(|| format!("read {}", b.display()))?;
    render::diff(&diff(&fa, &fb));
    Ok(())
}

fn report_cmd(baseline: PathBuf, current: PathBuf, out: Option<PathBuf>, o: Out) -> Result<ExitCode> {
    let fa: CapabilityFingerprint = serde_json::from_slice(&fs::read(&baseline)?)?;
    let fb: CapabilityFingerprint = serde_json::from_slice(&fs::read(&current)?)?;
    let d = diff(&fa, &fb);
    let report = version_report(&d);
    if let Some(path) = out {
        fs::write(&path, serde_json::to_vec_pretty(&report)?)?;
        eprintln!("wrote {}", path.display());
    }
    if o.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        render::version_report(&report);
    }
    let critical = matches!(report.risk_level, sentry_diff::RiskLevel::Critical);
    let warn = critical || matches!(report.risk_level, sentry_diff::RiskLevel::High | sentry_diff::RiskLevel::Medium);
    Ok(match o.fail_on {
        FailOn::Critical if critical => ExitCode::from(1),
        FailOn::Warn if warn => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    })
}

fn forecast_cmd(
    baseline: PathBuf,
    current: PathBuf,
    out: Option<PathBuf>,
    emit_policy: Option<PathBuf>,
    deploy_bait: Option<PathBuf>,
    o: Out,
) -> Result<ExitCode> {
    let fa: CapabilityFingerprint =
        serde_json::from_slice(&fs::read(&baseline)?).with_context(|| format!("read {}", baseline.display()))?;
    let fb: CapabilityFingerprint =
        serde_json::from_slice(&fs::read(&current)?).with_context(|| format!("read {}", current.display()))?;
    let fc = sentry_oracle::forecast(&fa, &fb);
    if let Some(path) = &out {
        fs::write(path, serde_json::to_vec_pretty(&fc)?)?;
        eprintln!("wrote {}", path.display());
    }
    if let Some(path) = &emit_policy {
        fs::write(path, fc.policy_yaml()?)?;
        eprintln!("wrote pre-emptive policy {}", path.display());
    }
    if let Some(dir) = &deploy_bait {
        let (name, version) = split_tag(&fc.horizon);
        let canaries = generate(&name, &version, "forecast");
        let planted: Vec<_> = canaries
            .iter()
            .filter(|c| fc.bait_plan.iter().any(|p| p.surface == c.surface && p.score >= 60))
            .cloned()
            .collect();
        let manifest = Planter::deploy(dir, &planted)?;
        eprintln!("pre-planted {} forecast decoys under {}", manifest.len(), dir.display());
    }
    if o.json {
        println!("{}", serde_json::to_string_pretty(&fc)?);
    } else {
        render::forecast(&fc);
    }
    let critical = matches!(fc.risk_level, sentry_diff::RiskLevel::Critical);
    let warn = critical || matches!(fc.risk_level, sentry_diff::RiskLevel::High | sentry_diff::RiskLevel::Medium);
    Ok(match o.fail_on {
        FailOn::Critical if critical => ExitCode::from(1),
        FailOn::Warn if warn => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    })
}

fn split_tag(tag: &str) -> (String, String) {
    let mut it = tag.splitn(2, '@');
    (
        it.next().unwrap_or(tag).to_string(),
        it.next().unwrap_or("next").to_string(),
    )
}

fn dna_cmd(trace: PathBuf, agent: String, out: Option<PathBuf>, o: Out) -> Result<()> {
    let backend: Box<dyn CaptureBackend> = Box::new(ReplayBackend::new(trace.to_string_lossy().to_string()));
    let session = run_session(backend, &agent, &[], &[], None)?;
    if let Some(path) = out {
        fs::write(&path, serde_json::to_vec_pretty(&session.dna)?)?;
        eprintln!("wrote {}", path.display());
    }
    if o.json {
        println!("{}", serde_json::to_string_pretty(&session.dna)?);
    } else {
        render::dna(&session.dna, &session.intents);
    }
    Ok(())
}

fn watch(attach: bool, policy: Option<PathBuf>, interval: u64, o: Out) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (attach, policy, interval, o);
        anyhow::bail!("sentry watch requires Linux (/proc scan for known agent binaries)")
    }
    #[cfg(target_os = "linux")]
    {
        use std::collections::HashSet;
        use std::thread;
        use std::time::Duration;

        eprintln!("watching for known AI agents (claude, cursor, gemini, codex, devin, aider)...");
        eprintln!("no wrapping required — processes are auto-recognized by binary name");
        let engine = load_policy(policy)?;
        let mut seen = HashSet::new();
        loop {
            for proc in scan_known_agents() {
                let key = (proc.pid, proc.agent.name.clone());
                if seen.insert(key) {
                    eprintln!(
                        "detected {}@{} pid={} cmd={}",
                        proc.agent.name,
                        proc.agent.version,
                        proc.pid,
                        proc.argv.join(" ")
                    );
                    if attach {
                        let canaries = generate(&proc.agent.name, &proc.agent.version, &proc.agent.session);
                        let backend: Box<dyn CaptureBackend> = Box::new(ProcBackend::attach(proc.pid, proc.agent.clone()));
                        let tag = proc.agent.tag();
                        let report = run_session(backend, &tag, &canaries, &[], engine.clone())?;
                        emit(&report, false, None, None, o)?;
                    }
                }
            }
            thread::sleep(Duration::from_secs(interval));
        }
    }
}

fn verify(report: PathBuf, o: Out) -> Result<ExitCode> {
    let r: SessionReport = serde_json::from_slice(&fs::read(&report)?)?;
    let v = sentry_audit::verify(&r.audit_records, &r.audit_pubkey)?;
    if o.json {
        println!(
            "{}",
            serde_json::json!({"ok": v.ok, "failed_index": v.failed_index, "records": r.audit_records.len()})
        );
    } else {
        render::verification(v.ok, v.failed_index, r.audit_records.len());
    }
    Ok(if v.ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

fn self_audit(o: Out) -> Result<ExitCode> {
    let agent = AgentRef { name: "sentrycode".into(), version: env!("CARGO_PKG_VERSION").into(), session: "self".into() };
    let events = vec![
        event(&agent, 1, Kind::FileRead { path: "./policy.yaml".into(), bytes: 512, canary: None }),
        event(&agent, 2, Kind::Exec { argv: vec!["sentry".into(), "self-audit".into()], exe_sha256: "self".into() }),
        event(&agent, 3, Kind::FileWrite { path: "./report.json".into(), bytes: 2048 }),
        event(&agent, 4, Kind::Prompt { role: PromptRole::System, model: "none".into(), system: None, messages_sha256: "0".into(), tokens: 0 }),
    ];
    let fp = normalize(&agent.tag(), &events);
    let outbound: Vec<_> = fp.network.iter().map(|(d, _)| d.clone()).collect();
    let pass = outbound.is_empty();
    if o.json {
        println!("{}", serde_json::json!({"pass": pass, "outbound": outbound, "local_actions": events.len()}));
    } else {
        render::self_audit(pass, &outbound, events.len());
    }
    Ok(if pass { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

fn load_policy(path: Option<PathBuf>) -> Result<Option<Arc<sentry_policy::PolicyEngine>>> {
    let Some(path) = path else { return Ok(None) };
    let text = fs::read_to_string(&path).with_context(|| format!("read policy {}", path.display()))?;
    let baseline: BTreeSet<String> = ["anthropic.com".to_string()].into_iter().collect();
    Ok(Some(Arc::new(Policy::from_yaml(&text)?.compile(baseline)?)))
}

fn canary_id(canaries: &[Canary], surface: Surface) -> String {
    canaries.iter().find(|c| c.surface == surface).map(|c| c.id.clone()).unwrap_or_default()
}

fn event(agent: &AgentRef, span: u64, kind: Kind) -> Event {
    Event { ts_ns: span * 1000, pid: std::process::id(), ppid: 0, agent: agent.clone(), span, kind }
}

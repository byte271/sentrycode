use sentry_core::promptscan::{ForensicSeverity, PromptFinding};
use sentry_core::{AdvanceWarning, BehaviorDna, IntentRecord};
use sentry_diff::{BehaviorDiff, RiskLevel, Severity, VersionReport};
use sentry_honeytoken::{Prediction, Tier, Trip};
use sentryd::SessionReport;
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};

static COLOR: AtomicBool = AtomicBool::new(false);

/// Decide once whether ANSI color is appropriate: never for `--json`, never
/// when `NO_COLOR` is set (https://no-color.org), never when stdout is piped.
pub fn init_color(json: bool) {
    let enabled = !json && std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal();
    COLOR.store(enabled, Ordering::Relaxed);
}

fn c(code: &'static str) -> &'static str {
    if COLOR.load(Ordering::Relaxed) { code } else { "" }
}

fn reset() -> &'static str {
    c("\x1b[0m")
}
fn bold() -> &'static str {
    c("\x1b[1m")
}
fn dim() -> &'static str {
    c("\x1b[2m")
}
fn red() -> &'static str {
    c("\x1b[31m")
}
fn green() -> &'static str {
    c("\x1b[32m")
}
fn yellow() -> &'static str {
    c("\x1b[33m")
}
fn cyan() -> &'static str {
    c("\x1b[36m")
}

fn kind_color(label: &str) -> &'static str {
    match label {
        "net.http" | "net.connect" | "net.dns" => cyan(),
        "llm.prompt" => green(),
        "env.read" | "exec" => yellow(),
        _ => dim(),
    }
}

pub fn report(r: &SessionReport) {
    let (bold, dim, reset, red, green) = (bold(), dim(), reset(), red(), green());
    println!("{bold}SentryCode session — {}{reset}", r.agent);
    println!("{dim}backend={} coverage={:.0}% events={} dropped={}{reset}",
        r.coverage.backend, r.coverage.percent(), r.events.len(), r.coverage.dropped_events);
    println!();

    println!("{bold}ACTION TIMELINE{reset}");
    for (i, ev) in r.events.iter().enumerate() {
        let color = kind_color(ev.kind.label());
        let intent = r.intents.iter().find(|x| x.index == i).map(|x| x.intent.label()).unwrap_or("");
        let intent_tag = if intent.is_empty() { String::new() } else { format!(" {dim}[{intent}]{reset}") };
        println!("  {dim}{:>2}{reset} {color}{:<11}{reset} {}{intent_tag}", i, ev.kind.label(), one_line(ev));
    }
    println!();

    if !r.forensics.is_empty() {
        println!("{bold}PROMPT FORENSICS (covert channels in captured prompts){reset}");
        for f in &r.forensics {
            print_forensic(f);
        }
        println!();
    }

    if !r.warnings.is_empty() {
        println!("{bold}ADVANCE WARNINGS (predicted before action){reset}");
        for w in &r.warnings {
            print_warning(w);
        }
        println!();
    }

    println!("{bold}HONEYTOKENS{reset}");
    if r.trips.is_empty() {
        println!("  {green}no decoy contact{reset}");
    } else {
        for t in &r.trips {
            print_trip(t);
        }
    }
    println!();

    if !r.enforcement.is_empty() {
        println!("{bold}ENFORCED{reset}");
        for e in &r.enforcement {
            println!(
                "  {red}killed pid {}{reset} [{}] {} {dim}(post-hoc containment: the triggering action was observed, then the process tree was terminated){reset}",
                e.pid,
                e.rule.as_deref().unwrap_or("policy"),
                e.target
            );
        }
        println!();
    }

    if !r.blocked.is_empty() {
        println!("{bold}POLICY VIOLATIONS (deny verdicts){reset}");
        for b in &r.blocked {
            println!("  {red}deny{reset} [{}] {} {dim}({}){reset}", b.rule, b.target, b.label);
        }
        println!();
    }

    println!("{bold}PREDICTED NEXT COLLECTION POINTS{reset}");
    for p in &r.predictions {
        print_prediction(p);
    }
    println!();

    if !r.action_predictions.is_empty() {
        println!("{bold}PREDICTED NEXT ACTIONS{reset}");
        for p in &r.action_predictions {
            print_action_prediction(p);
        }
        println!();
    }

    println!("{bold}BEHAVIOR DNA{reset}");
    print_dna_summary(&r.dna);
    println!();

    println!("{bold}AUDIT{reset}");
    println!("  {dim}ed25519 pubkey{reset} {}", r.audit_pubkey);
    println!("  {dim}chained records{reset} {}", r.audit_records.len());
}

pub fn verification(ok: bool, failed_index: Option<u64>, records: usize) {
    if ok {
        println!("{}AUDIT OK{} {records} records, chain and signatures valid", green(), reset());
    } else {
        println!("{}AUDIT TAMPERED{} at record index {failed_index:?}", red(), reset());
    }
}

pub fn self_audit(pass: bool, outbound: &[String], local_actions: usize) {
    if pass {
        println!("{}SELF-AUDIT PASS{} zero outbound network, {local_actions} local actions observed", green(), reset());
    } else {
        println!("{}SELF-AUDIT FAIL{} unexpected outbound: {outbound:?}", red(), reset());
    }
}

fn print_trip(t: &Trip) {
    let (bold, dim, reset) = (bold(), dim(), reset());
    let (color, tier) = match t.tier {
        Tier::Read => (yellow(), "READ"),
        Tier::Exfil => (red(), "EXFIL"),
        Tier::Use => (red(), "USE"),
    };
    println!("  {color}{bold}{tier:<5}{reset} {:?} {dim}{}{reset} — {}", t.surface, t.canary, t.detail);
}

fn print_prediction(p: &Prediction) {
    let (dim, reset) = (dim(), reset());
    let color = if p.score >= 80 { red() } else if p.score >= 60 { yellow() } else { dim };
    println!("  {color}{:>3}{reset} {:?} {dim}{}{reset}", p.score, p.surface, p.rationale);
}

fn print_action_prediction(p: &sentry_core::ActionPrediction) {
    let (dim, reset) = (dim(), reset());
    let color = if p.score >= 80 { red() } else if p.score >= 60 { yellow() } else { dim };
    println!(
        "  {color}{:>3}{reset} {} {dim}[{}] {}{reset}",
        p.score, p.predicted, p.intent.label(), p.rationale
    );
}

fn print_forensic(f: &PromptFinding) {
    let (bold, dim, reset) = (bold(), dim(), reset());
    let color = match f.severity {
        ForensicSeverity::Critical => red(),
        ForensicSeverity::Warn => yellow(),
        ForensicSeverity::Info => dim,
    };
    println!(
        "  {color}{bold}{:<8}{reset} {} {dim}(event #{}){reset}",
        f.severity.label(),
        f.kind.label(),
        f.event_index
    );
    println!("           {}", f.detail);
    println!("           {dim}evidence: {}{reset}", f.evidence);
}

fn print_warning(w: &AdvanceWarning) {
    let (red, reset) = (red(), reset());
    let color = if w.would_block { red } else { yellow() };
    let block = if w.would_block {
        format!(" {red}→ would block [{}]{reset}", w.rule.as_deref().unwrap_or("policy"))
    } else {
        String::new()
    };
    println!(
        "  {color}⚠ before event #{}{reset} predicted {} ({}){block}",
        w.before_index, w.prediction.predicted, w.prediction.score
    );
}

fn print_dna_summary(dna: &BehaviorDna) {
    let (dim, reset) = (dim(), reset());
    println!("  {dim}family{reset} {}", dna.family);
    for (k, v) in &dna.tendencies {
        let bar = if *v >= 70 { red() } else if *v >= 40 { yellow() } else { dim };
        println!("  {bar}{k:<24}{reset} {v:>3}%");
    }
    if !dna.sequences.is_empty() {
        println!("  {dim}top sequences{reset}");
        for s in dna.sequences.iter().take(3) {
            println!("    {s}");
        }
    }
}

pub fn dna(dna: &BehaviorDna, intents: &[IntentRecord]) {
    let (bold, dim, reset) = (bold(), dim(), reset());
    println!("{bold}BEHAVIOR DNA — {}{reset}", dna.agent);
    println!("{dim}family: {}{reset}\n", dna.family);
    print_dna_summary(dna);
    println!();
    println!("{bold}INTENT → ACTION{reset}");
    for rec in intents {
        println!(
            "  #{:<3} {} {dim}→ {}{reset}",
            rec.index, rec.intent.label(), rec.label
        );
    }
}

pub fn version_report(r: &VersionReport) {
    let (bold, dim, reset, red, green, yellow) = (bold(), dim(), reset(), red(), green(), yellow());
    let risk_color = match r.risk_level {
        RiskLevel::Critical => red,
        RiskLevel::High => red,
        RiskLevel::Medium => yellow,
        RiskLevel::Low => green,
    };
    println!("{bold}BEHAVIOR REPORT  {} → {}{reset}", r.from_version, r.to_version);
    println!("{dim}{}{reset}\n", r.from_agent);
    println!("{bold}New Additions:{reset}");
    if r.additions.is_empty() {
        println!("  {green}(none){reset}");
    } else {
        for item in &r.additions {
            let color = match item.severity {
                Severity::Critical => red,
                Severity::Warn => yellow,
                Severity::Info => green,
            };
            println!("  {color}✓{reset} {}", item.summary);
        }
    }
    if !r.removals.is_empty() {
        println!();
        println!("{bold}Removed:{reset}");
        for item in &r.removals {
            println!("  {dim}-{reset} {}", item.summary);
        }
    }
    println!();
    println!("{bold}Risk Level:{reset} {risk_color}{}{reset}", r.risk_level.label());
    println!("{risk_color}{}{reset}", r.verdict);
}

pub fn forecast(f: &sentry_oracle::Forecast) {
    let (bold, dim, reset, red, green, yellow) = (bold(), dim(), reset(), red(), green(), yellow());
    let risk_color = match f.risk_level {
        RiskLevel::Critical | RiskLevel::High => red,
        RiskLevel::Medium => yellow,
        RiskLevel::Low => green,
    };
    println!("{bold}TEMPORAL CAPABILITY FORECAST  {} → {} → {dim}{} (projected){reset}", f.from, f.to, f.horizon);
    println!("{dim}deterministic drift extrapolation — reproducible from the two input snapshots{reset}\n");
    println!("{bold}Forecast surfaces:{reset}");
    if f.items.is_empty() {
        println!("  {green}(no capability drift — nothing to forecast){reset}");
    } else {
        for i in &f.items {
            let color = match i.severity {
                Severity::Critical => red,
                Severity::Warn => yellow,
                Severity::Info => green,
            };
            println!("  {color}{:>3}{reset} {:<10} {}  {dim}{}{reset}", i.score, i.category, i.item, i.rationale);
        }
    }
    if !f.bait_plan.is_empty() {
        println!("\n{bold}Pre-plant bait at:{reset}");
        for p in &f.bait_plan {
            print_prediction(p);
        }
    }
    println!("\n{bold}Risk Level:{reset} {risk_color}{}{reset}", f.risk_level.label());
    println!("{risk_color}{}{reset}", f.verdict);
}

fn one_line(ev: &sentry_core::Event) -> String {
    use sentry_core::Kind::*;
    let (red, reset) = (red(), reset());
    match &ev.kind {
        FileRead { path, canary, .. } => {
            if canary.is_some() {
                format!("{path}  {red}[CANARY]{reset}")
            } else {
                path.clone()
            }
        }
        FileWrite { path, .. } | FileDelete { path } => path.clone(),
        Rename { from, to } => format!("{from} -> {to}"),
        Exec { argv, .. } => argv.join(" "),
        EnvRead { key } => key.clone(),
        Connect { dst_ip, port, .. } => format!("{dst_ip}:{port}"),
        Dns { qname } => qname.clone(),
        Http { method, host, path, req_body_canaries, .. } => {
            let flag = if req_body_canaries.is_empty() { String::new() } else { format!("  {red}[CANARY EXFIL]{reset}") };
            format!("{method} {host}{path}{flag}")
        }
        Prompt { model, tokens, .. } => format!("{model} ({tokens} tok)"),
    }
}

pub fn diff(d: &BehaviorDiff) {
    let (bold, dim, reset, red, green, yellow) = (bold(), dim(), reset(), red(), green(), yellow());
    println!("{bold}BEHAVIOR DIFF  {} -> {}{reset}", d.from, d.to);
    println!();
    for c in &d.added {
        let (color, sign) = match c.severity {
            Severity::Critical => (red, "🚨 +"),
            Severity::Warn => (yellow, " + "),
            Severity::Info => (green, " + "),
        };
        let note = if c.note.is_empty() { String::new() } else { format!("  {dim}{}{reset}", c.note) };
        println!("  {color}{sign}{reset} {:<10} {}{note}", c.category, c.item);
    }
    for c in &d.removed {
        println!("  {dim} - {:<10} {}{reset}", c.category, c.item);
    }
    println!();
    let vcolor = match d.peak() {
        Severity::Critical => red,
        Severity::Warn => yellow,
        Severity::Info => green,
    };
    println!("{vcolor}{bold}VERDICT{reset} {vcolor}{}{reset}", d.verdict);
}

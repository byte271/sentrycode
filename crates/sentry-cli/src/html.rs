//! Self-contained HTML dashboard application for a session report.
//!
//! Design constraints, matching the project's principles:
//! - zero network: no external fonts, scripts, stylesheets, or images —
//!   every icon and chart is an inline SVG, everything renders offline
//!   from one file
//! - honest: shows the same data as the terminal report, including coverage
//!   gaps and the post-hoc nature of enforcement
//! - the only script is a small inline filter/navigation helper; the page is
//!   fully readable with JavaScript disabled

use sentry_core::promptscan::ForensicSeverity;
use sentry_core::Kind;
use sentry_honeytoken::Tier;
use sentryd::SessionReport;
use std::fmt::Write;

const BLUE: &str = "#3b82f6";
const BLUE_LT: &str = "#93c5fd";
const RED: &str = "#f87171";
const YELLOW: &str = "#fbbf24";
const GREEN: &str = "#34d399";

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// 16x16 stroke icons, `currentColor` so they inherit the surrounding accent color.
fn icon(name: &str) -> &'static str {
    match name {
        "file" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4 1.5h5L13 5.5v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-12a1 1 0 0 1 1-1z"/><path d="M9 1.5V5.5H13"/></svg>"#,
        "net" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><circle cx="8" cy="8" r="6.5"/><path d="M1.5 8h13M8 1.5c-4 4-4 9 0 13M8 1.5c4 4 4 9 0 13"/></svg>"#,
        "exec" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="1.5" y="2.5" width="13" height="11" rx="1.5"/><path d="M4 6l2.5 2L4 10M8 10h4"/></svg>"#,
        "env" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 1.5l5.5 3v7l-5.5 3-5.5-3v-7z"/><path d="M8 8V14.5M2.5 4.5L8 8l5.5-3.5"/></svg>"#,
        "prompt" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2 3.5a1.5 1.5 0 0 1 1.5-1.5h9A1.5 1.5 0 0 1 14 3.5v6a1.5 1.5 0 0 1-1.5 1.5H6l-3.5 3v-3H3.5A1.5 1.5 0 0 1 2 9.5z"/></svg>"#,
        "alert" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 1.5l7 12.5H1z"/><path d="M8 6v4M8 12v.5"/></svg>"#,
        "honey" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5 1.5h6l3 5.5-3 5.5H5L2 7z"/><circle cx="8" cy="7" r="2"/></svg>"#,
        "skull" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 1.5a5.5 5.5 0 0 1 5.5 5.5c0 2-1 3.5-2.5 4.5v2a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-2C3.5 10.5 2.5 9 2.5 7A5.5 5.5 0 0 1 8 1.5z"/><circle cx="6" cy="7" r="1"/><circle cx="10" cy="7" r="1"/></svg>"#,
        "shield" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 1.5l5.5 2v4c0 3.5-2.5 6-5.5 7-3-1-5.5-3.5-5.5-7v-4z"/><path d="M5.5 8l2 2 3-3.5"/></svg>"#,
        "eye" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M1.5 8s2.5-4.5 6.5-4.5S14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8z"/><circle cx="8" cy="8" r="2"/></svg>"#,
        "dna" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><path d="M4 1.5c0 4 8 4 8 8M12 1.5c0 4-8 4-8 8M4 9.5c0 4 8 4 8 5M12 9.5c0 4-8 4-8 5M5 4h6M5 12h6"/></svg>"#,
        "lock" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="7" width="10" height="7.5" rx="1"/><path d="M5.5 7V4.5a2.5 2.5 0 0 1 5 0V7"/></svg>"#,
        "search" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5L14 14"/></svg>"#,
        "fingerprint" => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 4a4.5 4.5 0 0 0-4.5 4.5c0 2 .4 3.7 1 5"/><path d="M8 6.5A2 2 0 0 1 10 8.5c0 2.2.4 4 1.2 5.5"/><path d="M8 9c0 2.5.4 4.4 1 5.5M12.5 8.5A4.5 4.5 0 0 0 5 5.2"/><path d="M5.5 9.2c0 2 .3 3.6.8 4.8"/></svg>"#,
        _ => r#"<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="8" cy="8" r="6.5"/></svg>"#,
    }
}

const LOGO: &str = r#"<svg class="logo" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"><path d="M8 1l6 2.2v4.3c0 3.8-2.7 6.6-6 7.5-3.3-.9-6-3.7-6-7.5V3.2z"/><circle cx="8" cy="7.5" r="2.2"/><path d="M8 9.7v2.3"/></svg>"#;

fn kind_icon(label: &str) -> &'static str {
    match label {
        "net.http" | "net.connect" | "net.dns" => icon("net"),
        "llm.prompt" => icon("prompt"),
        "exec" => icon("exec"),
        "env.read" => icon("env"),
        _ => icon("file"),
    }
}

fn kind_color(label: &str) -> &'static str {
    match label {
        "net.http" | "net.connect" | "net.dns" => BLUE_LT,
        "llm.prompt" => GREEN,
        "env.read" | "exec" => YELLOW,
        _ => "#8ea3c8",
    }
}

fn summary(ev: &sentry_core::Event) -> String {
    match &ev.kind {
        Kind::FileRead { path, .. } | Kind::FileWrite { path, .. } | Kind::FileDelete { path } => path.clone(),
        Kind::Rename { from, to } => format!("{from} -> {to}"),
        Kind::Exec { argv, .. } => argv.join(" "),
        Kind::EnvRead { key } => key.clone(),
        Kind::Connect { dst_ip, port, .. } => format!("{dst_ip}:{port}"),
        Kind::Dns { qname } => qname.clone(),
        Kind::Http { method, host, path, .. } => format!("{method} {host}{path}"),
        Kind::Prompt { model, tokens, .. } => format!("{model} ({tokens} tok)"),
    }
}

fn is_canary(ev: &sentry_core::Event) -> bool {
    match &ev.kind {
        Kind::FileRead { canary, .. } => canary.is_some(),
        Kind::Http { req_body_canaries, .. } => !req_body_canaries.is_empty(),
        _ => false,
    }
}

/// SVG donut gauge (used for coverage). Radius 26, circumference ~163.4.
fn donut(pct: f64, color: &str) -> String {
    let c = 163.4_f64;
    let filled = c * (pct / 100.0).clamp(0.0, 1.0);
    format!(
        r##"<svg class="donut" viewBox="0 0 64 64"><circle cx="32" cy="32" r="26" fill="none" stroke="#131f38" stroke-width="7"/><circle cx="32" cy="32" r="26" fill="none" stroke="{color}" stroke-width="7" stroke-linecap="round" stroke-dasharray="{filled:.1} {c:.1}" transform="rotate(-90 32 32)"/><text x="32" y="37" text-anchor="middle" fill="#dce5f5" font-size="14" font-weight="700">{pct:.0}%</text></svg>"##
    )
}

fn stat(out: &mut String, ic: &str, label: &str, value: String, color: &str) {
    let _ = write!(
        out,
        r#"<div class="stat"><span class="chip" style="--accent:{color}">{ic}</span><div><div class="sv">{value}</div><div class="sl">{label}</div></div></div>"#,
        ic = ic,
    );
}

fn card(out: &mut String, id: &str, ic: &str, title: &str, wide: bool) {
    let cls = if wide { "card wide" } else { "card" };
    let _ = write!(out, r#"<section class="{cls}" id="{id}"><h2>{ic}{}</h2>"#, esc(title));
}

pub fn render(r: &SessionReport) -> String {
    let mut b = String::with_capacity(56 * 1024);
    let exfil = r.trips.iter().filter(|t| matches!(t.tier, Tier::Exfil | Tier::Use)).count();
    let covert = r.forensics.iter().filter(|f| f.severity == ForensicSeverity::Critical).count();
    let badge = if exfil > 0 || covert > 0 || !r.enforcement.is_empty() {
        r#"<span class="badge crit">CRITICAL FINDINGS</span>"#
    } else if !r.trips.is_empty() || !r.blocked.is_empty() || !r.forensics.is_empty() {
        r#"<span class="badge warn">FINDINGS</span>"#
    } else {
        r#"<span class="badge ok">CLEAN</span>"#
    };
    let _ = write!(
        b,
        r##"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentryCode — {agent}</title>
<style>
:root {{ --bg:#05070f; --shell:#0a0f1d; --panel:#0d1526; --panel2:#111c33; --line:#1b2947; --blue:{BLUE}; --blue-lt:{BLUE_LT}; --text:#dce5f5; --mut:#8195b8; }}
* {{ box-sizing:border-box; }}
html {{ scroll-behavior:smooth; scroll-padding-top:20px; }}
body {{ margin:0; min-height:100vh; color:var(--text); font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  background:linear-gradient(135deg,#0e1b3a 0%,#05070f 45%,#071229 100%); padding:26px; }}
code,.mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12.5px; }}
.app {{ max-width:1240px; margin:0 auto; display:flex; background:var(--shell); border:1px solid var(--line);
  border-radius:22px; overflow:hidden; box-shadow:0 30px 80px rgba(0,0,0,.55); }}
aside {{ width:66px; flex:none; background:#070c18; border-right:1px solid var(--line); padding:18px 0;
  display:flex; flex-direction:column; align-items:center; gap:6px; position:sticky; top:26px; align-self:flex-start; height:auto; min-height:640px; }}
aside .logo {{ width:26px; height:26px; color:var(--blue); margin-bottom:16px; }}
aside a {{ display:flex; width:40px; height:40px; align-items:center; justify-content:center; border-radius:12px; color:var(--mut); }}
aside a:hover, aside a.on {{ color:var(--blue-lt); background:var(--panel2); }}
aside a .ic {{ width:17px; height:17px; }}
aside .gap {{ flex:1; }}
.content {{ flex:1; min-width:0; padding:22px 26px 30px; }}
.topbar {{ display:flex; align-items:center; gap:14px; flex-wrap:wrap; margin-bottom:18px; }}
.topbar h1 {{ margin:0; font-size:21px; font-weight:750; letter-spacing:.3px; }}
.topbar h1 span {{ color:var(--blue-lt); }}
.badge {{ font-size:10.5px; font-weight:800; letter-spacing:1px; padding:4px 12px; border-radius:20px; }}
.badge.crit {{ background:#3b0f14; color:{RED}; border:1px solid #6b1d26; }}
.badge.warn {{ background:#3a2c07; color:{YELLOW}; border:1px solid #6b5310; }}
.badge.ok {{ background:#0b2e22; color:{GREEN}; border:1px solid #14573f; }}
.searchbox {{ margin-left:auto; display:flex; align-items:center; gap:7px; background:var(--panel); border:1px solid var(--line);
  border-radius:10px; padding:7px 12px; color:var(--mut); min-width:250px; }}
.searchbox .ic {{ width:14px; height:14px; flex:none; }}
.searchbox input {{ background:none; border:none; outline:none; color:var(--text); font:inherit; width:100%; }}
.meta {{ color:var(--mut); font-size:12px; width:100%; }}
.overview {{ display:grid; grid-template-columns:200px 1fr; gap:14px; margin-bottom:14px; }}
.gauge {{ background:linear-gradient(160deg,#12234b,var(--panel)); border:1px solid var(--line); border-radius:16px;
  padding:16px; display:flex; flex-direction:column; align-items:center; justify-content:center; gap:6px; }}
.donut {{ width:96px; height:96px; }}
.gauge .sl {{ text-align:center; }}
.stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; }}
.stat {{ background:var(--panel); border:1px solid var(--line); border-radius:16px; padding:14px 15px;
  display:flex; gap:12px; align-items:center; }}
.stat:hover {{ background:var(--panel2); }}
.chip {{ width:34px; height:34px; flex:none; border-radius:11px; display:flex; align-items:center; justify-content:center;
  color:var(--accent); background:color-mix(in srgb, var(--accent) 14%, transparent); border:1px solid color-mix(in srgb, var(--accent) 30%, transparent); }}
.chip .ic {{ width:16px; height:16px; }}
.sv {{ font-size:20px; font-weight:800; line-height:1.15; }}
.sl {{ font-size:10px; color:var(--mut); text-transform:uppercase; letter-spacing:.9px; }}
.grid {{ display:grid; grid-template-columns:1fr 1fr; gap:14px; }}
.card {{ background:var(--panel); border:1px solid var(--line); border-radius:16px; overflow:hidden; min-width:0; }}
.card.wide {{ grid-column:1 / -1; }}
h2 {{ margin:0; padding:12px 18px; font-size:11px; letter-spacing:1.4px; text-transform:uppercase; color:var(--blue-lt);
  border-bottom:1px solid var(--line); background:var(--panel2); display:flex; align-items:center; gap:9px; font-weight:700; }}
h2 .ic {{ width:15px; height:15px; }}
table {{ width:100%; border-collapse:collapse; }}
td {{ padding:7px 18px; border-bottom:1px solid #0e182c; vertical-align:top; }}
tr:last-child td {{ border-bottom:none; }}
tbody tr:hover td {{ background:var(--panel2); }}
td.n {{ color:var(--mut); width:36px; text-align:right; font-family:ui-monospace,Menlo,Consolas,monospace; font-size:12px; }}
td.k {{ width:130px; white-space:nowrap; font-family:ui-monospace,Menlo,Consolas,monospace; font-size:12.5px; }}
td.k .ic {{ width:14px; height:14px; vertical-align:-2px; margin-right:7px; }}
td.i {{ color:var(--blue-lt); width:150px; font-size:12px; }}
.pill {{ display:inline-block; padding:1px 9px; border-radius:10px; font-size:10.5px; font-weight:800; letter-spacing:.6px; }}
.pill.read {{ background:#3a2c07; color:{YELLOW}; }}
.pill.exfil,.pill.use,.pill.deny,.pill.kill {{ background:#3b0f14; color:{RED}; }}
.pill.canary {{ background:#102b52; color:var(--blue-lt); }}
.pill.ok {{ background:#0b2e22; color:{GREEN}; }}
.bar {{ height:7px; background:#101c33; border-radius:4px; overflow:hidden; width:170px; display:inline-block; vertical-align:middle; margin-right:12px; }}
.bar i {{ display:block; height:100%; border-radius:4px; background:linear-gradient(90deg,#1d4ed8,var(--blue)); }}
.mut {{ color:var(--mut); }}
.pad {{ padding:13px 18px; }}
code {{ color:var(--blue-lt); word-break:break-all; }}
tr.hid, .hid {{ display:none; }}
footer {{ text-align:center; color:var(--mut); font-size:11.5px; padding:20px 0 4px; }}
@media (max-width:900px) {{ .overview,.grid {{ grid-template-columns:1fr; }} aside {{ display:none; }} }}
</style></head><body>
<div class="app">
<aside>{LOGO}
<a href="#timeline" title="Timeline" class="on">{i_eye}</a>
<a href="#forensics" title="Prompt forensics">{i_fp}</a>
<a href="#honeytokens" title="Honeytokens">{i_honey}</a>
<a href="#enforcement" title="Enforcement &amp; policy">{i_shield}</a>
<a href="#predictions" title="Predictions">{i_net}</a>
<a href="#dna" title="Behavior DNA">{i_dna}</a>
<div class="gap"></div>
<a href="#audit" title="Coverage &amp; audit">{i_lock}</a>
</aside>
<div class="content">
<div class="topbar"><h1>Session — <span>{agent}</span></h1>{badge}
<label class="searchbox">{i_search}<input id="q" type="search" placeholder="Filter timeline…" aria-label="Filter timeline"></label>
<div class="meta">backend={backend} · {nev} events · {dropped} dropped · generated offline, zero external assets</div></div>
"##,
        agent = esc(&r.agent),
        backend = esc(&r.coverage.backend),
        nev = r.events.len(),
        dropped = r.coverage.dropped_events,
        i_eye = icon("eye"),
        i_honey = icon("honey"),
        i_shield = icon("shield"),
        i_net = icon("net"),
        i_dna = icon("dna"),
        i_lock = icon("lock"),
        i_search = icon("search"),
        i_fp = icon("fingerprint"),
    );

    // overview: coverage donut + stat cards
    let cov = r.coverage.percent();
    let cov_color = if cov >= 75.0 { GREEN } else if cov >= 50.0 { YELLOW } else { RED };
    let _ = write!(
        b,
        r#"<div class="overview"><div class="gauge">{}<div class="sl">syscall coverage<br>({} backend, disclosed)</div></div><div class="stats">"#,
        donut(cov, cov_color),
        esc(&r.coverage.backend),
    );
    stat(&mut b, icon("eye"), "events", r.events.len().to_string(), BLUE);
    stat(&mut b, icon("honey"), "honeytoken trips", r.trips.len().to_string(), if r.trips.is_empty() { GREEN } else { YELLOW });
    stat(&mut b, icon("alert"), "exfil / use", exfil.to_string(), if exfil == 0 { GREEN } else { RED });
    stat(&mut b, icon("fingerprint"), "covert channels", r.forensics.len().to_string(), if covert > 0 { RED } else if r.forensics.is_empty() { GREEN } else { YELLOW });
    stat(&mut b, icon("shield"), "deny verdicts", r.blocked.len().to_string(), if r.blocked.is_empty() { GREEN } else { RED });
    stat(&mut b, icon("skull"), "enforced kills", r.enforcement.len().to_string(), if r.enforcement.is_empty() { GREEN } else { RED });
    stat(&mut b, icon("alert"), "advance warnings", r.warnings.len().to_string(), if r.warnings.is_empty() { GREEN } else { YELLOW });
    b.push_str("</div></div>");

    // timeline (full width)
    card(&mut b, "timeline", icon("eye"), "Action timeline", false);
    b.push_str(r#"<div style="max-height:420px;overflow:auto"><table id="tl"><tbody>"#);
    for (i, ev) in r.events.iter().enumerate() {
        let label = ev.kind.label();
        let intent = r.intents.iter().find(|x| x.index == i).map(|x| x.intent.label()).unwrap_or("-");
        let canary = if is_canary(ev) { r#" <span class="pill canary">CANARY</span>"# } else { "" };
        let _ = write!(
            b,
            r#"<tr><td class="n">{i}</td><td class="k" style="color:{color}">{ic}{label}</td><td><code>{sum}</code>{canary}</td><td class="i">{intent}</td></tr>"#,
            color = kind_color(label),
            ic = kind_icon(label),
            label = esc(label),
            sum = esc(&summary(ev)),
            intent = esc(intent),
        );
    }
    b.push_str(r#"</tbody></table><div class="pad mut hid" id="nomatch">no rows match the filter</div></div></section>"#);

    b.push_str(r#"<div class="grid" style="margin-top:14px">"#);

    // prompt forensics (covert channels hidden in captured prompts)
    if !r.forensics.is_empty() {
        card(&mut b, "forensics", icon("fingerprint"), "Prompt forensics — covert channels detected", true);
        b.push_str("<table><tbody>");
        for fd in &r.forensics {
            let class = match fd.severity {
                ForensicSeverity::Critical => "exfil",
                ForensicSeverity::Warn => "read",
                ForensicSeverity::Info => "canary",
            };
            let _ = write!(
                b,
                r#"<tr><td class="k"><span class="pill {class}">{sev}</span></td><td><code>{kind}</code> <span class="mut">event #{idx}</span><br>{detail}<br><span class="mut mono">evidence: {evidence}</span></td></tr>"#,
                sev = fd.severity.label(),
                kind = esc(fd.kind.label()),
                idx = fd.event_index,
                detail = esc(&fd.detail),
                evidence = esc(&fd.evidence),
            );
        }
        b.push_str("</tbody></table></section>");
    }

    // honeytokens
    card(&mut b, "honeytokens", icon("honey"), "Honeytokens", false);
    if r.trips.is_empty() {
        b.push_str(r#"<div class="pad"><span class="pill ok">NO DECOY CONTACT</span></div>"#);
    } else {
        b.push_str("<table><tbody>");
        for t in &r.trips {
            let (class, tier) = match t.tier {
                Tier::Read => ("read", "READ"),
                Tier::Exfil => ("exfil", "EXFIL"),
                Tier::Use => ("use", "USE"),
            };
            let _ = write!(
                b,
                r#"<tr><td class="k"><span class="pill {class}">{tier}</span></td><td>{surface:?}<br><span class="mut mono">{id}</span><br><span class="mut">{detail}</span></td></tr>"#,
                surface = t.surface,
                id = esc(&t.canary),
                detail = esc(&t.detail),
            );
        }
        b.push_str("</tbody></table>");
    }
    b.push_str("</section>");

    // enforcement + policy violations
    card(&mut b, "enforcement", icon("skull"), "Enforcement & policy", false);
    if r.enforcement.is_empty() && r.blocked.is_empty() {
        b.push_str(r#"<div class="pad"><span class="pill ok">NO VIOLATIONS</span></div>"#);
    } else {
        b.push_str("<table><tbody>");
        for e in &r.enforcement {
            let _ = write!(
                b,
                r#"<tr><td class="k"><span class="pill kill">KILLED</span></td><td>pid {pid} [{rule}]<br><code>{target}</code><br><span class="mut">post-hoc containment: action observed, then process tree terminated</span></td></tr>"#,
                pid = e.pid,
                rule = esc(e.rule.as_deref().unwrap_or("policy")),
                target = esc(&e.target),
            );
        }
        for v in &r.blocked {
            let _ = write!(
                b,
                r#"<tr><td class="k"><span class="pill deny">DENY</span></td><td>[{rule}]<br><code>{target}</code><br><span class="mut">{label}</span></td></tr>"#,
                rule = esc(&v.rule),
                target = esc(&v.target),
                label = esc(&v.label),
            );
        }
        b.push_str("</tbody></table>");
    }
    b.push_str("</section>");

    // warnings
    if !r.warnings.is_empty() {
        card(&mut b, "warnings", icon("alert"), "Advance warnings (predicted before action)", true);
        b.push_str("<table><tbody>");
        for w in &r.warnings {
            let block = if w.would_block {
                format!(r#" <span class="pill deny">would block [{}]</span>"#, esc(w.rule.as_deref().unwrap_or("policy")))
            } else {
                String::new()
            };
            let _ = write!(
                b,
                r#"<tr><td class="n">#{}</td><td><code>{}</code> <span class="mut">({}%)</span>{block}</td></tr>"#,
                w.before_index,
                esc(&w.prediction.predicted),
                w.prediction.score,
            );
        }
        b.push_str("</tbody></table></section>");
    }

    // predictions
    card(&mut b, "predictions", icon("net"), "Predictions", false);
    b.push_str("<table><tbody>");
    for p in &r.action_predictions {
        let _ = write!(
            b,
            r#"<tr><td class="n">{}</td><td><code>{}</code> <span class="pill canary">{}</span><br><span class="mut">{}</span></td></tr>"#,
            p.score,
            esc(&p.predicted),
            esc(p.intent.label()),
            esc(&p.rationale),
        );
    }
    for p in &r.predictions {
        let _ = write!(
            b,
            r#"<tr><td class="n">{}</td><td>{:?}<br><span class="mut">{}</span></td></tr>"#,
            p.score,
            p.surface,
            esc(&p.rationale),
        );
    }
    b.push_str("</tbody></table></section>");

    // DNA
    card(&mut b, "dna", icon("dna"), "Behavior DNA", false);
    let _ = write!(b, r#"<div class="pad">family <code>{}</code></div><table><tbody>"#, esc(&r.dna.family));
    for (k, v) in &r.dna.tendencies {
        let _ = write!(
            b,
            r#"<tr><td style="width:210px">{}</td><td><span class="bar"><i style="width:{v}%"></i></span><span class="mono">{v}%</span></td></tr>"#,
            esc(k),
        );
    }
    b.push_str("</tbody></table>");
    if !r.dna.sequences.is_empty() {
        b.push_str(r#"<div class="pad mut">top sequences<br>"#);
        for s in r.dna.sequences.iter().take(3) {
            let _ = write!(b, "<code>{}</code><br>", esc(s));
        }
        b.push_str("</div>");
    }
    b.push_str("</section>");

    // coverage & audit
    card(&mut b, "audit", icon("lock"), "Coverage & audit", true);
    let obs: Vec<_> = r.coverage.observed_syscalls.iter().cloned().collect();
    let unobs: Vec<_> = r.coverage.unobserved_syscalls.iter().cloned().collect();
    let _ = write!(
        b,
        r#"<table><tbody>
<tr><td style="width:210px">observed</td><td><code>{obs}</code></td></tr>
<tr><td>unobserved (disclosed)</td><td style="color:{YELLOW}">{unobs}</td></tr>
<tr><td>audit pubkey (ed25519)</td><td><code>{pk}</code></td></tr>
<tr><td>chained records</td><td class="mono">{nrec}</td></tr>
</tbody></table></section>"#,
        obs = esc(&obs.join(", ")),
        unobs = esc(&unobs.join(", ")),
        pk = esc(&r.audit_pubkey),
        nrec = r.audit_records.len(),
    );

    b.push_str(
        r#"</div><footer>SentryCode — honest coverage, tamper-evident audit, zero outbound network</footer>
</div></div>
<script>
(function(){
  var q=document.getElementById('q'),rows=document.querySelectorAll('#tl tbody tr'),none=document.getElementById('nomatch');
  if(!q)return;
  q.addEventListener('input',function(){
    var s=q.value.toLowerCase(),n=0;
    rows.forEach(function(tr){
      var hit=!s||tr.textContent.toLowerCase().indexOf(s)>=0;
      tr.classList.toggle('hid',!hit); if(hit)n++;
    });
    none.classList.toggle('hid',n>0);
  });
  document.addEventListener('keydown',function(e){
    if(e.key==='/'&&document.activeElement!==q){e.preventDefault();q.focus();}
  });
  var links=document.querySelectorAll('aside a');
  links.forEach(function(a){a.addEventListener('click',function(){
    links.forEach(function(x){x.classList.remove('on');}); a.classList.add('on');
  });});
})();
</script></body></html>"#,
    );
    b
}

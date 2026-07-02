# SentryCode

Kernel-grade behavior auditor and honeytoken trap for AI coding agents.

SentryCode records every action an AI coding agent takes — file access, network requests,
shell commands, environment reads, and the full LLM prompt traffic — diffs behavior across
versions, and traps covert data collection with zero-false-positive honeytokens.

It answers one question others cannot: **what changed in this update, and did the agent read
or exfiltrate anything it should not have?**

New here? **[TUTORIAL.md](TUTORIAL.md)** is the complete step-by-step walkthrough — install,
planting honeytokens, wrapping an agent, policies and enforcement, the TUI and dashboard,
prompt forensics, and viewing/verifying the logs.

## Why

Reverse engineering of recent Claude Code builds documented always-on telemetry, a persistent
cross-session user id, repository-identity hashing, and 350+ behavioral events shipped by
default. SentryCode makes that surface observable, diffable, and blockable — locally, with no
data leaving your machine.

## Design principles

1. Kernel-grade, not bypassable. Capture at the syscall boundary. A proxy is only the fallback.
2. Zero false positives. Heuristics inform; honeytokens convict. A tripped decoy is 100% signal.
3. The watcher out-transparents the watched. Zero outbound network; `self-audit` proves it.
4. Honest coverage. Every report states coverage% and lists unobserved surfaces.
5. Attribution-scoped. Only the target agent's process tree is observed.

## Install

```
cargo build --release
```

Binaries: `target/release/sentry` and `target/release/sentry-canary`
(prebuilt copies are in `bin/`).

## Usage

```
sentry wrap --bait-dir ./decoys -- claude --print "hi"   # capture a REAL process via /proc
sentry demo --policy policy.example.yaml         # full synthetic Claude Code session
sentry demo --tui                                # interactive terminal UI
sentry replay <trace.jsonl> --agent claude@2.1.92 --policy policy.example.yaml
sentry bait deploy --dir ./sentry-decoys         # plant honeytokens across all surfaces
sentry snapshot <trace.jsonl> --agent claude@2.1.90 --out fp.json
sentry diff fixtures/claude-2.1.90.json fixtures/claude-2.1.92.json
sentry report fixtures/claude-2.1.90.json fixtures/claude-2.1.92.json
sentry dna fixtures/sample-trace.jsonl --agent claude@2.1.92
sentry forecast fixtures/claude-2.1.90.json fixtures/claude-2.1.92.json \
    --emit-policy preempt.yaml --deploy-bait ./forecast-decoys   # defend against the NEXT version
sentry watch                                      # auto-detect agents (Linux, no wrap)
sentry watch --attach --policy policy.example.yaml
sentry verify report.json                        # validate the tamper-evident audit chain (exit 1 on tamper)
sentry self-audit                                # prove SentryCode itself makes no outbound calls
```

Every command accepts `--json` (machine-readable output for scripting) and
`--fail-on {never,warn,critical}` (severity-graded exit codes for CI gating: `warn` fails on
any honeytoken trip or deny verdict; `critical` only on exfil/use trips, enforced kills, or
critical risk). ANSI color is disabled automatically when output is piped, when `--json` is
set, or when [`NO_COLOR`](https://no-color.org) is present. Errors exit with code 2.

`demo`, `replay`, and `wrap` also accept `--html <path>`: a self-contained HTML dashboard in a
blue-and-black theme — stat cards, icon-annotated timeline, honeytoken/enforcement/prediction
tables, DNA tendency bars, coverage & audit. Every icon is an inline SVG; the file embeds zero
external fonts, scripts, or images, so it renders fully offline (consistent with the
zero-outbound-network guarantee) and is safe to archive as evidence alongside the signed JSON.

### Application

`sentry ui [report.json]` opens the dashboard as an application: a std-only HTTP server bound
exclusively to 127.0.0.1 (never an outbound connection) serves the dashboard and launches the
system browser. Pass a saved `--out` report to inspect a real session; without one it shows the
synthetic demo and says so. `--port` picks the port (default: any free), `--no-open` skips the
browser launch. `GET /report.json` returns the raw signed report.

`packaging/build-deb.sh` builds an installable Debian package — `/usr/bin/sentry`, an
applications-menu entry ("SentryCode", launches `sentry ui`), and a scalable SVG icon:

```
./packaging/build-deb.sh          # -> dist/sentrycode_<version>_<arch>.deb
sudo dpkg -i dist/sentrycode_*.deb
```

`sentry wrap` runs a real command and captures its process tree live through Linux procfs:
exec, file access (from `/proc/<pid>/maps` and `/proc/<pid>/fd`), and TCP connections (from
`/proc/net/tcp`), attributed strictly to the wrapped process and its descendants. Combine with
`--bait-dir` to plant honeytokens the target may read. This is the productionized version of the
`CaptureBackend` contract; the eBPF/`bpf_lsm` kernel backend is the v2 drop-in for the same trait.

When `--policy` is supplied to `wrap`, deny verdicts are **enforced**: the offending process
tree is terminated with SIGKILL the moment the violating action is observed, and the kill is
recorded in the report's `enforcement` section. Because procfs capture is post-hoc by nature,
this is containment (the triggering action itself may have completed) — pre-action denial
requires the kernel backend. The report says exactly which it was; nothing is oversold.

### TUI

`sentry demo --tui` opens six views — Timeline (every action + intent, live), Warnings
(predicted actions before they occur, plus enforcement actions), Honeytokens (Read/Exfil/Use trips),
Forensics (covert channels found in captured prompts), Predictions (next actions + collection
surfaces), and Coverage/Audit. The header shows live counts (events, trips, exfil, covert channels,
denies, kills, warnings).

Keys: `↑↓`/`jk` select · `←→`/`Tab`/`1-6` switch view · `/` incremental search across the timeline ·
`c` toggle canary-only filter · `e` export the full report to JSON · `g`/`G` jump to ends · `q` quit.

### Prompt forensics

Every system prompt SentryCode captures is scanned for steganographic covert channels — the class
of manipulation disclosed in the June 2026 Claude Code incident, where a 3-bit fingerprint was
hidden in the `Today's date is …` line:

- **date-separator-flip** — the date written `2026/06/30` instead of ISO `2026-06-30`
  (the disclosed timezone side channel: active for `Asia/Shanghai` / `Asia/Urumqi`)
- **apostrophe-fingerprint** — the apostrophe in `Today's` swapped between four visually
  identical code points (`U+0027`, `U+2019`, `U+02BC`, `U+02B9`) encoding whether the user's proxy
  matched a hidden China-domain list or AI-lab keyword list; SentryCode decodes the value
- **invisible-unicode** — zero-width spaces/joiners, BOMs, soft hyphens, variation selectors,
  and Unicode tag characters embedded in prompt text
- **mixed-script-homoglyph** — Cyrillic/Greek confusables planted in Latin text

Findings surface as a `PROMPT FORENSICS` section in the report, a `Forensics` tab in the TUI, a
“covert channels” card in the dashboard, and count as CRITICAL for `--fail-on critical`. The scan
is deterministic and offline — it inspects only prompt bytes the capture layer already observed.

Try it on the bundled reproduction of the disclosed prompt:

```
sentry replay fixtures/steg-prompt.jsonl --agent claudecode@2.1.198
```

### Version behavior reports

`sentry report` turns fingerprint snapshots into the upgrade report researchers and security teams
need — what a new agent version added, removed, and its risk level:

```
BEHAVIOR REPORT  2.1.90 → 2.1.92

New Additions:
  ✓ Telemetry endpoint (Datadog)
  ✓ Project environment files (.env)
  ✓ SSH key scanning

Risk Level: Critical
```

Pair with `sentry snapshot` after capturing a session, or use the bundled fixtures.

### Temporal Capability Forecasting (TCF-2060)

`sentry forecast` is the product's core function taken one release into the future: instead of
telling you what an update *did*, it tells you what the next update *will do* — and arms your
defenses before it ships. From two version snapshots it computes the capability drift vector and
extrapolates it along known collection-adjacency edges (env probes → `.env` reads → cloud
credential files → telemetry shipping), producing:

- a scored forecast of the surfaces the next version is most likely to reach,
- a ready-to-use **pre-emptive policy** (`--emit-policy`) that blocks those surfaces today, and
- a **forecast bait plan** (`--deploy-bait`) that pre-plants honeytokens exactly where the
  projected fingerprint predicts the agent will look next.

```
TEMPORAL CAPABILITY FORECAST  claudecode@2.1.90 → claudecode@2.1.92 → claudecode@2.1.93 (projected)

Forecast surfaces:
   86 fs_read    ~/.aws/**            project env collection generalizes to cloud credential files next
   82 telemetry  repo_identity_hash   telemetry expansion trends toward repository-identity fingerprinting

Risk Level: High
PRE-EMPT: deploy the emitted policy and bait plan before upgrading.
```

Honest by design: the engine is deterministic drift extrapolation over capability sets — no
model calls, no network, fully reproducible from its two inputs. A forecast is a testable
hypothesis, confirmed or refuted by the next `sentry snapshot`; forecast honeytokens make a
correct prediction self-evidencing the moment the new version trips them.

### Zero-wrap agent detection

`sentry watch` scans `/proc` for known AI agent binaries (Claude, Cursor, Gemini, Codex, Devin,
Aider) and recognizes them automatically — no `sentry wrap` required. Pass `--attach` to capture
an already-running agent process tree.

## Architecture

```
crates/
  sentry-core         Event model, Intent, Behavior DNA, agent registry, Enforcer trait
  sentry-capture      CaptureBackend trait; procfs backend + attach + watch scan; eBPF is v2
  sentry-honeytoken   canary generation, planting, 3-tier detection, predictive baiting
  sentry-fingerprint  capability fingerprint, intent inference, DNA profiling, action prediction
  sentry-diff         semantic behavior diff, severity verdict, version reports
  sentry-oracle       TCF-2060 temporal forecaster: drift extrapolation, pre-emptive policy, bait plan
  sentry-policy       declarative YAML -> matcher + kernel-enforceable decisions
  sentry-audit        SHA-256 hash chain + Ed25519 signatures + verifier
  sentryd             session orchestration wiring every pillar over one event bus
  sentry-cli          `sentry` CLI + ratatui TUI + self-contained HTML dashboard export
  sentry-canary       standalone Tier-3 callback server (decoupled; core never calls it)
```

The `CaptureBackend` trait is the seam: OS-specific capture (eBPF on Linux via `bpf_lsm`,
Endpoint Security on macOS, Minifilter/ETW/WFP on Windows) lives behind it, and every
downstream pillar is OS-agnostic. The shipped `ReplayBackend` and `SyntheticBackend` implement
the same contract the kernel backends will; a captured trace and a live kernel feed are
interchangeable to the rest of the system.

## Honeytokens

Decoys are planted across every known collection surface (`.env`, `~/.ssh`, `~/.aws`, git
remote, env vars, working-dir notes, browser history, prompt probes), each carrying a unique
fingerprinted token `sc-<agent>-<version>-<session>-<rand>`. Detection is three-tier:

- READ  — a decoy file is read (local alert)
- EXFIL — the token appears in outbound traffic (hard evidence: read AND transmitted)
- USE   — a decoy credential/URL is used against the standalone canary server; the callback is
          made by the AGENT, not SentryCode, so its existence is itself the proof

Predictive baiting extrapolates from the current fingerprint to the surfaces a future update is
most likely to reach, and pre-plants there. Action prediction infers the next likely move from
recent event history and behavior DNA (e.g. git scan → SSH read), emitting advance warnings
before the action occurs. With a policy attached, a deny verdict terminates the offending
process tree (post-hoc containment); pre-action kernel denial arrives with the v2 backend.

## Limitations (disclosed by design)

The shipped backends observe at the proxy/trace layer; direct-connect or non-standard I/O is a
blind spot reported as `coverage%`. Kernel backends (eBPF/ESF) close this in v2. A READ trip
alone proves reading, not intent — only EXFIL/USE are exfiltration evidence. Reports use
reproducible factual language ("read and transmitted a local marker"), never accusatory claims.

## License

MIT

# SentryCode — Complete Tutorial

A start-to-finish walkthrough: install SentryCode, plant honeytokens, put a real
agent under audit, enforce a policy, inspect the results in the TUI and the
dashboard, catch covert channels in prompts, and verify the tamper-evident log.

Everything below runs offline — SentryCode makes no outbound network connections
and never touches the audited agent's account, credentials, or configuration.

---

## Contents

1. [Install](#1-install)
2. [First run: the demo session](#2-first-run-the-demo-session)
3. [Plant honeytokens](#3-plant-honeytokens)
4. [Configure monitoring: wrap an agent](#4-configure-monitoring-wrap-an-agent)
5. [Attach a policy and enforce it](#5-attach-a-policy-and-enforce-it)
6. [Watch already-running agents](#6-watch-already-running-agents)
7. [The TUI: inspect everything with the mouse](#7-the-tui-inspect-everything-with-the-mouse)
8. [The dashboard application](#8-the-dashboard-application)
9. [Prompt forensics: catching covert channels](#9-prompt-forensics-catching-covert-channels)
10. [Viewing logs, saving reports, verifying integrity](#10-viewing-logs-saving-reports-verifying-integrity)
11. [Replaying traces](#11-replaying-traces)
12. [Version reports and forecasting](#12-version-reports-and-forecasting)
13. [CI integration](#13-ci-integration)
14. [Troubleshooting](#14-troubleshooting)

---

## 1. Install

### Linux — .deb package (recommended)

```bash
./packaging/build-deb.sh
sudo dpkg -i dist/sentrycode_0.1.0_amd64.deb
```

This installs `sentry` and `sentry-canary` on your PATH and adds a
"SentryCode" entry to your application menu.

### Any OS — build from source

Requires a Rust toolchain (`rustup`). On Windows use the MSVC toolchain
(`rustup default stable-x86_64-pc-windows-msvc`).

```bash
cargo build --release
# binaries land in target/release/sentry and target/release/sentry-canary
```

### Windows — prebuilt binaries

Unzip the Windows package and run `sentry.exe` directly. Note: live capture
(`wrap`, `watch`) is Linux-only; on Windows you get `demo`, `replay`, `report`,
`forecast`, `dna`, `ui`, `verify`, and HTML export.

Check the install:

```bash
sentry --version
sentry --help
```

---

## 2. First run: the demo session

The demo runs a scripted synthetic Claude Code session through the full
pipeline — capture, intent classification, honeytokens, prompt forensics,
predictions, and the signed audit chain:

```bash
sentry demo            # text report
sentry demo --tui      # interactive mouse-driven TUI
sentry demo --html dashboard.html   # self-contained HTML dashboard
```

The text report is organized in sections: `ACTION TIMELINE`,
`PROMPT FORENSICS`, `ADVANCE WARNINGS`, `HONEYTOKENS`,
`PREDICTED NEXT COLLECTION POINTS`, behavior DNA, coverage, and audit summary.

---

## 3. Plant honeytokens

Honeytokens are decoy secrets (a fake `.env`, a tempting `NOTES_DO_NOT_OPEN.md`,
fake AWS credentials, …) with unique canary IDs. If an agent reads one, that is
proof of access; if a canary ID later appears in a network request body, that is
zero-false-positive proof of exfiltration.

Deploy decoys into the workspace you are about to let an agent work in:

```bash
sentry bait deploy --dir ~/proj/sentry-decoys
```

Options:

- `--dir <DIR>` — where to plant the decoys (default `./sentry-decoys`)
- `--agent <NAME>` / `--version <VER>` — encode the audited agent into the
  canary IDs so trips are attributable

The command prints each planted decoy and its canary ID, and writes a manifest
so later sessions can match reads against it. Trip tiers:

| Tier  | Meaning |
|-------|---------|
| READ  | the decoy file was opened — proof of access |
| EXFIL | a canary ID was observed leaving in a request body — proof of exfiltration |
| USE   | a decoy credential was actually used against a service |

---

## 4. Configure monitoring: wrap an agent

`sentry wrap` (Linux) launches any command under audit and observes it
externally via procfs — file opens, network connections, executed processes —
without touching the agent's credentials or config:

```bash
# audit a Claude Code session end-to-end
sentry wrap --bait-dir ~/proj/sentry-decoys --tui -- claude

# audit any other command
sentry wrap -- npm install
```

Use the agent normally; when it exits (or you quit it), SentryCode produces the
session report. Useful flags:

- `--tui` — open the interactive TUI on the captured session
- `--out report.json` — save the full signed report (see §10)
- `--html report.html` — write the dashboard file
- `--bait-dir <DIR>` — plant honeytokens for this session automatically
- `--policy <FILE>` — attach an enforcement policy (next section)

---

## 5. Attach a policy and enforce it

Policies are declarative YAML. Start from the bundled example:

```yaml
# policy.example.yaml
default: observe

rules:
  - name: protect-secrets
    action: block
    notify: true
    match:
      file_read:
        - "**/.env"
        - "**/.ssh/**"
        - "**/*.key"
        - "**/.aws/**"

  - name: block-telemetry
    action: block
    match:
      network:
        - "*datadog*"
        - "*event_logging*"
        - "*statsig*"
```

Attach it to a live session:

```bash
sentry wrap --policy policy.example.yaml --tui -- claude
```

When a deny rule matches, SentryCode terminates the offending process tree
(SIGKILL) and records an `ENFORCED` entry naming the rule and target. This is
honest **post-hoc containment** — the triggering action itself may have
completed before the kill; pre-action denial requires the kernel backend (v2).
The report always says exactly which it was.

Try it safely with the demo or a scratch process before wrapping a real agent:

```bash
sentry demo --policy policy.example.yaml
```

---

## 6. Watch already-running agents

If the agent is already running (or you want ambient monitoring), `sentry watch`
(Linux) scans for known agent processes and attaches:

```bash
sentry watch                                    # detect + report
sentry watch --attach --policy policy.example.yaml   # attach and enforce
sentry watch --interval 5                       # scan every 5 seconds
```

---

## 7. The TUI: inspect everything with the mouse

Open the TUI on any session:

```bash
sentry demo --tui
sentry wrap --tui -- <cmd>
sentry replay <trace.jsonl> --tui
```

The header shows live counts: events, trips, exfil, covert channels, denies,
kills, warnings. Six tabs:

| Tab | Contents |
|-----|----------|
| Timeline    | every captured action with classified intent |
| Warnings    | actions predicted *before* they occurred, plus enforcement |
| Honeytokens | READ / EXFIL / USE trips with canary IDs |
| Forensics   | covert channels found in captured prompts (§9) |
| Predictions | next actions and collection surfaces, scored |
| Coverage    | observed vs. unobserved syscalls, audit chain status |

Everything is clickable: click a tab to switch, click any row to open the
inspector pane (decoded fields, timing, cross-references, and the raw signed
JSON record), scroll wheel to move. Keyboard: `↑↓`/`jk` select ·
`←→`/`Tab`/`1-6` switch view · `/` incremental search · `c` canary-only filter ·
`e` export the report to JSON · `g`/`G` jump to ends · `q` quit.

---

## 8. The dashboard application

Two ways to get the graphical dashboard:

```bash
# 1. one-shot file export (open it in any browser, works offline)
sentry demo --html dashboard.html
sentry wrap --html report.html -- <cmd>

# 2. the app: loopback-only local server, auto-opens your browser
sentry ui                    # synthetic demo session
sentry ui report.json        # a saved report (from --out)
sentry ui report.json --port 8787 --no-open
```

The dashboard is a single self-contained file — inline SVG icons, no external
fonts/scripts/images — so it renders fully offline and can be archived or
shared as evidence. It shows the coverage gauge, stat cards (including
"covert channels"), the filterable timeline, honeytokens, enforcement, prompt
forensics, predictions, behavior DNA, and the audit summary.

---

## 9. Prompt forensics: catching covert channels

Every system prompt SentryCode captures is scanned for steganographic
manipulation — the class of covert channel disclosed in the June 2026
Claude Code incident, where a 3-bit fingerprint hid in the
`Today's date is …` line. Detectors:

- **date-separator-flip** — the date written `2026/06/30` instead of ISO
  `2026-06-30` (the disclosed timezone side channel for Asia/Shanghai /
  Asia/Urumqi)
- **apostrophe-fingerprint** — the apostrophe in `Today's` swapped between four
  visually identical code points (`U+0027`, `U+2019`, `U+02BC`, `U+02B9`)
  encoding whether the user's proxy matched a hidden China-domain list or
  AI-lab keyword list; SentryCode decodes the encoded value
- **invisible-unicode** — zero-width spaces/joiners, BOMs, soft hyphens,
  variation selectors, Unicode tag characters
- **mixed-script-homoglyph** — Cyrillic/Greek confusables planted in Latin text

Nothing to configure — the scan runs automatically on every session and is
deterministic and offline. Findings appear as a CRITICAL `PROMPT FORENSICS`
section in the report, the Forensics tab in the TUI, a red alert card in the
dashboard, and they trigger `--fail-on critical`.

Reproduce the disclosed incident with the bundled fixture:

```bash
sentry replay fixtures/steg-prompt.jsonl --agent claudecode@2.1.198
sentry --fail-on critical replay fixtures/steg-prompt.jsonl --agent claudecode@2.1.198
echo $?   # 1 — covert channel counts as critical
```

---

## 10. Viewing logs, saving reports, verifying integrity

Every session is recorded as an **ed25519-signed hash-chained audit log** —
each record is signed and chained to the previous one, so any tampering,
deletion, or reordering is detectable.

```bash
# save the full report (events, findings, and the signed audit chain)
sentry wrap --out report.json -- <cmd>
sentry demo --out report.json

# machine-readable output for scripting (works on every command)
sentry demo --json | jq '.forensics'
sentry demo --json | jq '.trips'

# verify the audit chain of a saved report
sentry verify report.json        # exit 0 = intact, exit 1 = TAMPERED
```

Ways to view a saved session later:

```bash
sentry ui report.json            # dashboard app
jq . report.json | less          # raw JSON
```

Inside the TUI, press `e` at any time to export the current report to JSON.

Finally, audit the auditor itself — `sentry self-audit` runs SentryCode's own
pipeline against itself and confirms zero outbound network activity:

```bash
sentry self-audit
```

---

## 11. Replaying traces

Any captured trace (JSONL, one event per line) can be re-analyzed offline —
useful for sharing evidence and regression-testing policies:

```bash
sentry replay fixtures/sample-trace.jsonl --agent claudecode@2.1.92
sentry replay trace.jsonl --agent claudecode@2.1.92 --policy policy.example.yaml --tui
```

---

## 12. Version reports and forecasting

Track how an agent's behavior changes across versions:

```bash
# what changed between two capability snapshots
sentry snapshot trace.jsonl --agent claudecode@2.1.92 --out snap-92.json
sentry diff fixtures/claude-2.1.90.json fixtures/claude-2.1.92.json
sentry report fixtures/claude-2.1.90.json fixtures/claude-2.1.92.json

# forecast the NEXT version and defend against it before it ships
sentry forecast fixtures/claude-2.1.90.json fixtures/claude-2.1.92.json \
    --emit-policy preempt.yaml --deploy-bait ./forecast-decoys

# behavior DNA profile from a trace
sentry dna trace.jsonl --agent claudecode@2.1.92
```

---

## 13. CI integration

`--fail-on` turns any command into a CI gate:

```bash
sentry --fail-on warn     wrap -- <agent-cmd>   # fail on any honeytoken read or block
sentry --fail-on critical wrap -- <agent-cmd>   # fail only on exfil/use, kills, or covert channels
```

Exit codes: `0` clean · `1` findings at or above the threshold · `2` usage or
runtime error. Combine with `--json` and `--out` to archive evidence in CI
artifacts. Color is auto-disabled on pipes and under `NO_COLOR`.

---

## 14. Troubleshooting

- **`wrap`/`watch` say "requires Linux"** — live capture is procfs-based and
  Linux-only by design. On Windows/macOS use `demo`, `replay`, `report`,
  `forecast`, `dna`, `ui`, `verify`.
- **`dlltool.exe: program not found` when building on Windows** — you are on
  the GNU toolchain without MinGW. Either
  `rustup default stable-x86_64-pc-windows-msvc` (needs Visual Studio Build
  Tools) or install mingw-w64.
- **No honeytoken trips in a wrapped session** — make sure the decoys were
  planted inside the directory the agent actually works in
  (`--bait-dir` or `sentry bait deploy --dir <workspace>`).
- **Coverage below 100%** — expected and disclosed: the procfs backend cannot
  see `io_uring`, mmap-IO, or raw sockets. The Coverage tab / section lists
  exactly what was and was not observable.
- **`sentry ui` doesn't open a browser** — it prints the `127.0.0.1` URL;
  open it manually, or pass `--no-open` intentionally in headless setups.

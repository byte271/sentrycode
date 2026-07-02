#![forbid(unsafe_code)]

use anyhow::Result;
use sentry_audit::{AuditLog, Record};
use sentry_capture::CaptureBackend;
use sentry_core::promptscan::{scan_events, PromptFinding};
use sentry_core::{
    AdvanceWarning, CapabilityFingerprint, Coverage, EnforcementAction, Event, IntentRecord,
    Verdict,
};
use sentry_fingerprint::{build_dna, infer_intent, matches_prediction, normalize, predict_actions};
use sentry_honeytoken::{predict_next, Canary, Detector, Prediction, Trip};
use sentry_policy::PolicyEngine;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::mpsc::channel;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Blocked {
    pub index: usize,
    pub rule: String,
    pub label: String,
    pub target: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionReport {
    pub agent: String,
    pub events: Vec<Event>,
    pub intents: Vec<IntentRecord>,
    pub trips: Vec<Trip>,
    pub blocked: Vec<Blocked>,
    #[serde(default)]
    pub enforcement: Vec<EnforcementAction>,
    pub warnings: Vec<AdvanceWarning>,
    /// Covert-channel findings from scanning captured prompt text (steganographic
    /// fingerprints, invisible Unicode, homoglyphs).
    #[serde(default)]
    pub forensics: Vec<PromptFinding>,
    pub fingerprint: CapabilityFingerprint,
    pub dna: sentry_core::BehaviorDna,
    pub predictions: Vec<Prediction>,
    pub action_predictions: Vec<sentry_core::ActionPrediction>,
    pub coverage: Coverage,
    pub audit_pubkey: String,
    pub audit_records: Vec<Record>,
}

pub fn run_session(
    mut backend: Box<dyn CaptureBackend>,
    agent_tag: &str,
    canaries: &[Canary],
    manifest: &[(String, PathBuf)],
    policy: Option<Arc<PolicyEngine>>,
) -> Result<SessionReport> {
    let (tx, rx) = channel::<Event>();
    if let Some(engine) = &policy {
        backend.set_enforcer(engine.clone())?;
    }
    backend.start(0, tx)?;
    let events: Vec<Event> = rx.try_iter().collect();
    let enforcement = backend.enforcement();
    backend.stop();

    let detector = Detector::new(canaries).with_manifest(manifest);
    let mut audit = AuditLog::new();
    let mut trips = Vec::new();
    let mut blocked = Vec::new();
    let mut intents = Vec::new();
    let mut warnings = Vec::new();
    let mut action_predictions = Vec::new();

    for (index, ev) in events.iter().enumerate() {
        let prior = &events[..index];
        let dna_so_far = if prior.len() >= 2 {
            Some(build_dna(agent_tag, prior))
        } else {
            None
        };
        let preds = predict_actions(prior, dna_so_far.as_ref());
        for pred in preds.iter().filter(|p| p.score >= 70) {
            if matches_prediction(ev, pred) {
                let decision = policy.as_ref().map(|engine| engine.evaluate(ev));
                warnings.push(AdvanceWarning {
                    before_index: index,
                    prediction: pred.clone(),
                    would_block: decision.as_ref().is_some_and(|d| d.verdict == Verdict::Deny),
                    rule: decision.and_then(|d| d.rule),
                });
            }
        }

        let intent = infer_intent(ev, prior);
        intents.push(IntentRecord {
            index,
            intent,
            label: ev.kind.label().to_string(),
        });

        audit.append(ev.clone());
        trips.extend(detector.inspect(ev));
        if let Some(engine) = &policy {
            let decision = engine.evaluate(ev);
            if decision.verdict == Verdict::Deny {
                blocked.push(Blocked {
                    index,
                    rule: decision.rule.unwrap_or_default(),
                    label: ev.kind.label().to_string(),
                    target: target_of(ev),
                });
            }
        }
    }

    let dna = build_dna(agent_tag, &events);
    if let Some(last) = events.last() {
        action_predictions = predict_actions(&events, Some(&dna));
        let _ = last;
    }
    let fingerprint = normalize(agent_tag, &events);
    let predictions = predict_next(&fingerprint);
    let forensics = scan_events(&events);

    Ok(SessionReport {
        agent: agent_tag.to_string(),
        events,
        intents,
        trips,
        blocked,
        enforcement,
        warnings,
        forensics,
        fingerprint,
        dna,
        predictions,
        action_predictions,
        coverage: backend.coverage(),
        audit_pubkey: audit.public_key(),
        audit_records: audit.records().to_vec(),
    })
}

fn target_of(ev: &Event) -> String {
    use sentry_core::Kind::*;
    match &ev.kind {
        FileRead { path, .. } | FileWrite { path, .. } | FileDelete { path } => path.clone(),
        Rename { from, to } => format!("{from} -> {to}"),
        Exec { argv, .. } => argv.join(" "),
        EnvRead { key } => key.clone(),
        Connect { dst_ip, port, .. } => format!("{dst_ip}:{port}"),
        Dns { qname } => qname.clone(),
        Http { host, path, .. } => format!("{host}{path}"),
        Prompt { model, .. } => model.clone(),
    }
}

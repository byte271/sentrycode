#![forbid(unsafe_code)]

use anyhow::{anyhow, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sentry_core::Event;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    pub index: u64,
    pub event: Event,
    pub prev: String,
    pub hash: String,
    pub sig: String,
}

pub struct AuditLog {
    key: SigningKey,
    records: Vec<Record>,
    prev: [u8; 32],
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditLog {
    pub fn new() -> Self {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).expect("system entropy source is available");
        Self {
            key: SigningKey::from_bytes(&seed),
            records: Vec::new(),
            prev: [0u8; 32],
        }
    }

    pub fn public_key(&self) -> String {
        hex(self.key.verifying_key().as_bytes())
    }

    pub fn append(&mut self, event: Event) -> &Record {
        let bytes = serde_json::to_vec(&event).expect("event serializes");
        let hash = chain_hash(&self.prev, &bytes);
        let sig = self.key.sign(&hash);
        let record = Record {
            index: self.records.len() as u64,
            event,
            prev: hex(&self.prev),
            hash: hex(&hash),
            sig: hex(&sig.to_bytes()),
        };
        self.prev = hash;
        self.records.push(record);
        self.records.last().expect("just pushed")
    }

    pub fn records(&self) -> &[Record] {
        &self.records
    }
}

pub fn chain_hash(prev: &[u8; 32], event_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(event_bytes);
    h.finalize().into()
}

pub struct Verification {
    pub ok: bool,
    pub failed_index: Option<u64>,
}

pub fn verify(records: &[Record], public_key_hex: &str) -> Result<Verification> {
    let vk = verifying_key(public_key_hex)?;
    let mut prev = [0u8; 32];
    for rec in records {
        let bytes = serde_json::to_vec(&rec.event)?;
        let hash = chain_hash(&prev, &bytes);
        if hex(&hash) != rec.hash || hex(&prev) != rec.prev {
            return Ok(Verification { ok: false, failed_index: Some(rec.index) });
        }
        let sig = Signature::from_slice(&unhex(&rec.sig)?)?;
        if vk.verify(&hash, &sig).is_err() {
            return Ok(Verification { ok: false, failed_index: Some(rec.index) });
        }
        prev = hash;
    }
    Ok(Verification { ok: true, failed_index: None })
}

fn verifying_key(hexstr: &str) -> Result<VerifyingKey> {
    let bytes = unhex(hexstr)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| anyhow!("public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| anyhow!("invalid public key: {e}"))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err(anyhow!("odd-length hex string"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow!("bad hex: {e}")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry_core::{AgentRef, Kind};

    fn ev(n: u64) -> Event {
        Event { ts_ns: n, pid: 1, ppid: 0, agent: AgentRef { name: "a".into(), version: "1".into(), session: "s".into() }, span: n, kind: Kind::EnvRead { key: "K".into() } }
    }

    #[test]
    fn valid_chain_verifies() {
        let mut log = AuditLog::new();
        for i in 0..4 {
            log.append(ev(i));
        }
        assert!(verify(log.records(), &log.public_key()).unwrap().ok);
    }

    #[test]
    fn tampered_record_is_pinpointed() {
        let mut log = AuditLog::new();
        for i in 0..4 {
            log.append(ev(i));
        }
        let pk = log.public_key();
        let mut recs = log.records().to_vec();
        recs[2].event = ev(9999);
        let v = verify(&recs, &pk).unwrap();
        assert!(!v.ok);
        assert_eq!(v.failed_index, Some(2));
    }
}

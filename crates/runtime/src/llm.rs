//! Nonblocking caf:llm/v1 mailbox. The embedding host owns networking,
//! consent and receipts; the runtime never exposes endpoint configuration.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Request byte limit, shared with the Web adapter.
pub const REQUEST_MAX: usize = 32768;
/// Output buffer size required by exchange (no repeated-submit retry).
pub const RESPONSE_MAX: usize = 131072;

/// Public, non-secret model announcement supplied by the host.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backend {
    /// Local or cloud.
    pub tier: String,
    /// Provider model identifier.
    pub model: String,
    /// Provider-reported immutable identifier, when available.
    pub digest: Option<String>,
}

/// A bounded request ready for host consent and dispatch.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generation {
    /// auto, local or cloud; never an endpoint.
    pub model_hint: String,
    /// Untrusted component text.
    pub prompt: String,
    /// Output ceiling (1..=1024).
    pub max_tokens: u32,
    /// Sampling parameter (0..=2).
    pub temperature: f64,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Command {
    Discover {},
    Submit {
        model_hint: String,
        prompt: String,
        max_tokens: u32,
        temperature: f64,
    },
    Poll {
        id: u32,
    },
    Cancel {
        id: u32,
    },
}

/// Session-local queue; the embedding host must not reuse it across artifacts.
#[derive(Default)]
pub struct Mailbox {
    backends: Vec<Backend>,
    tasks: BTreeMap<u32, Value>,
    pending: Vec<(u32, Generation)>,
    cancelled: Vec<u32>,
    next: u32,
}
impl Mailbox {
    /// Advertise host-managed models. This does NOT grant permission to send.
    pub fn announce(&mut self, backends: Vec<Backend>) {
        self.backends = backends
            .into_iter()
            .filter(|b| {
                matches!(b.tier.as_str(), "local" | "cloud")
                    && b.model.len() <= 256
                    && b.digest.as_ref().is_none_or(|d| d.len() <= 256)
            })
            .take(16)
            .collect();
    }
    /// Drain requests for host-side authorization and asynchronous transport.
    pub fn take_pending(&mut self) -> Vec<(u32, Generation)> {
        std::mem::take(&mut self.pending)
    }
    /// Drain cancellations; abort corresponding provider requests in the host.
    pub fn take_cancelled(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.cancelled)
    }
    /// Complete an outstanding request after consent, sanitization and signing.
    /// A late completion after cancellation is discarded.
    pub fn complete(&mut self, id: u32, result: Value) -> bool {
        let valid = matches!(
            result["status"].as_str(),
            Some(
                "completed"
                    | "denied"
                    | "unavailable"
                    | "error"
                    | "cancelled"
                    | "limit"
                    | "invalid"
            )
        );
        if !valid || serde_json::to_vec(&result).map_or(true, |b| b.len() > RESPONSE_MAX) {
            return false;
        }
        if self
            .tasks
            .get(&id)
            .is_some_and(|v| v["status"] == "pending")
        {
            self.tasks.insert(id, result);
            true
        } else {
            false
        }
    }
    /// Cancel all tasks; embedding hosts must also abort their network requests.
    pub fn revoke(&mut self) {
        for (id, value) in &mut self.tasks {
            if value["status"] == "pending" {
                *value = json!({"status":"cancelled"});
                self.cancelled.push(*id);
            }
        }
        self.pending.clear();
    }
    /// Interpret one guest request without blocking or doing ambient I/O.
    pub fn exchange(&mut self, bytes: &[u8]) -> Vec<u8> {
        let result = if bytes.len() > REQUEST_MAX {
            json!({"status":"invalid"})
        } else {
            match serde_json::from_slice::<Command>(bytes) {
                Ok(Command::Discover {}) => {
                    json!({"status":"ready","protocol":"caf:llm@1","backends":self.backends})
                }
                Ok(Command::Submit {
                    model_hint,
                    prompt,
                    max_tokens,
                    temperature,
                }) => {
                    if !matches!(model_hint.as_str(), "auto" | "local" | "cloud")
                        || prompt.is_empty()
                        || prompt.len() > 16384
                        || !(1..=1024).contains(&max_tokens)
                        || !temperature.is_finite()
                        || !(0.0..=2.0).contains(&temperature)
                    {
                        json!({"status":"invalid"})
                    } else if !self
                        .backends
                        .iter()
                        .any(|b| model_hint == "auto" || b.tier == model_hint)
                    {
                        json!({"status":"unavailable"})
                    } else if self.next >= 128
                        || self
                            .tasks
                            .values()
                            .filter(|v| v["status"] == "pending")
                            .count()
                            >= 2
                    {
                        json!({"status":"limit"})
                    } else {
                        self.next += 1;
                        let id = self.next;
                        let result = json!({"status":"pending","id":id});
                        self.tasks.insert(id, result.clone());
                        self.pending.push((
                            id,
                            Generation {
                                model_hint,
                                prompt,
                                max_tokens,
                                temperature,
                            },
                        ));
                        result
                    }
                }
                Ok(Command::Poll { id }) => self
                    .tasks
                    .get(&id)
                    .cloned()
                    .unwrap_or(json!({"status":"unknown"})),
                Ok(Command::Cancel { id }) => {
                    if self
                        .tasks
                        .get(&id)
                        .is_some_and(|v| v["status"] == "pending")
                    {
                        self.tasks.insert(id, json!({"status":"cancelled","id":id}));
                        self.pending.retain(|(i, _)| *i != id);
                        self.cancelled.push(id);
                    }
                    self.tasks
                        .get(&id)
                        .cloned()
                        .unwrap_or(json!({"status":"unknown"}))
                }
                Err(_) => json!({"status":"invalid"}),
            }
        };
        serde_json::to_vec(&result).unwrap_or_else(|_| b"{\"status\":\"error\"}".to_vec())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn shared_web_protocol_vectors() {
        let vectors: Vec<Value> =
            serde_json::from_str(include_str!("../../../doc/spec/llm-vectors.json")).unwrap();
        for vector in vectors {
            let mut mailbox = Mailbox::default();
            mailbox.announce(vec![Backend {
                tier: "local".into(),
                model: "test".into(),
                digest: None,
            }]);
            let request = serde_json::to_vec(&vector["command"]).unwrap();
            let response: Value = serde_json::from_slice(&mailbox.exchange(&request)).unwrap();
            assert_eq!(
                response["status"], vector["status"],
                "{}",
                vector["command"]
            );
        }
    }

    #[test]
    fn deny_no_backend_bound_queue_cancel_and_discard_late_response() {
        let mut m = Mailbox::default();
        let q=br#"{"op":"submit","model_hint":"auto","prompt":"hello","max_tokens":64,"temperature":0}"#;
        assert_eq!(m.exchange(q), br#"{"status":"unavailable"}"#);
        m.announce(vec![Backend {
            tier: "local".into(),
            model: "test".into(),
            digest: None,
        }]);
        m.exchange(q);
        m.exchange(q);
        assert_eq!(m.exchange(q), br#"{"status":"limit"}"#);
        assert_eq!(m.take_pending().len(), 2);
        m.exchange(br#"{"op":"cancel","id":1}"#);
        assert!(!m.complete(1, json!({"status":"completed","text":"late"})));
        assert!(m.complete(2, json!({"status":"denied"})));
        assert_eq!(
            m.exchange(br#"{"op":"poll","id":2}"#),
            br#"{"status":"denied"}"#
        );
        assert_eq!(
            m.exchange(br#"{"op":"discover","url":"http://evil"}"#),
            br#"{"status":"invalid"}"#
        );
    }
}

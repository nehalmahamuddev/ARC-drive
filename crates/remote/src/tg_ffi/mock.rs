//! In-memory [`TdJsonTransport`] mock for deterministic protocol unit tests.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};

use parking_lot::Mutex;
use serde_json::Value;

use crate::tg_ffi::error::{TdError, TdResult};
use crate::tg_ffi::transport::{ClientId, TdJsonTransport};

/// Callback invoked by [`MockTdJson`] when a request arrives via `send`.
///
/// The handler receives the parsed request JSON (including `@type` and `@extra`) and returns zero
/// or more JSON responses/updates to enqueue onto the mock's incoming receive queue.
pub type MockHandler = Arc<dyn Fn(&Value) -> Vec<Value> + Send + Sync>;

/// In-memory implementation of [`TdJsonTransport`] for unit tests.
///
/// Supports:
/// - Registering per-method (`@type`) scripted response queues or dynamic handler closures
/// - Enqueuing unsolicited updates (e.g. `updateAuthorizationState`)
/// - Recording every sent request and synchronous `execute` call for assertions
pub struct MockTdJson {
    next_client_id: AtomicI32,
    state: Mutex<MockState>,
}

struct MockState {
    incoming: VecDeque<String>,
    sent: Vec<(ClientId, Value)>,
    executed: Vec<Value>,
    scripted: HashMap<String, VecDeque<Value>>,
    execute_scripted: HashMap<String, VecDeque<Value>>,
    handler: Option<MockHandler>,
}

impl Default for MockTdJson {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for MockTdJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.state.lock();
        f.debug_struct("MockTdJson")
            .field("sent_count", &guard.sent.len())
            .field("incoming_count", &guard.incoming.len())
            .finish_non_exhaustive()
    }
}

impl MockTdJson {
    /// Creates an empty mock transport starting at client ID `1`.
    pub fn new() -> Self {
        Self {
            next_client_id: AtomicI32::new(1),
            state: Mutex::new(MockState {
                incoming: VecDeque::new(),
                sent: Vec::new(),
                executed: Vec::new(),
                scripted: HashMap::new(),
                execute_scripted: HashMap::new(),
                handler: None,
            }),
        }
    }

    /// Registers a scripted response to be returned (with `@extra` and `@client_id` automatically
    /// echoed) the next time a request with `@type == method` is sent.
    ///
    /// Multiple responses for the same method are consumed in FIFO order.
    pub fn push_response(&self, method: impl Into<String>, response: Value) {
        let mut guard = self.state.lock();
        guard
            .scripted
            .entry(method.into())
            .or_default()
            .push_back(response);
    }

    /// Registers a scripted synchronous response for `execute` calls matching `@type == method`.
    pub fn push_execute_response(&self, method: impl Into<String>, response: Value) {
        let mut guard = self.state.lock();
        guard
            .execute_scripted
            .entry(method.into())
            .or_default()
            .push_back(response);
    }

    /// Enqueues an unsolicited JSON update or response directly into the incoming queue.
    pub fn push_update(&self, update: Value) {
        let serialized = update.to_string();
        let mut guard = self.state.lock();
        guard.incoming.push_back(serialized);
    }

    /// Installs a custom dynamic handler for requests that do not have a scripted response.
    ///
    /// Note: The handler is responsible for copying `@extra` onto response messages if it wants
    /// `TdClient` to correlate them (or return updates without `@extra`).
    pub fn set_handler(&self, handler: MockHandler) {
        let mut guard = self.state.lock();
        guard.handler = Some(handler);
    }

    /// Returns a snapshot of all requests passed to `send`.
    pub fn sent_requests(&self) -> Vec<(ClientId, Value)> {
        let guard = self.state.lock();
        guard.sent.clone()
    }

    /// Returns a snapshot of all requests passed to `execute`.
    pub fn executed_requests(&self) -> Vec<Value> {
        let guard = self.state.lock();
        guard.executed.clone()
    }
}

impl TdJsonTransport for MockTdJson {
    fn create_client_id(&self) -> TdResult<ClientId> {
        Ok(self.next_client_id.fetch_add(1, Ordering::Relaxed))
    }

    fn send(&self, client_id: ClientId, request_json: &str) -> TdResult<()> {
        let parsed: Value = serde_json::from_str(request_json)?;
        let method = parsed
            .get("@type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let extra = parsed.get("@extra").cloned();

        let handler = {
            let mut guard = self.state.lock();
            guard.sent.push((client_id, parsed.clone()));

            if let Some(queue) = guard.scripted.get_mut(&method)
                && let Some(mut resp) = queue.pop_front()
            {
                attach_correlation(&mut resp, client_id, extra.as_ref());
                guard.incoming.push_back(resp.to_string());
                return Ok(());
            }

            guard.handler.as_ref().map(Arc::clone)
        };

        if let Some(handler) = handler {
            let responses = handler(&parsed);
            let mut guard = self.state.lock();
            for mut resp in responses {
                if resp.get("@client_id").is_none()
                    && let Some(obj) = resp.as_object_mut()
                {
                    obj.insert("@client_id".to_owned(), Value::from(client_id));
                }
                guard.incoming.push_back(resp.to_string());
            }
        }

        Ok(())
    }

    fn receive(&self, _timeout_secs: f64) -> TdResult<Option<String>> {
        let mut guard = self.state.lock();
        Ok(guard.incoming.pop_front())
    }

    fn execute(&self, request_json: &str) -> TdResult<Option<String>> {
        let parsed: Value = serde_json::from_str(request_json).map_err(TdError::Json)?;
        let method = parsed
            .get("@type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();

        let mut guard = self.state.lock();
        guard.executed.push(parsed);
        let resp = guard
            .execute_scripted
            .get_mut(&method)
            .and_then(VecDeque::pop_front)
            .map(|v| v.to_string());
        drop(guard);
        Ok(resp)
    }
}

fn attach_correlation(resp: &mut Value, client_id: ClientId, extra: Option<&Value>) {
    if let Some(obj) = resp.as_object_mut() {
        obj.entry("@client_id".to_owned())
            .or_insert_with(|| Value::from(client_id));
        if let Some(extra_val) = extra {
            obj.entry("@extra".to_owned())
                .or_insert_with(|| extra_val.clone());
        }
    }
}

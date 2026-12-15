//! Transport abstraction over TDLib's JSON C FFI.

use crate::tg_ffi::error::TdResult;

/// Opaque client identifier returned by `td_create_client_id`.
pub type ClientId = i32;

/// Abstraction over TDLib's four JSON C FFI entry points (`td_create_client_id`, `td_send`,
/// `td_receive`, `td_execute`) per ADR-0004.
///
/// Production code uses [`crate::tg_ffi::DynamicTdJson`], while unit and integration tests inject
/// [`crate::tg_ffi::MockTdJson`] to exercise the protocol layer deterministically without a native
/// library or live Telegram connection.
pub trait TdJsonTransport: Send + Sync {
    /// Allocates a new TDLib client instance (`td_create_client_id`).
    fn create_client_id(&self) -> TdResult<ClientId>;

    /// Sends a JSON request asynchronously to `client_id` (`td_send`).
    fn send(&self, client_id: ClientId, request_json: &str) -> TdResult<()>;

    /// Waits up to `timeout_secs` for the next incoming update or response JSON (`td_receive`).
    ///
    /// Returns `Ok(None)` when the timeout expires without receiving a message.
    fn receive(&self, timeout_secs: f64) -> TdResult<Option<String>>;

    /// Executes a synchronous TDLib JSON request (`td_execute`).
    ///
    /// Returns `Ok(None)` if TDLib returned a NULL pointer.
    fn execute(&self, request_json: &str) -> TdResult<Option<String>>;
}

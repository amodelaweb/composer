//! Composer's built-in protocol drivers. Each implements `composer_sdk::Driver` and nothing
//! else: Composer core adds authorization, validation, approvals and the audit trail around it.

use std::sync::Arc;

use composer_sdk::Driver;

pub mod cli;
pub mod mcp;
pub mod openapi;
pub mod probe;
mod sse;

/// The built-in drivers, in the order detection tries them.
pub fn builtin() -> Vec<Arc<dyn Driver>> {
    vec![Arc::new(mcp::Mcp), Arc::new(openapi::OpenApi), Arc::new(cli::Cli)]
}

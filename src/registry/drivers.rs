//! The protocol drivers this Composer knows. The registry picks the one that accepts an
//! upstream; it holds no protocol code of its own.

use std::sync::Arc;

use composer_sdk::{Config, Detected, Driver};

/// The drivers in the order detection tries them.
pub fn all() -> Vec<Arc<dyn Driver>> {
    composer_extensions::builtin()
}

/// The driver for an upstream section.
pub fn for_config(config: &Config) -> anyhow::Result<Arc<dyn Driver>> {
    let mut accepting = all().into_iter().filter(|d| d.accepts(config));
    match (accepting.next(), accepting.next()) {
        (Some(d), None) => Ok(d),
        _ => anyhow::bail!("upstream needs exactly one of url, command, openapi or cli"),
    }
}

/// What `input` (a URL or a command) is, asking each driver in turn.
pub async fn detect(input: &str) -> Detected {
    composer_extensions::probe::detect(input, &all()).await
}

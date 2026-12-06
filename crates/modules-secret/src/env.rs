//! Package `env` is a `Secrets` provider backed by process environment variables.
//! A reference like `"postgres-creds/dsn"` maps to `POSTGRES_CREDS_DSN`.

use async_trait::async_trait;

use crate::{Result, Secret, SecretError, Secrets};

/// `Provider` reads secrets from environment variables.
#[derive(Debug, Clone, Default)]
pub struct Provider;

impl Provider {
    pub const fn new() -> Self {
        Self
    }
}

/// Converts a secret reference to an environment variable name:
/// upper-cased, with `'-'`, `'/'`, and `'.'` replaced by `'_'`.
pub fn env_key(reference: &str) -> String {
    reference
        .chars()
        .map(|c| match c {
            '-' | '/' | '.' => '_',
            other => other.to_ascii_uppercase(),
        })
        .collect()
}

#[async_trait]
impl Secrets for Provider {
    async fn read(&self, reference: &str) -> Result<Secret> {
        let key = env_key(reference);
        match std::env::var(&key) {
            Ok(v) => Ok(Secret {
                tenant: String::new(),
                value: v.into_bytes(),
                meta: std::collections::HashMap::new(),
            }),
            Err(_) => Err(SecretError::NotFoundWithContext(format!(
                "env: {reference:?} ({key}) not set"
            ))),
        }
    }

    async fn write(&self, _reference: &str, _secret: Secret) -> Result<()> {
        Err(SecretError::ReadOnly)
    }

    async fn delete(&self, _reference: &str) -> Result<()> {
        Err(SecretError::ReadOnly)
    }

    fn name(&self) -> &'static str {
        "env"
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_env_provider_and_key() {
        assert_eq!(env_key("postgres-creds/dsn.v1"), "POSTGRES_CREDS_DSN_V1");
        let p = Provider::new();
        assert_eq!(p.name(), "env");
        let err = p.read("nonexistent-secret/ref").await.unwrap_err();
        assert!(err.is_not_found());
        assert_eq!(
            p.write("any", Secret::default()).await.unwrap_err(),
            SecretError::ReadOnly
        );
        assert_eq!(p.delete("any").await.unwrap_err(), SecretError::ReadOnly);
    }
}

//! Package `modules-secret` defines the secret management contract across Galaxy-IO apps
//! (`galaxy-io/modules/secret`).

pub mod aws;
pub mod datastore;
pub mod env;
pub mod gcp;

use std::collections::HashMap;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SecretError {
    #[error("secret not found")]
    NotFound,
    #[error("{0}: secret not found")]
    NotFoundWithContext(String),
    #[error("env secret provider is read-only")]
    ReadOnly,
    #[error("refusing to modify an unmanaged secret")]
    Unmanaged,
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    Crypto(String),
    #[error("{0}")]
    Storage(String),
}

impl SecretError {
    pub const fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound | Self::NotFoundWithContext(_))
    }
}

pub type Result<T> = std::result::Result<T, SecretError>;

/// `Secret` is a secret value and its metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Secret {
    /// `tenant` owns the secret when the provider isolates by tenant.
    pub tenant: String,
    /// `value` is the raw secret bytes.
    pub value: Vec<u8>,
    /// `meta` is optional key-value metadata stored alongside the secret.
    pub meta: HashMap<String, String>,
}

/// `Secrets` is a secret backend that resolves opaque string references to values.
#[async_trait]
pub trait Secrets: Send + Sync {
    async fn read(&self, reference: &str) -> Result<Secret>;
    async fn write(&self, reference: &str, secret: Secret) -> Result<()>;
    async fn delete(&self, reference: &str) -> Result<()>;
    fn name(&self) -> &str;
}

/// `Rotator` updates an existing secret in place without changing its reference.
#[async_trait]
pub trait Rotator: Send + Sync {
    async fn rotate_secret(&self, reference: &str, secret: Secret) -> Result<()>;
}

/// `Scope` is the namespace of secret references an app mints for its tenants,
/// shaped `<prefix><tenant>/<rest>` with a single root segment (e.g. `"filament/"`, `"alchemy/"`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub prefix: String,
}

impl Scope {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
        }
    }

    /// Checks that `prefix` is a single segment ending in `'/'`.
    pub fn validate(&self) -> Result<()> {
        let root = self.root();
        if !self.prefix.ends_with('/') || root.is_empty() || root.contains('/') {
            return Err(SecretError::InvalidArgument(format!(
                "secret: scope prefix {:?} must be <root>/",
                self.prefix
            )));
        }
        Ok(())
    }

    /// Returns the scope's prefix without its trailing slash.
    pub fn root(&self) -> &str {
        self.prefix.strip_suffix('/').unwrap_or(&self.prefix)
    }

    /// Builds a scoped reference for `tenant` from the remaining path segments.
    pub fn ref_for(&self, tenant: &str, parts: &[&str]) -> String {
        format!("{}{}/{}", self.prefix, tenant, parts.join("/"))
    }

    /// Parses the owning tenant out of a scoped reference (`(Some(owner), true)`),
    /// or `(None, false)` for unscoped references.
    pub fn owner(&self, reference: &str) -> Result<(Option<String>, bool)> {
        let Some(rest) = reference.strip_prefix(&self.prefix) else {
            return Ok((None, false));
        };
        let Some((owner, tail)) = rest.split_once('/') else {
            return Err(SecretError::InvalidArgument(format!(
                "secret: malformed ref {reference:?}"
            )));
        };
        if owner.is_empty() || tail.is_empty() {
            return Err(SecretError::InvalidArgument(format!(
                "secret: malformed ref {reference:?}"
            )));
        }
        Ok((Some(owner.to_string()), true))
    }

    /// Confirms that `reference`, if scoped, belongs to `tenant`.
    pub fn check(&self, reference: &str, tenant: &str) -> Result<()> {
        let (owner, scoped) = self.owner(reference)?;
        if scoped && owner.as_deref() != Some(tenant) {
            return Err(SecretError::InvalidArgument(
                "secret: secret belongs to another tenant".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_scope() {
        let scope = Scope::new("filament/");
        let reference = scope.ref_for("tenant-a", &["conn", "token", "v1"]);
        assert_eq!(reference, "filament/tenant-a/conn/token/v1");
        let (owner, scoped) = scope.owner(&reference).unwrap();
        assert!(scoped);
        assert_eq!(owner.as_deref(), Some("tenant-a"));
        scope.check(&reference, "tenant-a").unwrap();
        assert!(scope.check(&reference, "tenant-b").is_err());
        scope.check("postgres-creds/dsn", "tenant-b").unwrap();

        for malformed in ["filament/", "filament/tenant-a", "filament//conn"] {
            assert!(scope.check(malformed, "tenant-a").is_err());
        }
    }

    #[test]
    fn test_scope_validate() {
        let cases = [
            ("filament/", true),
            ("alchemy/", true),
            ("", false),
            ("filament", false),
            ("/", false),
            ("a/b/", false),
        ];
        for (prefix, expected_ok) in cases {
            assert_eq!(Scope::new(prefix).validate().is_ok(), expected_ok);
        }
    }
}

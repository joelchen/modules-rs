//! Package `datastore` implements `Secrets` over the app's own datastore with AES-GCM encryption.

use std::collections::HashMap;
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use async_trait::async_trait;
use base64::Engine;
use rand::RngCore;

use crate::{Result, Rotator, Scope, Secret, SecretError, Secrets};

/// `Row` is one encrypted secret as the app stores it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Row {
    pub tenant: String,
    pub reference: String,
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub key_id: String,
    pub meta: Vec<u8>,
}

/// `Store` persists rows in the app's secrets table, unique on `(tenant, ref)` and on `ref`.
#[async_trait]
pub trait Store: Send + Sync {
    async fn put(&self, row: Row) -> Result<()>;
    async fn replace(&self, row: Row) -> Result<bool>;
    async fn get(&self, tenant: &str, reference: &str) -> Result<Row>;
    async fn delete(&self, tenant: &str, reference: &str) -> Result<()>;
}

enum CipherImpl {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
}

impl CipherImpl {
    fn from_key(key: &[u8]) -> Result<Self> {
        match key.len() {
            16 => {
                let cipher = Aes128Gcm::new_from_slice(key).map_err(|e| {
                    SecretError::InvalidArgument(format!("secret/datastore: key: {e}"))
                })?;
                Ok(Self::Aes128(Box::new(cipher)))
            }
            32 => {
                let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| {
                    SecretError::InvalidArgument(format!("secret/datastore: key: {e}"))
                })?;
                Ok(Self::Aes256(Box::new(cipher)))
            }
            other => Err(SecretError::InvalidArgument(format!(
                "secret/datastore: invalid AES key size {other}"
            ))),
        }
    }

    const fn nonce_size() -> usize {
        12
    }

    fn seal(&self, nonce_bytes: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        if nonce_bytes.len() != 12 {
            return Err(SecretError::Crypto("invalid nonce length".to_string()));
        }
        let nonce = Nonce::from_slice(nonce_bytes);
        match self {
            Self::Aes128(c) => c
                .encrypt(nonce, plaintext)
                .map_err(|e| SecretError::Crypto(format!("encrypt: {e}"))),
            Self::Aes256(c) => c
                .encrypt(nonce, plaintext)
                .map_err(|e| SecretError::Crypto(format!("encrypt: {e}"))),
        }
    }

    fn open(&self, nonce_bytes: &[u8], ciphertext: &[u8], reference: &str) -> Result<Vec<u8>> {
        if nonce_bytes.len() != 12 {
            return Err(SecretError::Crypto(format!(
                "secret/datastore: decrypt {reference:?}: invalid nonce length"
            )));
        }
        let nonce = Nonce::from_slice(nonce_bytes);
        match self {
            Self::Aes128(c) => c.decrypt(nonce, ciphertext).map_err(|e| {
                SecretError::Crypto(format!("secret/datastore: decrypt {reference:?}: {e}"))
            }),
            Self::Aes256(c) => c.decrypt(nonce, ciphertext).map_err(|e| {
                SecretError::Crypto(format!("secret/datastore: decrypt {reference:?}: {e}"))
            }),
        }
    }
}

/// `Provider` encrypts secret values with AES-GCM before handing them to `Store`.
pub struct Provider {
    store: Arc<dyn Store>,
    scope: Scope,
    key_id: String,
    cipher: CipherImpl,
    name: String,
}

impl Provider {
    /// Constructs a provider from `ENCRYPTION_KEY` (base64-encoded AES key)
    /// and `ENCRYPTION_KEY_ID` (defaults to `"default"`).
    pub fn new_from_env(store: Arc<dyn Store>, scope: Scope) -> Result<Self> {
        let encoded = std::env::var("ENCRYPTION_KEY").unwrap_or_default();
        if encoded.is_empty() {
            return Err(SecretError::InvalidArgument(
                "secret/datastore: ENCRYPTION_KEY is required".to_string(),
            ));
        }
        let key = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| {
                SecretError::InvalidArgument(format!(
                    "secret/datastore: ENCRYPTION_KEY must be base64: {e}"
                ))
            })?;
        let key_id = std::env::var("ENCRYPTION_KEY_ID")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_string());
        Self::new(store, scope, key_id, &key)
    }

    /// Constructs a provider. `key` must be 16 or 32 bytes.
    pub fn new(
        store: Arc<dyn Store>,
        scope: Scope,
        key_id: impl Into<String>,
        key: &[u8],
    ) -> Result<Self> {
        scope.validate()?;
        let cipher = CipherImpl::from_key(key)?;
        Ok(Self {
            store,
            scope,
            key_id: key_id.into(),
            cipher,
            name: "datastore".to_string(),
        })
    }

    /// Replaces the default `"datastore"` provider name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    async fn write_internal(&self, reference: &str, secret: Secret, rotate: bool) -> Result<()> {
        if secret.tenant.is_empty() {
            return Err(SecretError::InvalidArgument(
                "secret/datastore: tenant is required".to_string(),
            ));
        }
        self.scope.check(reference, &secret.tenant)?;
        let mut nonce = vec![0u8; CipherImpl::nonce_size()];
        rand::thread_rng().fill_bytes(&mut nonce);
        let meta = if secret.meta.is_empty() {
            b"null".to_vec()
        } else {
            serde_json::to_vec(&secret.meta).map_err(|e| {
                SecretError::Storage(format!("secret/datastore: marshal metadata: {e}"))
            })?
        };
        let ciphertext = self.cipher.seal(&nonce, &secret.value)?;
        let row = Row {
            tenant: secret.tenant,
            reference: reference.to_string(),
            ciphertext,
            nonce,
            key_id: self.key_id.clone(),
            meta,
        };
        if rotate {
            let found = self.store.replace(row).await?;
            if !found {
                return Err(SecretError::NotFound);
            }
        } else {
            self.store.put(row).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Secrets for Provider {
    async fn read(&self, reference: &str) -> Result<Secret> {
        let (owner, _) = self.scope.owner(reference)?;
        let row = self
            .store
            .get(owner.as_deref().unwrap_or(""), reference)
            .await
            .map_err(|e| {
                if e.is_not_found() {
                    SecretError::NotFoundWithContext(format!("read secret {reference:?}"))
                } else {
                    e
                }
            })?;
        let value = self.cipher.open(&row.nonce, &row.ciphertext, reference)?;
        let meta: HashMap<String, String> = if row.meta.is_empty() || row.meta == b"null" {
            HashMap::new()
        } else {
            serde_json::from_slice(&row.meta).map_err(|e| {
                SecretError::Storage(format!("secret/datastore: unmarshal metadata: {e}"))
            })?
        };
        Ok(Secret {
            tenant: row.tenant,
            value,
            meta,
        })
    }

    async fn write(&self, reference: &str, secret: Secret) -> Result<()> {
        self.write_internal(reference, secret, false).await
    }

    async fn delete(&self, reference: &str) -> Result<()> {
        let (owner, _) = self.scope.owner(reference)?;
        self.store
            .delete(owner.as_deref().unwrap_or(""), reference)
            .await
    }

    fn name(&self) -> &str {
        &self.name
    }
}

#[async_trait]
impl Rotator for Provider {
    async fn rotate_secret(&self, reference: &str, secret: Secret) -> Result<()> {
        self.write_internal(reference, secret, true).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::RwLock;

    #[derive(Default)]
    struct MemStore {
        rows: RwLock<HashMap<String, Row>>,
    }

    #[async_trait]
    impl Store for MemStore {
        async fn put(&self, row: Row) -> Result<()> {
            let mut rows = self.rows.write().unwrap();
            if let Some(old) = rows.get(&row.reference)
                && old.tenant != row.tenant
            {
                return Err(SecretError::Storage("unique ref violated".to_string()));
            }
            rows.insert(row.reference.clone(), row);
            Ok(())
        }

        async fn replace(&self, row: Row) -> Result<bool> {
            let mut rows = self.rows.write().unwrap();
            match rows.get(&row.reference) {
                Some(old) if old.tenant == row.tenant => {
                    rows.insert(row.reference.clone(), row);
                    Ok(true)
                }
                _ => Ok(false),
            }
        }

        async fn get(&self, tenant: &str, reference: &str) -> Result<Row> {
            let rows = self.rows.read().unwrap();
            match rows.get(reference) {
                Some(r) if tenant.is_empty() || r.tenant == tenant => Ok(r.clone()),
                _ => Err(SecretError::NotFound),
            }
        }

        async fn delete(&self, tenant: &str, reference: &str) -> Result<()> {
            let mut rows = self.rows.write().unwrap();
            if let Some(r) = rows.get(reference)
                && (tenant.is_empty() || r.tenant == tenant)
            {
                rows.remove(reference);
            }
            Ok(())
        }
    }

    fn test_scope() -> Scope {
        Scope::new("filament/")
    }

    #[tokio::test]
    async fn test_round_trip_and_rotation() {
        let store = Arc::new(MemStore::default());
        let p = Provider::new(store.clone(), test_scope(), "test-key-v1", &[0u8; 32]).unwrap();
        let reference = test_scope().ref_for("tenant-a", &["conn", "dsn", "v1"]);
        let mut meta = HashMap::new();
        meta.insert("rotated".to_string(), "2026-01-01".to_string());
        let mut original = Secret {
            tenant: "tenant-a".to_string(),
            value: b"postgres://user:pw@host/db".to_vec(),
            meta,
        };
        p.write(&reference, original.clone()).await.unwrap();

        {
            let rows = store.rows.read().unwrap();
            let stored = rows.get(&reference).unwrap();
            assert_eq!(stored.key_id, "test-key-v1");
            assert_ne!(stored.ciphertext, original.value);
        }

        let got = p.read(&reference).await.unwrap();
        assert_eq!(got.value, original.value);
        assert_eq!(
            got.meta.get("rotated").map(String::as_str),
            Some("2026-01-01")
        );
        assert_eq!(got.tenant, "tenant-a");

        original.value = b"rotated".to_vec();
        p.rotate_secret(&reference, original.clone()).await.unwrap();
        let got = p.read(&reference).await.unwrap();
        assert_eq!(got.value, b"rotated");

        let mut wrong = original.clone();
        wrong.tenant = "tenant-b".to_string();
        assert!(p.rotate_secret(&reference, wrong.clone()).await.is_err());
        assert!(p.write(&reference, wrong).await.is_err());

        p.delete(&reference).await.unwrap();
        assert!(p.read(&reference).await.unwrap_err().is_not_found());
        assert!(
            p.rotate_secret(&reference, original)
                .await
                .unwrap_err()
                .is_not_found()
        );
    }

    #[tokio::test]
    async fn test_unscoped_refs() {
        let store = Arc::new(MemStore::default());
        let p = Provider::new(store, test_scope(), "test-key-v1", &[0u8; 32]).unwrap();
        let reference = "shared-reference";
        let value = Secret {
            tenant: "default".to_string(),
            value: b"initial".to_vec(),
            meta: HashMap::new(),
        };
        p.write(reference, value.clone()).await.unwrap();
        let got = p.read(reference).await.unwrap();
        assert_eq!(got.value, b"initial");

        let mut other = value;
        other.tenant = "other".to_string();
        assert!(
            p.rotate_secret(reference, other)
                .await
                .unwrap_err()
                .is_not_found()
        );
    }

    #[tokio::test]
    async fn test_store_receives_owner() {
        let store = Arc::new(MemStore::default());
        let p = Provider::new(store.clone(), test_scope(), "test-key-v1", &[0u8; 32]).unwrap();
        let reference = test_scope().ref_for("tenant-a", &["conn", "token", "v1"]);
        p.write(
            &reference,
            Secret {
                tenant: "tenant-a".to_string(),
                value: b"x".to_vec(),
                meta: HashMap::new(),
            },
        )
        .await
        .unwrap();
        {
            let mut rows = store.rows.write().unwrap();
            if let Some(r) = rows.get_mut(&reference) {
                r.tenant = "tenant-b".to_string();
            }
        }
        assert!(p.read(&reference).await.unwrap_err().is_not_found());
    }

    #[test]
    fn test_new_validates() {
        let store = Arc::new(MemStore::default());
        assert!(Provider::new(store.clone(), Scope::new(""), "k", &[0u8; 32]).is_err());
        assert!(Provider::new(store.clone(), test_scope(), "k", &[0u8; 7]).is_err());
        let p = Provider::new(store, test_scope(), "k", &[0u8; 32])
            .unwrap()
            .with_name("postgres");
        assert_eq!(p.name(), "postgres");
    }
}

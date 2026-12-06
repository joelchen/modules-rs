//! Package `aws` implements `Secrets` backed by AWS Secrets Manager.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::{Result, Rotator, Scope, Secret, SecretError, Secrets};

#[derive(Debug, Clone, Default)]
pub struct GetSecretValueInput {
    pub secret_id: String,
    pub version_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GetSecretValueOutput {
    pub secret_string: Option<String>,
    pub secret_binary: Option<Vec<u8>>,
    pub version_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CreateSecretInput {
    pub name: String,
    pub secret_string: String,
    pub client_request_token: String,
}

#[derive(Debug, Clone, Default)]
pub struct CreateSecretOutput {
    pub version_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PutSecretValueInput {
    pub secret_id: String,
    pub secret_string: String,
    pub client_request_token: String,
}

#[derive(Debug, Clone, Default)]
pub struct PutSecretValueOutput {
    pub version_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteSecretInput {
    pub secret_id: String,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteSecretOutput {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AwsApiError {
    ResourceNotFound,
    InvalidRequest,
    ResourceExists,
    Other(String),
}

/// `Api` is the subset of the AWS Secrets Manager client the provider uses.
#[async_trait]
pub trait Api: Send + Sync {
    async fn get_secret_value(
        &self,
        input: GetSecretValueInput,
    ) -> std::result::Result<GetSecretValueOutput, AwsApiError>;

    async fn create_secret(
        &self,
        input: CreateSecretInput,
    ) -> std::result::Result<CreateSecretOutput, AwsApiError>;

    async fn put_secret_value(
        &self,
        input: PutSecretValueInput,
    ) -> std::result::Result<PutSecretValueOutput, AwsApiError>;

    async fn delete_secret(
        &self,
        input: DeleteSecretInput,
    ) -> std::result::Result<DeleteSecretOutput, AwsApiError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Envelope {
    value: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    meta: HashMap<String, String>,
}

/// `Provider` stores secrets in AWS Secrets Manager.
pub struct Provider {
    client: Arc<dyn Api>,
    scope: Scope,
    prefix: String,
}

impl Provider {
    pub fn new(client: Arc<dyn Api>, scope: Scope) -> Result<Self> {
        scope.validate()?;
        Ok(Self {
            client,
            scope,
            prefix: String::new(),
        })
    }

    /// Replaces the scope's root segment at the root of every Secrets Manager name.
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into().trim_end_matches('/').to_string();
        self
    }

    pub fn secret_name(&self, reference: &str) -> String {
        if let Some(rest) = reference.strip_prefix(&self.scope.prefix) {
            let root = if self.prefix.is_empty() {
                self.scope.root()
            } else {
                &self.prefix
            };
            format!("{root}/{rest}")
        } else if !self.prefix.is_empty() {
            format!("{}/{reference}", self.prefix)
        } else {
            reference.to_string()
        }
    }

    async fn write_internal(&self, reference: &str, secret: Secret, create: bool) -> Result<()> {
        let name = self.secret_name(reference);
        let raw = serde_json::to_string(&Envelope {
            value: Some(secret.value),
            meta: secret.meta,
        })
        .map_err(|e| SecretError::Storage(format!("secret/aws: encode: {e}")))?;

        let mut token_bytes = [0u8; 20];
        rand::thread_rng().fill_bytes(&mut token_bytes);
        let token = hex::encode(token_bytes);

        let put_input = PutSecretValueInput {
            secret_id: name.clone(),
            secret_string: raw.clone(),
            client_request_token: token.clone(),
        };

        match self.client.put_secret_value(put_input.clone()).await {
            Ok(_) => return Ok(()),
            Err(AwsApiError::ResourceNotFound) if !create => {
                return Err(SecretError::NotFoundWithContext(format!(
                    "secret/aws: rotate {reference:?}"
                )));
            }
            Err(AwsApiError::ResourceNotFound) => {}
            Err(other) => {
                return Err(SecretError::Storage(format!(
                    "secret/aws: write {reference:?}: {other:?}"
                )));
            }
        }

        let create_input = CreateSecretInput {
            name,
            secret_string: raw,
            client_request_token: token,
        };
        match self.client.create_secret(create_input).await {
            Ok(_) => Ok(()),
            Err(AwsApiError::ResourceExists) => {
                self.client.put_secret_value(put_input).await.map_err(|e| {
                    SecretError::Storage(format!("secret/aws: write {reference:?}: {e:?}"))
                })?;
                Ok(())
            }
            Err(other) => Err(SecretError::Storage(format!(
                "secret/aws: create {reference:?}: {other:?}"
            ))),
        }
    }
}

#[async_trait]
impl Secrets for Provider {
    async fn read(&self, reference: &str) -> Result<Secret> {
        let name = self.secret_name(reference);
        let out = self
            .client
            .get_secret_value(GetSecretValueInput {
                secret_id: name,
                version_id: None,
            })
            .await
            .map_err(|e| match e {
                AwsApiError::ResourceNotFound | AwsApiError::InvalidRequest => {
                    SecretError::NotFoundWithContext(format!("secret/aws: read {reference:?}"))
                }
                other => SecretError::Storage(format!("secret/aws: read {reference:?}: {other:?}")),
            })?;

        let raw = if let Some(s) = out.secret_string {
            s.into_bytes()
        } else if let Some(b) = out.secret_binary {
            b
        } else {
            return Err(SecretError::Storage(format!(
                "secret/aws: read {reference:?}: empty secret"
            )));
        };

        let env: Envelope = serde_json::from_slice(&raw).map_err(|e| {
            SecretError::Storage(format!("secret/aws: read {reference:?}: decode: {e}"))
        })?;
        let Some(value) = env.value else {
            return Err(SecretError::Storage(format!(
                "secret/aws: read {reference:?}: not a managed envelope"
            )));
        };
        Ok(Secret {
            tenant: String::new(),
            value,
            meta: env.meta,
        })
    }

    async fn write(&self, reference: &str, secret: Secret) -> Result<()> {
        self.write_internal(reference, secret, true).await
    }

    async fn delete(&self, reference: &str) -> Result<()> {
        if self.prefix.is_empty() && !reference.starts_with(&self.scope.prefix) {
            return Err(SecretError::Unmanaged);
        }
        match self
            .client
            .delete_secret(DeleteSecretInput {
                secret_id: self.secret_name(reference),
            })
            .await
        {
            Ok(_) | Err(AwsApiError::ResourceNotFound) => Ok(()),
            Err(other) => Err(SecretError::Storage(format!(
                "secret/aws: delete {reference:?}: {other:?}"
            ))),
        }
    }

    fn name(&self) -> &'static str {
        "aws-secrets-manager"
    }
}

#[async_trait]
impl Rotator for Provider {
    async fn rotate_secret(&self, reference: &str, secret: Secret) -> Result<()> {
        if secret.tenant.is_empty() {
            return Err(SecretError::InvalidArgument(
                "secret/aws: tenant is required".to_string(),
            ));
        }
        self.scope.check(reference, &secret.tenant)?;
        self.write_internal(reference, secret, false).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeApiState {
        put: Option<PutSecretValueInput>,
        get: Option<GetSecretValueInput>,
        create: Option<CreateSecretInput>,
        missing: bool,
        raw: String,
    }

    struct FakeApi {
        state: Mutex<FakeApiState>,
    }

    impl FakeApi {
        fn new(missing: bool) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(FakeApiState {
                    missing,
                    ..FakeApiState::default()
                }),
            })
        }
    }

    #[async_trait]
    impl Api for FakeApi {
        async fn put_secret_value(
            &self,
            input: PutSecretValueInput,
        ) -> std::result::Result<PutSecretValueOutput, AwsApiError> {
            let mut st = self.state.lock().unwrap();
            st.put = Some(input.clone());
            if st.missing {
                return Err(AwsApiError::ResourceNotFound);
            }
            st.raw.clone_from(&input.secret_string);
            Ok(PutSecretValueOutput {
                version_id: Some(input.client_request_token),
            })
        }

        async fn create_secret(
            &self,
            input: CreateSecretInput,
        ) -> std::result::Result<CreateSecretOutput, AwsApiError> {
            let mut st = self.state.lock().unwrap();
            st.create = Some(input.clone());
            st.raw.clone_from(&input.secret_string);
            Ok(CreateSecretOutput {
                version_id: Some(input.client_request_token),
            })
        }

        async fn get_secret_value(
            &self,
            input: GetSecretValueInput,
        ) -> std::result::Result<GetSecretValueOutput, AwsApiError> {
            let mut st = self.state.lock().unwrap();
            st.get = Some(input.clone());
            Ok(GetSecretValueOutput {
                secret_string: Some(st.raw.clone()),
                secret_binary: None,
                version_id: input.version_id,
            })
        }

        async fn delete_secret(
            &self,
            _input: DeleteSecretInput,
        ) -> std::result::Result<DeleteSecretOutput, AwsApiError> {
            Ok(DeleteSecretOutput {})
        }
    }

    #[tokio::test]
    async fn test_rotation_keeps_secret_name() {
        let scope = Scope::new("filament/");
        for missing in [false, true] {
            let api = FakeApi::new(missing);
            let p = Provider::new(api.clone(), scope.clone())
                .unwrap()
                .with_prefix("company");
            let reference = scope.ref_for("tenant", &["connection", "token", "v1"]);
            let res = p
                .rotate_secret(
                    &reference,
                    Secret {
                        tenant: "tenant".to_string(),
                        value: b"rotated".to_vec(),
                        meta: HashMap::new(),
                    },
                )
                .await;
            if missing {
                assert!(res.unwrap_err().is_not_found());
            } else {
                res.unwrap();
                let value = p.read(&reference).await.unwrap();
                assert_eq!(value.value, b"rotated");
                let st = api.state.lock().unwrap();
                assert!(st.get.as_ref().unwrap().version_id.is_none());
            }
            let st = api.state.lock().unwrap();
            assert!(st.create.is_none());
            let put = st.put.as_ref().unwrap();
            assert_eq!(put.secret_id, "company/tenant/connection/token/v1");
            assert!(put.client_request_token.len() >= 32);
        }
    }

    #[tokio::test]
    async fn test_write_can_create_secret() {
        let scope = Scope::new("filament/");
        let api = FakeApi::new(true);
        let p = Provider::new(api.clone(), scope).unwrap();
        p.write(
            "ref",
            Secret {
                tenant: String::new(),
                value: b"initial".to_vec(),
                meta: HashMap::new(),
            },
        )
        .await
        .unwrap();
        let st = api.state.lock().unwrap();
        let create = st.create.as_ref().unwrap();
        let put = st.put.as_ref().unwrap();
        assert_eq!(create.client_request_token, put.client_request_token);
    }
}

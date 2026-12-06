//! Package `gcp` implements `Secrets` backed by Google Cloud Secret Manager.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Result, Rotator, Scope, Secret, SecretError, Secrets};

pub const MANAGED_LABEL: &str = "managed-by";
pub const MAX_SECRET_ID: usize = 255;

#[derive(Debug, Clone, Default)]
pub struct SecretResource {
    pub name: String,
    pub labels: HashMap<String, String>,
    pub annotations: HashMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct SecretPayload {
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct SecretVersion {
    pub name: String,
}

#[derive(Debug, Clone, Default)]
pub struct AccessSecretVersionRequest {
    pub name: String,
}

#[derive(Debug, Clone, Default)]
pub struct AccessSecretVersionResponse {
    pub name: String,
    pub payload: Option<SecretPayload>,
}

#[derive(Debug, Clone, Default)]
pub struct GetSecretRequest {
    pub name: String,
}

#[derive(Debug, Clone, Default)]
pub struct CreateSecretRequest {
    pub parent: String,
    pub secret_id: String,
    pub secret: SecretResource,
}

#[derive(Debug, Clone, Default)]
pub struct AddSecretVersionRequest {
    pub parent: String,
    pub payload: SecretPayload,
}

#[derive(Debug, Clone, Default)]
pub struct DeleteSecretRequest {
    pub name: String,
}

#[derive(Debug, Clone, Default)]
pub struct DestroySecretVersionRequest {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GcpApiError {
    NotFound,
    AlreadyExists,
    Other(String),
}

/// `Api` is the subset of the Google Cloud Secret Manager client used by `Provider`.
#[async_trait]
pub trait Api: Send + Sync {
    async fn access_secret_version(
        &self,
        req: AccessSecretVersionRequest,
    ) -> std::result::Result<AccessSecretVersionResponse, GcpApiError>;

    async fn get_secret(
        &self,
        req: GetSecretRequest,
    ) -> std::result::Result<SecretResource, GcpApiError>;

    async fn create_secret(
        &self,
        req: CreateSecretRequest,
    ) -> std::result::Result<SecretResource, GcpApiError>;

    async fn add_secret_version(
        &self,
        req: AddSecretVersionRequest,
    ) -> std::result::Result<SecretVersion, GcpApiError>;

    async fn delete_secret(&self, req: DeleteSecretRequest)
    -> std::result::Result<(), GcpApiError>;

    async fn destroy_secret_version(
        &self,
        req: DestroySecretVersionRequest,
    ) -> std::result::Result<SecretVersion, GcpApiError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Envelope {
    #[serde(rename = "ref")]
    reference: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tenant: String,
    value: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    meta: HashMap<String, String>,
}

/// `Provider` stores secrets in Google Cloud Secret Manager.
pub struct Provider {
    client: Arc<dyn Api>,
    scope: Scope,
    project_id: String,
    region: String,
    prefix: String,
}

impl Provider {
    pub fn new(
        client: Arc<dyn Api>,
        scope: Scope,
        project_id: impl Into<String>,
        region: impl Into<String>,
    ) -> Result<Self> {
        Self::new_with_prefix(client, scope, project_id, region, "")
    }

    pub fn new_with_prefix(
        client: Arc<dyn Api>,
        scope: Scope,
        project_id: impl Into<String>,
        region: impl Into<String>,
        prefix: impl Into<String>,
    ) -> Result<Self> {
        scope.validate()?;
        let root_re = Regex::new(r"^[a-z][a-z0-9_-]{0,62}$")
            .map_err(|e| SecretError::InvalidArgument(e.to_string()))?;
        if !root_re.is_match(scope.root()) {
            return Err(SecretError::InvalidArgument(format!(
                "secret/gcp: scope root {:?} must be a valid label value",
                scope.root()
            )));
        }
        let project_id = project_id.into();
        let region = region.into();
        let prefix = prefix.into().trim_end_matches(['-', '_']).to_string();
        if project_id.trim().is_empty() {
            return Err(SecretError::InvalidArgument(
                "secret/gcp: project ID is required (set GCP_PROJECT_ID)".to_string(),
            ));
        }
        if region.trim().is_empty() {
            return Err(SecretError::InvalidArgument(
                "secret/gcp: region is required (set GCP_REGION)".to_string(),
            ));
        }
        if region.contains('/') {
            return Err(SecretError::InvalidArgument(
                "secret/gcp: GCP_REGION must be a location ID".to_string(),
            ));
        }
        let prefix_re = Regex::new(r"^[A-Za-z0-9_-]*$")
            .map_err(|e| SecretError::InvalidArgument(e.to_string()))?;
        if !prefix_re.is_match(&prefix) {
            return Err(SecretError::InvalidArgument(
                "secret/gcp: SECRETS_PREFIX may contain only letters, digits, hyphens, and underscores"
                    .to_string(),
            ));
        }
        let sha256_hex_len = 64;
        if prefix.len() + 1 + sha256_hex_len > MAX_SECRET_ID {
            return Err(SecretError::InvalidArgument(format!(
                "secret/gcp: SECRETS_PREFIX is too long (maximum {} characters)",
                MAX_SECRET_ID - 1 - sha256_hex_len
            )));
        }
        Ok(Self {
            client,
            scope,
            project_id,
            region,
            prefix,
        })
    }

    pub fn secret_id(&self, reference: &str) -> String {
        let sum = Sha256::digest(reference.as_bytes());
        let root = if self.prefix.is_empty() {
            self.scope.root()
        } else {
            &self.prefix
        };
        format!("{root}-{}", hex::encode(sum))
    }

    pub fn parent_name(&self) -> String {
        format!("projects/{}/locations/{}", self.project_id, self.region)
    }

    pub fn secret_name(&self, reference: &str) -> String {
        format!(
            "{}/secrets/{}",
            self.parent_name(),
            self.secret_id(reference)
        )
    }

    fn ref_annotation(&self) -> String {
        format!("{}-ref", self.scope.root())
    }

    fn check_managed(&self, sm: &SecretResource, reference: &str) -> Result<()> {
        let label_ok = sm
            .labels
            .get(MANAGED_LABEL)
            .is_some_and(|v| v == self.scope.root());
        let annot_ok = sm
            .annotations
            .get(&self.ref_annotation())
            .is_some_and(|v| v == reference);
        if !label_ok || !annot_ok {
            return Err(SecretError::Unmanaged);
        }
        Ok(())
    }

    fn version_number(&self, reference: &str, name: &str) -> Result<String> {
        let marker = format!("/secrets/{}/versions/", self.secret_id(reference));
        let Some((parent, version)) = name.split_once(&marker) else {
            return Err(SecretError::Storage(
                "secret/gcp: unexpected version name".to_string(),
            ));
        };
        let suffix = format!("/locations/{}", self.region);
        if !parent.starts_with("projects/") || !parent.ends_with(&suffix) {
            return Err(SecretError::Storage(
                "secret/gcp: unexpected version name".to_string(),
            ));
        }
        match version.parse::<u64>() {
            Ok(n) if n > 0 => Ok(version.to_string()),
            _ => Err(SecretError::InvalidArgument(
                "secret/gcp: invalid version number".to_string(),
            )),
        }
    }

    pub async fn read_version(&self, reference: &str, version: &str) -> Result<(Secret, String)> {
        if !version.is_empty() && version.parse::<u64>().is_err() {
            return Err(SecretError::InvalidArgument(
                "secret/gcp: invalid version number".to_string(),
            ));
        }
        let ver = if version.is_empty() {
            "latest"
        } else {
            version
        };
        let out = self
            .client
            .access_secret_version(AccessSecretVersionRequest {
                name: format!("{}/versions/{ver}", self.secret_name(reference)),
            })
            .await
            .map_err(|e| match e {
                GcpApiError::NotFound => {
                    SecretError::NotFoundWithContext(format!("secret/gcp: read {reference:?}"))
                }
                other => SecretError::Storage(format!("secret/gcp: read {reference:?}: {other:?}")),
            })?;
        let Some(payload) = out.payload else {
            return Err(SecretError::Storage(format!(
                "secret/gcp: read {reference:?}: empty secret"
            )));
        };
        let env: Envelope = serde_json::from_slice(&payload.data).map_err(|e| {
            SecretError::Storage(format!("secret/gcp: read {reference:?}: decode: {e}"))
        })?;
        let Some(value) = env.value else {
            return Err(SecretError::Storage(format!(
                "secret/gcp: read {reference:?}: not a matching managed envelope"
            )));
        };
        if env.reference != reference {
            return Err(SecretError::Storage(format!(
                "secret/gcp: read {reference:?}: not a matching managed envelope"
            )));
        }
        let number = self.version_number(reference, &out.name)?;
        Ok((
            Secret {
                tenant: env.tenant,
                value,
                meta: env.meta,
            },
            number,
        ))
    }

    pub async fn write_version(&self, reference: &str, secret: Secret) -> Result<String> {
        let raw = serde_json::to_vec(&Envelope {
            reference: reference.to_string(),
            tenant: secret.tenant,
            value: Some(secret.value),
            meta: secret.meta,
        })
        .map_err(|e| {
            SecretError::Storage(format!("secret/gcp: write {reference:?}: encode: {e}"))
        })?;
        let name = self.secret_name(reference);
        let sm = match self
            .client
            .get_secret(GetSecretRequest { name: name.clone() })
            .await
        {
            Ok(sm) => sm,
            Err(GcpApiError::NotFound) => {
                let mut labels = HashMap::new();
                labels.insert(MANAGED_LABEL.to_string(), self.scope.root().to_string());
                let mut annotations = HashMap::new();
                annotations.insert(self.ref_annotation(), reference.to_string());
                match self
                    .client
                    .create_secret(CreateSecretRequest {
                        parent: self.parent_name(),
                        secret_id: self.secret_id(reference),
                        secret: SecretResource {
                            name: name.clone(),
                            labels,
                            annotations,
                        },
                    })
                    .await
                {
                    Ok(created) => created,
                    Err(GcpApiError::AlreadyExists) => self
                        .client
                        .get_secret(GetSecretRequest { name: name.clone() })
                        .await
                        .map_err(|e| {
                            SecretError::Storage(format!(
                                "secret/gcp: prepare {reference:?}: {e:?}"
                            ))
                        })?,
                    Err(other) => {
                        return Err(SecretError::Storage(format!(
                            "secret/gcp: prepare {reference:?}: {other:?}"
                        )));
                    }
                }
            }
            Err(other) => {
                return Err(SecretError::Storage(format!(
                    "secret/gcp: prepare {reference:?}: {other:?}"
                )));
            }
        };
        self.check_managed(&sm, reference)?;
        let version = self
            .client
            .add_secret_version(AddSecretVersionRequest {
                parent: name,
                payload: SecretPayload { data: raw },
            })
            .await
            .map_err(|e| SecretError::Storage(format!("secret/gcp: write {reference:?}: {e:?}")))?;
        self.version_number(reference, &version.name)
    }
}

#[async_trait]
impl Secrets for Provider {
    async fn read(&self, reference: &str) -> Result<Secret> {
        let (value, _) = self.read_version(reference, "").await?;
        Ok(value)
    }

    async fn write(&self, reference: &str, secret: Secret) -> Result<()> {
        let _ = self.write_version(reference, secret).await?;
        Ok(())
    }

    async fn delete(&self, reference: &str) -> Result<()> {
        if self.prefix.is_empty() && !reference.starts_with(&self.scope.prefix) {
            return Err(SecretError::Unmanaged);
        }
        let name = self.secret_name(reference);
        let sm = match self
            .client
            .get_secret(GetSecretRequest { name: name.clone() })
            .await
        {
            Ok(sm) => sm,
            Err(GcpApiError::NotFound) => return Ok(()),
            Err(other) => {
                return Err(SecretError::Storage(format!(
                    "secret/gcp: delete {reference:?}: inspect: {other:?}"
                )));
            }
        };
        self.check_managed(&sm, reference)?;
        match self
            .client
            .delete_secret(DeleteSecretRequest { name })
            .await
        {
            Ok(()) | Err(GcpApiError::NotFound) => Ok(()),
            Err(other) => Err(SecretError::Storage(format!(
                "secret/gcp: delete {reference:?}: {other:?}"
            ))),
        }
    }

    fn name(&self) -> &'static str {
        "gcp-secret-manager"
    }
}

#[async_trait]
impl Rotator for Provider {
    async fn rotate_secret(&self, reference: &str, secret: Secret) -> Result<()> {
        if secret.tenant.is_empty() {
            return Err(SecretError::InvalidArgument(
                "secret/gcp: tenant is required".to_string(),
            ));
        }
        self.scope.check(reference, &secret.tenant)?;
        let name = self.secret_name(reference);
        let sm = self
            .client
            .get_secret(GetSecretRequest { name: name.clone() })
            .await
            .map_err(|e| match e {
                GcpApiError::NotFound => SecretError::NotFound,
                other => SecretError::Storage(format!("secret/gcp: inspect rotation: {other:?}")),
            })?;
        self.check_managed(&sm, reference)?;
        let (current, old) = self.read_version(reference, "").await?;
        if !current.tenant.is_empty() && current.tenant != secret.tenant {
            return Err(SecretError::InvalidArgument(
                "secret/gcp: secret belongs to another tenant".to_string(),
            ));
        }
        let raw = serde_json::to_vec(&Envelope {
            reference: reference.to_string(),
            tenant: secret.tenant,
            value: Some(secret.value),
            meta: secret.meta,
        })
        .map_err(|e| SecretError::Storage(format!("secret/gcp: encode rotation: {e}")))?;
        let version = self
            .client
            .add_secret_version(AddSecretVersionRequest {
                parent: name.clone(),
                payload: SecretPayload { data: raw },
            })
            .await
            .map_err(|e| {
                SecretError::Storage(format!("secret/gcp: rotate {reference:?}: {e:?}"))
            })?;
        let next = self.version_number(reference, &version.name)?;
        if next == old {
            return Err(SecretError::Storage(
                "secret/gcp: rotation returned the old version".to_string(),
            ));
        }
        self.client
            .destroy_secret_version(DestroySecretVersionRequest {
                name: format!("{name}/versions/{old}"),
            })
            .await
            .map_err(|e| {
                SecretError::Storage(format!(
                    "secret/gcp: destroy previous version after rotation: {e:?}"
                ))
            })?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeState {
        reference: String,
        read: Option<AccessSecretVersionRequest>,
        add: Option<AddSecretVersionRequest>,
        destroy: Option<DestroySecretVersionRequest>,
        add_err: Option<GcpApiError>,
        destroy_err: Option<GcpApiError>,
        calls: Vec<String>,
    }

    struct FakeApi {
        state: Mutex<FakeState>,
    }

    impl FakeApi {
        fn new(reference: &str) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(FakeState {
                    reference: reference.to_string(),
                    ..FakeState::default()
                }),
            })
        }
    }

    #[async_trait]
    impl Api for FakeApi {
        async fn get_secret(
            &self,
            req: GetSecretRequest,
        ) -> std::result::Result<SecretResource, GcpApiError> {
            let st = self.state.lock().unwrap();
            let mut labels = HashMap::new();
            labels.insert(MANAGED_LABEL.to_string(), "filament".to_string());
            let mut annotations = HashMap::new();
            annotations.insert("filament-ref".to_string(), st.reference.clone());
            Ok(SecretResource {
                name: req.name,
                labels,
                annotations,
            })
        }

        async fn add_secret_version(
            &self,
            req: AddSecretVersionRequest,
        ) -> std::result::Result<SecretVersion, GcpApiError> {
            let mut st = self.state.lock().unwrap();
            st.calls.push("add".to_string());
            if let Some(err) = st.add_err.clone() {
                return Err(err);
            }
            let parent = req.parent.clone();
            st.add = Some(req);
            Ok(SecretVersion {
                name: format!("{parent}/versions/7"),
            })
        }

        async fn access_secret_version(
            &self,
            req: AccessSecretVersionRequest,
        ) -> std::result::Result<AccessSecretVersionResponse, GcpApiError> {
            let mut st = self.state.lock().unwrap();
            st.calls.push("read".to_string());
            st.read = Some(req.clone());
            if let Some(add) = &st.add {
                let name = format!(
                    "{}/versions/7",
                    add.parent
                        .replacen("projects/project/", "projects/123456/", 1)
                );
                return Ok(AccessSecretVersionResponse {
                    name,
                    payload: Some(add.payload.clone()),
                });
            }
            let name = format!("{}6", req.name.trim_end_matches("latest"));
            let data = serde_json::to_vec(&Envelope {
                reference: st.reference.clone(),
                tenant: "tenant".to_string(),
                value: Some(b"old".to_vec()),
                meta: HashMap::new(),
            })
            .unwrap();
            Ok(AccessSecretVersionResponse {
                name,
                payload: Some(SecretPayload { data }),
            })
        }

        async fn create_secret(
            &self,
            req: CreateSecretRequest,
        ) -> std::result::Result<SecretResource, GcpApiError> {
            Ok(req.secret)
        }

        async fn delete_secret(
            &self,
            _req: DeleteSecretRequest,
        ) -> std::result::Result<(), GcpApiError> {
            Ok(())
        }

        async fn destroy_secret_version(
            &self,
            req: DestroySecretVersionRequest,
        ) -> std::result::Result<SecretVersion, GcpApiError> {
            let mut st = self.state.lock().unwrap();
            st.calls.push("destroy".to_string());
            st.destroy = Some(req.clone());
            if let Some(err) = st.destroy_err.clone() {
                return Err(err);
            }
            Ok(SecretVersion { name: req.name })
        }
    }

    #[tokio::test]
    async fn test_immutable_versions_keep_secret_name() {
        let scope = Scope::new("filament/");
        let reference = scope.ref_for("tenant", &["connection", "token", "v1"]);
        let api = FakeApi::new(&reference);
        let p = Provider::new(api.clone(), scope, "project", "us-central1").unwrap();
        let mut meta = HashMap::new();
        meta.insert("oauth_format".to_string(), "v1".to_string());
        let version = p
            .write_version(
                &reference,
                Secret {
                    tenant: "tenant".to_string(),
                    value: b"rotated".to_vec(),
                    meta,
                },
            )
            .await
            .unwrap();
        assert_eq!(version, "7");
        {
            let st = api.state.lock().unwrap();
            assert_eq!(st.add.as_ref().unwrap().parent, p.secret_name(&reference));
        }
        let (value, got) = p.read_version(&reference, &version).await.unwrap();
        assert_eq!(got, "7");
        assert_eq!(value.tenant, "tenant");
        assert_eq!(value.value, b"rotated");
        assert_eq!(
            value.meta.get("oauth_format").map(String::as_str),
            Some("v1")
        );
        {
            let st = api.state.lock().unwrap();
            assert_eq!(
                st.read.as_ref().unwrap().name,
                format!("{}/versions/7", p.secret_name(&reference))
            );
        }
        for invalid in ["latest", "other/versions/7", "-1"] {
            assert!(p.read_version(&reference, invalid).await.is_err());
        }
    }

    #[tokio::test]
    async fn test_rotation_destroys_previous_version() {
        let scope = Scope::new("filament/");
        let reference = scope.ref_for("tenant", &["connection", "token", "v1"]);
        let api = FakeApi::new(&reference);
        let p = Provider::new(api.clone(), scope, "project", "us-central1").unwrap();
        p.rotate_secret(
            &reference,
            Secret {
                tenant: "tenant".to_string(),
                value: b"rotated".to_vec(),
                meta: HashMap::new(),
            },
        )
        .await
        .unwrap();
        let st = api.state.lock().unwrap();
        assert_eq!(st.add.as_ref().unwrap().parent, p.secret_name(&reference));
        assert_eq!(
            st.destroy.as_ref().unwrap().name,
            format!("{}/versions/6", p.secret_name(&reference))
        );
        assert_eq!(st.calls.join(","), "read,add,destroy");
    }

    #[tokio::test]
    async fn test_failed_append_does_not_destroy_old_version() {
        let scope = Scope::new("filament/");
        let reference = scope.ref_for("tenant", &["connection", "token", "v1"]);
        let api = FakeApi::new(&reference);
        api.state.lock().unwrap().add_err = Some(GcpApiError::Other("unavailable".to_string()));
        let p = Provider::new(api.clone(), scope, "project", "us-central1").unwrap();
        assert!(
            p.rotate_secret(
                &reference,
                Secret {
                    tenant: "tenant".to_string(),
                    value: b"rotated".to_vec(),
                    meta: HashMap::new(),
                },
            )
            .await
            .is_err()
        );
        assert!(api.state.lock().unwrap().destroy.is_none());
    }

    #[tokio::test]
    async fn test_rotation_reports_cleanup_failure() {
        let scope = Scope::new("filament/");
        let reference = scope.ref_for("tenant", &["connection", "token", "v1"]);
        let api = FakeApi::new(&reference);
        api.state.lock().unwrap().destroy_err =
            Some(GcpApiError::Other("destroy unavailable".to_string()));
        let p = Provider::new(api.clone(), scope, "project", "us-central1").unwrap();
        let err = p
            .rotate_secret(
                &reference,
                Secret {
                    tenant: "tenant".to_string(),
                    value: b"rotated".to_vec(),
                    meta: HashMap::new(),
                },
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("destroy unavailable"));
        let st = api.state.lock().unwrap();
        assert!(st.add.is_some());
        assert!(st.destroy.is_some());
    }
}

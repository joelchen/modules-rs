//! Package `keycloak` adapts a Keycloak realm to the app's identity port.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use http::HeaderMap;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use crate::proto::{
    AcceptInviteRequest, AcceptInviteResponse, AuthServiceHandler, ConnectRequest, ConnectResponse,
    CreateServiceAccountRequest, CreateServiceAccountResponse, GetAuthConfigRequest,
    GetAuthConfigResponse, GetSessionRequest, GetSessionResponse, GetTokenRequest,
    GetTokenResponse, InviteMemberRequest, InviteMemberResponse, ListMembersRequest,
    ListMembersResponse, ListServiceAccountsRequest, ListServiceAccountsResponse, LoginRequest,
    LoginResponse, LogoutRequest, LogoutResponse, Member, RegisterRequest, RegisterResponse,
    RemoveMemberRequest, RemoveMemberResponse, RemoveServiceAccountRequest,
    RemoveServiceAccountResponse, Role, RotateServiceAccountSecretRequest,
    RotateServiceAccountSecretResponse, ServiceAccount, SetMemberRoleRequest,
    SetMemberRoleResponse,
};
use crate::{
    Authenticator, Caller, ErrorCode, IdentityError, Provider as ProviderTrait, Result,
    caller_from_current, role_from_key, role_key, role_keys,
};

pub const SESSION_LIFETIME: Duration = Duration::from_secs(30 * 24 * 3600);
pub const CALLER_CACHE_TTL: Duration = Duration::from_secs(60);
pub const INVITE_LIFETIME: Duration = Duration::from_secs(7 * 24 * 3600);
pub const SESSION_SCOPES: &str = "openid organization offline_access";
pub const SERVICE_ACCOUNT_PREFIX: &str = "service-account-";

/// `Options` configures a Keycloak `Provider`.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub app: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub ui_origin: String,
    pub admin_username: String,
    pub admin_password: String,
    pub bootstrap: Bootstrap,
}

/// `Bootstrap` names a tenant and who gets in first.
#[derive(Debug, Clone, Default)]
pub struct Bootstrap {
    pub tenant: String,
    pub client_id: String,
    pub client_secret: String,
    pub admin_email: String,
    pub admin_password: String,
}

impl Bootstrap {
    pub fn is_set(&self) -> bool {
        !self.tenant.is_empty()
            || !self.client_id.is_empty()
            || !self.client_secret.is_empty()
            || !self.admin_email.is_empty()
            || !self.admin_password.is_empty()
    }

    pub fn is_complete(&self) -> bool {
        if self.tenant.is_empty()
            || (self.client_id.is_empty() != self.client_secret.is_empty())
            || (self.admin_email.is_empty() != self.admin_password.is_empty())
        {
            return false;
        }
        !self.client_id.is_empty() || !self.admin_email.is_empty()
    }
}

/// Splits `<server>/realms/<realm>` into `(server, realm)`.
pub fn split_issuer(issuer: &str) -> Result<(String, String)> {
    let parsed = Url::parse(issuer).map_err(|e| {
        IdentityError::new(
            ErrorCode::InvalidArgument,
            format!("keycloak: parse issuer {issuer:?}: {e}"),
        )
    })?;
    let path = parsed.path().to_string();
    let Some((prefix, realm)) = path.split_once("/realms/") else {
        return Err(IdentityError::new(
            ErrorCode::InvalidArgument,
            format!("keycloak: issuer {issuer:?} is not a realm URL (<server>/realms/<realm>)"),
        ));
    };
    if realm.is_empty() || realm.contains('/') {
        return Err(IdentityError::new(
            ErrorCode::InvalidArgument,
            format!("keycloak: issuer {issuer:?} is not a realm URL (<server>/realms/<realm>)"),
        ));
    }
    let mut base = parsed;
    base.set_path(prefix);
    Ok((
        base.as_str().trim_end_matches('/').to_string(),
        realm.to_string(),
    ))
}

/// Derives an organization's alias from its name.
pub fn alias(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = true;
    for ch in name.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "org".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn invite_hash(code: &str) -> String {
    let sum = Sha256::digest(code.as_bytes());
    hex::encode(sum)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserRep {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub email: String,
    #[serde(default, rename = "firstName")]
    pub first_name: String,
    #[serde(default, rename = "lastName")]
    pub last_name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, rename = "emailVerified")]
    pub email_verified: bool,
    #[serde(default)]
    pub attributes: HashMap<String, Vec<String>>,
}

impl UserRep {
    pub fn display_name(&self) -> String {
        format!("{} {}", self.first_name, self.last_name)
            .trim()
            .to_string()
    }

    pub fn is_service_account(&self) -> bool {
        self.username.starts_with(SERVICE_ACCOUNT_PREFIX)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OrganizationRep {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub alias: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientRep {
    #[serde(default)]
    pub id: String,
    #[serde(default, rename = "clientId")]
    pub client_id: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub attributes: HashMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenClaims {
    pub sub: String,
    #[serde(default)]
    pub organization: Vec<String>,
    #[serde(default)]
    pub resource_access: HashMap<String, ResourceRoles>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourceRoles {
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub expires_in: i32,
}

/// Abstract backend trait for Keycloak operations so unit tests and live deployments share identical logic.
#[async_trait]
pub trait KeycloakBackend: Send + Sync {
    async fn verify_token(&self, bearer: &str) -> Result<TokenClaims>;
    async fn password_grant(&self, username: &str, password: &str) -> Result<TokenResponse>;
    async fn refresh_grant(&self, refresh_token: &str) -> Result<TokenResponse>;
    async fn client_credentials_grant(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<TokenResponse>;
    async fn revoke_token(&self, refresh_token: &str);
    async fn get_user(&self, user_id: &str) -> Result<UserRep>;
    async fn create_user(&self, user: UserRep, password: Option<String>) -> Result<String>;
    async fn update_user(&self, user: UserRep) -> Result<()>;
    async fn delete_user(&self, user_id: &str) -> Result<()>;
    async fn reset_password(&self, user_id: &str, password: &str) -> Result<()>;
    async fn create_organization(&self, org: OrganizationRep) -> Result<String>;
    async fn delete_organization(&self, org_id: &str) -> Result<()>;
    async fn organization_by_alias(&self, alias: &str) -> Result<OrganizationRep>;
    async fn add_member(&self, org_id: &str, user_id: &str) -> Result<()>;
    async fn members(&self, org_id: &str) -> Result<Vec<UserRep>>;
    async fn member_organizations(&self, user_id: &str) -> Result<Vec<OrganizationRep>>;
    async fn roles_by_user(&self) -> Result<HashMap<String, Role>>;
    async fn grant_role(&self, user_id: &str, role_key: &str) -> Result<()>;
    async fn list_clients(&self) -> Result<Vec<ClientRep>>;
    async fn client_by_client_id(&self, client_id: &str) -> Result<ClientRep>;
    async fn create_client(&self, client: ClientRep) -> Result<String>;
    async fn delete_client(&self, id: &str) -> Result<()>;
    async fn service_account_user(&self, client_uuid: &str) -> Result<UserRep>;
    async fn client_secret(&self, client_uuid: &str) -> Result<String>;
    async fn regenerate_client_secret(&self, client_uuid: &str) -> Result<String>;
}

#[derive(Debug, Clone)]
struct CachedCaller {
    caller: Caller,
    expires: Instant,
}

/// Keycloak `Provider` implementing `Authenticator`, `AuthServiceHandler`, and `Provider`.
pub struct Provider {
    app: String,
    issuer: String,
    client_id: String,
    secure_cookies: bool,
    invite_only: bool,
    backend: Arc<dyn KeycloakBackend>,
    callers: RwLock<HashMap<String, CachedCaller>>,
}

impl Provider {
    /// Validates `Options` and constructs a `Provider` using the supplied backend.
    pub fn with_backend(opts: Options, backend: Arc<dyn KeycloakBackend>) -> Result<Self> {
        validate_options(&opts)?;
        let issuer = opts.issuer.trim_end_matches('/').to_string();
        let _ = split_issuer(&issuer)?;
        Ok(Self {
            app: opts.app,
            issuer,
            client_id: opts.client_id,
            secure_cookies: opts.ui_origin.starts_with("https://"),
            invite_only: !opts.bootstrap.admin_email.is_empty(),
            backend,
            callers: RwLock::new(HashMap::new()),
        })
    }

    pub fn session_cookie_name(&self) -> String {
        format!("{}_sid", self.app)
    }

    pub fn session_cookie(&self, value: &str, max_age_secs: i64) -> String {
        let secure = if self.secure_cookies { "; Secure" } else { "" };
        format!(
            "{}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}",
            self.session_cookie_name(),
            value,
            max_age_secs,
            secure
        )
    }

    pub fn session_from_cookie(&self, headers: &HeaderMap) -> Option<String> {
        let cookie_name = self.session_cookie_name();
        for header_val in headers.get_all(http::header::COOKIE) {
            if let Ok(raw) = header_val.to_str() {
                for part in raw.split(';') {
                    let trimmed = part.trim();
                    if let Some((k, v)) = trimmed.split_once('=')
                        && k.trim() == cookie_name
                        && !v.trim().is_empty()
                    {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
        None
    }

    fn invite_hash_key(&self) -> String {
        format!("{}.invite", self.app)
    }

    fn invite_expires_key(&self) -> String {
        format!("{}.invite_expires", self.app)
    }

    fn service_account_client_prefix(&self) -> String {
        format!("{}-sa-", self.app)
    }

    fn managed_key(&self) -> String {
        format!("{}.service_account", self.app)
    }

    fn tenant_key(&self) -> String {
        format!("{}.tenant", self.app)
    }

    async fn authenticate_token(&self, bearer: &str) -> Result<Caller> {
        let claims = self.backend.verify_token(bearer).await?;
        if claims.organization.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::Unauthenticated,
                "token carries no organization; request the organization scope",
            ));
        }
        if claims.organization.len() > 1 {
            return Err(IdentityError::new(
                ErrorCode::Unauthenticated,
                "token carries more than one organization; request one with the organization:<alias> scope",
            ));
        }
        let org = claims.organization[0].clone();
        let mut roles = Vec::new();
        if let Some(res) = claims.resource_access.get(&self.client_id) {
            for key in &res.roles {
                let role = role_from_key(key);
                if role != Role::Unspecified {
                    roles.push(role);
                }
            }
        }
        if roles.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::PermissionDenied,
                format!("token carries no {} role", self.app),
            ));
        }
        Ok(Caller {
            user_id: claims.sub,
            tenant_external_id: org.clone(),
            tenant_name: org,
            roles,
            ..Caller::default()
        })
    }

    async fn authenticate_session(&self, refresh_token: &str) -> Result<Caller> {
        let now = Instant::now();
        if let Ok(cache) = self.callers.read()
            && let Some(entry) = cache.get(refresh_token)
            && now < entry.expires
        {
            return Ok(entry.caller.clone());
        }
        let token = self.backend.refresh_grant(refresh_token).await?;
        let caller = self.authenticate_token(&token.access_token).await?;
        if let Ok(mut cache) = self.callers.write() {
            cache.retain(|_, v| now < v.expires);
            cache.insert(
                refresh_token.to_string(),
                CachedCaller {
                    caller: caller.clone(),
                    expires: now + CALLER_CACHE_TTL,
                },
            );
        }
        Ok(caller)
    }

    fn admin_caller() -> Result<Caller> {
        let Some(caller) = caller_from_current() else {
            return Err(IdentityError::new(
                ErrorCode::Unauthenticated,
                "unauthenticated",
            ));
        };
        if !caller.is_admin() {
            return Err(IdentityError::new(
                ErrorCode::PermissionDenied,
                "only admins can manage the team",
            ));
        }
        Ok(caller)
    }

    async fn require_member(&self, org: &OrganizationRep, user_id: &str) -> Result<()> {
        let orgs = self.backend.member_organizations(user_id).await?;
        if orgs.iter().any(|o| o.id == org.id) {
            Ok(())
        } else {
            Err(IdentityError::new(ErrorCode::NotFound, "member not found"))
        }
    }

    async fn require_service_account(&self, tenant: &str, user_id: &str) -> Result<ClientRep> {
        let user =
            self.backend.get_user(user_id).await.map_err(|_| {
                IdentityError::new(ErrorCode::NotFound, "service account not found")
            })?;
        if !user.is_service_account() {
            return Err(IdentityError::new(
                ErrorCode::NotFound,
                "service account not found",
            ));
        }
        let client_id = user
            .username
            .strip_prefix(SERVICE_ACCOUNT_PREFIX)
            .unwrap_or(&user.username);
        let client = self.backend.client_by_client_id(client_id).await?;
        let managed = client
            .attributes
            .get(&self.managed_key())
            .map(String::as_str);
        let client_tenant = client
            .attributes
            .get(&self.tenant_key())
            .map(String::as_str);
        if managed != Some("true") || client_tenant != Some(tenant) {
            return Err(IdentityError::new(
                ErrorCode::NotFound,
                "service account not found",
            ));
        }
        Ok(client)
    }
}

pub fn validate_options(opts: &Options) -> Result<()> {
    if opts.app.is_empty() {
        return Err(IdentityError::new(
            ErrorCode::InvalidArgument,
            "keycloak: app is required",
        ));
    }
    if opts.issuer.is_empty() {
        return Err(IdentityError::new(
            ErrorCode::InvalidArgument,
            "keycloak: issuer is required",
        ));
    }
    if opts.client_id.is_empty() || opts.client_secret.is_empty() {
        return Err(IdentityError::new(
            ErrorCode::InvalidArgument,
            "keycloak: client id and secret are required",
        ));
    }
    if opts.bootstrap.is_set() && !opts.bootstrap.is_complete() {
        return Err(IdentityError::new(
            ErrorCode::InvalidArgument,
            "keycloak: bootstrap needs a tenant and an admin email and password, a service account client id and secret, or both",
        ));
    }
    if opts.admin_username.is_empty() != opts.admin_password.is_empty() {
        return Err(IdentityError::new(
            ErrorCode::InvalidArgument,
            "keycloak: admin username and password go together",
        ));
    }
    let _ = role_keys();
    Ok(())
}

#[async_trait]
impl Authenticator for Provider {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller> {
        if let Some(auth_val) = headers
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            && let Some(bearer) = auth_val.strip_prefix("Bearer ")
            && !bearer.is_empty()
        {
            return self.authenticate_token(bearer).await;
        }
        if let Some(session) = self.session_from_cookie(headers) {
            return self.authenticate_session(&session).await;
        }
        Err(IdentityError::new(
            ErrorCode::Unauthenticated,
            "no credentials",
        ))
    }
}

#[async_trait]
impl AuthServiceHandler for Provider {
    async fn get_auth_config(
        &self,
        _req: ConnectRequest<GetAuthConfigRequest>,
    ) -> Result<ConnectResponse<GetAuthConfigResponse>> {
        Ok(ConnectResponse::new(GetAuthConfigResponse {
            issuer: self.issuer.clone(),
            service_account_scopes: vec!["openid".to_string(), "organization".to_string()],
            invite_only: self.invite_only,
        }))
    }

    async fn login(
        &self,
        req: ConnectRequest<LoginRequest>,
    ) -> Result<ConnectResponse<LoginResponse>> {
        if req.msg.login_name.is_empty() || req.msg.password.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "login_name and password are required",
            ));
        }
        let token = self
            .backend
            .password_grant(&req.msg.login_name, &req.msg.password)
            .await?;
        let mut res = ConnectResponse::new(LoginResponse {});
        let max_age = i64::try_from(SESSION_LIFETIME.as_secs()).unwrap_or(2_592_000);
        res.add_header(
            "Set-Cookie",
            self.session_cookie(&token.refresh_token, max_age),
        );
        Ok(res)
    }

    async fn logout(
        &self,
        req: ConnectRequest<LogoutRequest>,
    ) -> Result<ConnectResponse<LogoutResponse>> {
        if let Some(session) = self.session_from_cookie(req.headers()) {
            if let Ok(mut cache) = self.callers.write() {
                cache.remove(&session);
            }
            self.backend.revoke_token(&session).await;
        }
        let mut res = ConnectResponse::new(LogoutResponse {});
        res.add_header("Set-Cookie", self.session_cookie("", -1));
        Ok(res)
    }

    async fn get_session(
        &self,
        _req: ConnectRequest<GetSessionRequest>,
    ) -> Result<ConnectResponse<GetSessionResponse>> {
        let Some(caller) = caller_from_current() else {
            return Err(IdentityError::new(
                ErrorCode::Unauthenticated,
                "unauthenticated",
            ));
        };
        let user = self.backend.get_user(&caller.user_id).await?;
        Ok(ConnectResponse::new(GetSessionResponse {
            user_id: caller.user_id,
            name: user.display_name(),
            email: user.email,
            avatar_url: String::new(),
        }))
    }

    async fn register(
        &self,
        req: ConnectRequest<RegisterRequest>,
    ) -> Result<ConnectResponse<RegisterResponse>> {
        if self.invite_only {
            return Err(IdentityError::new(
                ErrorCode::PermissionDenied,
                "sign-up is closed on this deployment; ask an admin for an invitation",
            ));
        }
        let m = &req.msg;
        if m.org_name.is_empty()
            || m.given_name.is_empty()
            || m.family_name.is_empty()
            || m.email.is_empty()
            || m.password.is_empty()
        {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "org_name, given_name, family_name, email, and password are required",
            ));
        }
        let org_alias = alias(&m.org_name);
        let org_id = self
            .backend
            .create_organization(OrganizationRep {
                id: String::new(),
                name: m.org_name.clone(),
                alias: org_alias.clone(),
            })
            .await?;
        let user_id = match self
            .backend
            .create_user(
                UserRep {
                    id: String::new(),
                    username: m.email.clone(),
                    email: m.email.clone(),
                    first_name: m.given_name.clone(),
                    last_name: m.family_name.clone(),
                    enabled: true,
                    email_verified: true,
                    attributes: HashMap::new(),
                },
                Some(m.password.clone()),
            )
            .await
        {
            Ok(id) => id,
            Err(e) => {
                let _ = self.backend.delete_organization(&org_id).await;
                return Err(e);
            }
        };
        if let Err(e) = self.backend.add_member(&org_id, &user_id).await {
            let _ = self.backend.delete_user(&user_id).await;
            return Err(e);
        }
        if let Err(e) = self
            .backend
            .grant_role(&user_id, role_key(Role::Admin))
            .await
        {
            let _ = self.backend.delete_user(&user_id).await;
            return Err(e);
        }
        Ok(ConnectResponse::new(RegisterResponse {
            tenant_id: org_alias,
        }))
    }

    async fn list_members(
        &self,
        _req: ConnectRequest<ListMembersRequest>,
    ) -> Result<ConnectResponse<ListMembersResponse>> {
        let Some(caller) = caller_from_current() else {
            return Err(IdentityError::new(
                ErrorCode::Unauthenticated,
                "unauthenticated",
            ));
        };
        let org = self
            .backend
            .organization_by_alias(&caller.tenant_external_id)
            .await?;
        let members = self.backend.members(&org.id).await?;
        let roles = self.backend.roles_by_user().await?;
        let mut out = Vec::with_capacity(members.len());
        for member in members {
            if member.is_service_account() {
                continue;
            }
            let user = self.backend.get_user(&member.id).await?;
            let role = roles.get(&user.id).copied().unwrap_or(Role::Unspecified);
            out.push(Member {
                user_id: user.id.clone(),
                name: user.display_name(),
                email: user.email,
                role,
            });
        }
        Ok(ConnectResponse::new(ListMembersResponse {
            members: out,
            can_manage: caller.is_admin(),
        }))
    }

    async fn invite_member(
        &self,
        req: ConnectRequest<InviteMemberRequest>,
    ) -> Result<ConnectResponse<InviteMemberResponse>> {
        let caller = Self::admin_caller()?;
        let m = &req.msg;
        if m.email.is_empty() || m.given_name.is_empty() || m.family_name.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "email, given_name, and family_name are required",
            ));
        }
        let rkey = role_key(m.role);
        if rkey.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "role is required",
            ));
        }
        let org = self
            .backend
            .organization_by_alias(&caller.tenant_external_id)
            .await?;
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let code = hex::encode(raw);
        let expires_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .saturating_add(INVITE_LIFETIME)
            .as_secs();
        let mut attributes = HashMap::new();
        attributes.insert(self.invite_hash_key(), vec![invite_hash(&code)]);
        attributes.insert(self.invite_expires_key(), vec![expires_unix.to_string()]);
        let user_id = self
            .backend
            .create_user(
                UserRep {
                    id: String::new(),
                    username: m.email.clone(),
                    email: m.email.clone(),
                    first_name: m.given_name.clone(),
                    last_name: m.family_name.clone(),
                    enabled: true,
                    email_verified: false,
                    attributes,
                },
                None,
            )
            .await?;
        if let Err(e) = self.backend.add_member(&org.id, &user_id).await {
            let _ = self.backend.delete_user(&user_id).await;
            return Err(e);
        }
        if let Err(e) = self.backend.grant_role(&user_id, rkey).await {
            let _ = self.backend.delete_user(&user_id).await;
            return Err(e);
        }
        Ok(ConnectResponse::new(InviteMemberResponse { user_id, code }))
    }

    async fn accept_invite(
        &self,
        req: ConnectRequest<AcceptInviteRequest>,
    ) -> Result<ConnectResponse<AcceptInviteResponse>> {
        let m = &req.msg;
        if m.user_id.is_empty() || m.code.is_empty() || m.password.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "user_id, code, and password are required",
            ));
        }
        let invalid =
            || IdentityError::new(ErrorCode::Unauthenticated, "invalid or expired invite");
        let mut user = self.backend.get_user(&m.user_id).await.map_err(|e| {
            if e.code == ErrorCode::Unavailable {
                e
            } else {
                invalid()
            }
        })?;
        let hash = user
            .attributes
            .get(&self.invite_hash_key())
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_default();
        let expires: u64 = user
            .attributes
            .get(&self.invite_expires_key())
            .and_then(|v| v.first())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let expected_hash = invite_hash(&m.code);
        if hash.is_empty()
            || !bool::from(hash.as_bytes().ct_eq(expected_hash.as_bytes()))
            || now_unix > expires
        {
            return Err(invalid());
        }
        self.backend.reset_password(&m.user_id, &m.password).await?;
        user.attributes.remove(&self.invite_hash_key());
        user.attributes.remove(&self.invite_expires_key());
        user.email_verified = true;
        self.backend.update_user(user).await?;
        Ok(ConnectResponse::new(AcceptInviteResponse {}))
    }

    async fn set_member_role(
        &self,
        req: ConnectRequest<SetMemberRoleRequest>,
    ) -> Result<ConnectResponse<SetMemberRoleResponse>> {
        let caller = Self::admin_caller()?;
        if req.msg.user_id.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "user_id is required",
            ));
        }
        let rkey = role_key(req.msg.role);
        if rkey.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "role is required",
            ));
        }
        let org = self
            .backend
            .organization_by_alias(&caller.tenant_external_id)
            .await?;
        self.require_member(&org, &req.msg.user_id).await?;
        self.backend.grant_role(&req.msg.user_id, rkey).await?;
        Ok(ConnectResponse::new(SetMemberRoleResponse {}))
    }

    async fn remove_member(
        &self,
        req: ConnectRequest<RemoveMemberRequest>,
    ) -> Result<ConnectResponse<RemoveMemberResponse>> {
        let caller = Self::admin_caller()?;
        let user_id = &req.msg.user_id;
        if user_id.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "user_id is required",
            ));
        }
        if user_id == &caller.user_id {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "you cannot remove yourself",
            ));
        }
        let org = self
            .backend
            .organization_by_alias(&caller.tenant_external_id)
            .await?;
        self.require_member(&org, user_id).await?;
        self.backend.delete_user(user_id).await?;
        Ok(ConnectResponse::new(RemoveMemberResponse {}))
    }

    async fn get_token(
        &self,
        req: ConnectRequest<GetTokenRequest>,
    ) -> Result<ConnectResponse<GetTokenResponse>> {
        if req.msg.client_id.is_empty() || req.msg.client_secret.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "client_id and client_secret are required",
            ));
        }
        let token = self
            .backend
            .client_credentials_grant(&req.msg.client_id, &req.msg.client_secret)
            .await?;
        Ok(ConnectResponse::new(GetTokenResponse {
            access_token: token.access_token,
            expires_in: token.expires_in,
        }))
    }

    async fn list_service_accounts(
        &self,
        _req: ConnectRequest<ListServiceAccountsRequest>,
    ) -> Result<ConnectResponse<ListServiceAccountsResponse>> {
        let Some(caller) = caller_from_current() else {
            return Err(IdentityError::new(
                ErrorCode::Unauthenticated,
                "unauthenticated",
            ));
        };
        let clients = self.backend.list_clients().await?;
        let roles = self.backend.roles_by_user().await?;
        let mut accounts = Vec::new();
        for client in clients {
            let managed = client
                .attributes
                .get(&self.managed_key())
                .map(String::as_str);
            let tenant = client
                .attributes
                .get(&self.tenant_key())
                .map(String::as_str);
            if managed == Some("true") && tenant == Some(caller.tenant_external_id.as_str()) {
                let user = self.backend.service_account_user(&client.id).await?;
                let role = roles.get(&user.id).copied().unwrap_or(Role::Unspecified);
                accounts.push(ServiceAccount {
                    user_id: user.id,
                    client_id: client.client_id,
                    name: client.name,
                    description: client.description,
                    role,
                });
            }
        }
        Ok(ConnectResponse::new(ListServiceAccountsResponse {
            service_accounts: accounts,
            can_manage: caller.is_admin(),
        }))
    }

    async fn create_service_account(
        &self,
        req: ConnectRequest<CreateServiceAccountRequest>,
    ) -> Result<ConnectResponse<CreateServiceAccountResponse>> {
        let caller = Self::admin_caller()?;
        let name = req.msg.name.trim().to_string();
        if name.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "name is required",
            ));
        }
        let rkey = role_key(req.msg.role);
        if rkey.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "role is required",
            ));
        }
        let org = self
            .backend
            .organization_by_alias(&caller.tenant_external_id)
            .await?;
        let mut raw = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut raw);
        let client_id = format!(
            "{}{}",
            self.service_account_client_prefix(),
            hex::encode(raw)
        );
        let description = req.msg.description.trim().to_string();
        let mut attributes = HashMap::new();
        attributes.insert(self.managed_key(), "true".to_string());
        attributes.insert(self.tenant_key(), caller.tenant_external_id.clone());
        let id = self
            .backend
            .create_client(ClientRep {
                id: String::new(),
                client_id: client_id.clone(),
                secret: String::new(),
                name: name.clone(),
                description: description.clone(),
                attributes,
            })
            .await?;
        let user = match self.backend.service_account_user(&id).await {
            Ok(u) => u,
            Err(e) => {
                let _ = self.backend.delete_client(&id).await;
                return Err(e);
            }
        };
        if let Err(e) = self.backend.add_member(&org.id, &user.id).await {
            let _ = self.backend.delete_client(&id).await;
            return Err(e);
        }
        if let Err(e) = self.backend.grant_role(&user.id, rkey).await {
            let _ = self.backend.delete_client(&id).await;
            return Err(e);
        }
        let secret = match self.backend.client_secret(&id).await {
            Ok(s) => s,
            Err(e) => {
                let _ = self.backend.delete_client(&id).await;
                return Err(e);
            }
        };
        Ok(ConnectResponse::new(CreateServiceAccountResponse {
            service_account: Some(ServiceAccount {
                user_id: user.id,
                client_id,
                name,
                description,
                role: req.msg.role,
            }),
            client_secret: secret,
        }))
    }

    async fn rotate_service_account_secret(
        &self,
        req: ConnectRequest<RotateServiceAccountSecretRequest>,
    ) -> Result<ConnectResponse<RotateServiceAccountSecretResponse>> {
        let caller = Self::admin_caller()?;
        if req.msg.user_id.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "user_id is required",
            ));
        }
        let client = self
            .require_service_account(&caller.tenant_external_id, &req.msg.user_id)
            .await?;
        let secret = self.backend.regenerate_client_secret(&client.id).await?;
        Ok(ConnectResponse::new(RotateServiceAccountSecretResponse {
            client_id: client.client_id,
            client_secret: secret,
        }))
    }

    async fn remove_service_account(
        &self,
        req: ConnectRequest<RemoveServiceAccountRequest>,
    ) -> Result<ConnectResponse<RemoveServiceAccountResponse>> {
        let caller = Self::admin_caller()?;
        if req.msg.user_id.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::InvalidArgument,
                "user_id is required",
            ));
        }
        let client = self
            .require_service_account(&caller.tenant_external_id, &req.msg.user_id)
            .await?;
        self.backend.delete_client(&client.id).await?;
        Ok(ConnectResponse::new(RemoveServiceAccountResponse {}))
    }
}

impl ProviderTrait for Provider {}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_split_issuer() {
        let (server, realm) = split_issuer("https://auth.example.com/realms/galaxy").unwrap();
        assert_eq!(server, "https://auth.example.com");
        assert_eq!(realm, "galaxy");

        assert!(split_issuer("https://auth.example.com/other/galaxy").is_err());
        assert!(split_issuer("https://auth.example.com/realms/").is_err());
        assert!(split_issuer("https://auth.example.com/realms/a/b").is_err());
    }

    #[test]
    fn test_alias() {
        assert_eq!(alias("Galaxy IO Inc."), "galaxy-io-inc");
        assert_eq!(alias("---"), "org");
    }

    #[test]
    fn test_bootstrap_validation() {
        let b = Bootstrap::default();
        assert!(!b.is_set());
        assert!(!b.is_complete());

        let b2 = Bootstrap {
            tenant: "acme".to_string(),
            admin_email: "admin@acme.io".to_string(),
            admin_password: "secret".to_string(),
            ..Bootstrap::default()
        };
        assert!(b2.is_set());
        assert!(b2.is_complete());
    }
}

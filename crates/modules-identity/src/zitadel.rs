//! Package `zitadel` adapts a self-hosted Zitadel instance to the app's identity port.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use http::HeaderMap;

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
    caller_from_current, role_from_key, role_key,
};

pub const CLAIM_ORG_ID: &str = "urn:zitadel:iam:user:resourceowner:id";
pub const CLAIM_ORG_NAME: &str = "urn:zitadel:iam:user:resourceowner:name";
pub const SESSION_LIFETIME: Duration = Duration::from_secs(30 * 24 * 3600);
pub const CALLER_CACHE_TTL: Duration = Duration::from_secs(60);

/// `Options` configures a Zitadel `Provider`.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub app: String,
    pub issuer: String,
    pub pat: String,
    pub ui_origin: String,
    pub bootstrap: Bootstrap,
}

/// `Bootstrap` names a tenant and the person who administers it.
#[derive(Debug, Clone, Default)]
pub struct Bootstrap {
    pub tenant: String,
    pub admin_email: String,
    pub admin_password: String,
}

impl Bootstrap {
    pub fn is_set(&self) -> bool {
        !self.tenant.is_empty() || !self.admin_email.is_empty() || !self.admin_password.is_empty()
    }

    pub fn is_complete(&self) -> bool {
        !self.tenant.is_empty() && !self.admin_email.is_empty() && !self.admin_password.is_empty()
    }
}

/// `SessionRef` identifies a Zitadel session together with its token (`<id>.<token>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionRef {
    pub id: String,
    pub token: String,
}

impl SessionRef {
    pub fn parse(raw: &str) -> Option<Self> {
        let (id, token) = raw.split_once('.')?;
        if id.is_empty() || token.is_empty() {
            return None;
        }
        Some(Self {
            id: id.to_string(),
            token: token.to_string(),
        })
    }

    pub fn as_cookie_value(&self) -> String {
        format!("{}.{}", self.id, self.token)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ZitadelTokenClaims {
    pub sub: String,
    pub org_id: String,
    pub org_name: String,
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ZitadelSessionInfo {
    pub user_id: String,
    pub org_id: String,
    pub expired: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ZitadelUser {
    pub user_id: String,
    pub org_id: String,
    pub display_name: String,
    pub given_name: String,
    pub family_name: String,
    pub email: String,
    pub avatar_url: String,
    pub is_machine: bool,
    pub machine_description: String,
}

#[async_trait]
pub trait ZitadelBackend: Send + Sync {
    fn project_id(&self) -> &str;
    async fn verify_token(&self, bearer: &str) -> Result<ZitadelTokenClaims>;
    async fn get_session(&self, session: &SessionRef) -> Result<ZitadelSessionInfo>;
    async fn create_session(&self, login_name: &str, password: &str) -> Result<SessionRef>;
    async fn delete_session(&self, session: &SessionRef);
    async fn user_roles(&self, user_id: &str) -> Result<Vec<Role>>;
    async fn roles_by_user(&self, org_id: &str) -> Result<HashMap<String, Role>>;
    async fn get_user_by_id(&self, user_id: &str) -> Result<ZitadelUser>;
    async fn list_human_users(&self, org_id: &str) -> Result<Vec<ZitadelUser>>;
    async fn list_machine_users(&self, org_id: &str) -> Result<Vec<ZitadelUser>>;
    async fn register_org_and_admin(&self, req: &RegisterRequest) -> Result<(String, String)>;
    async fn grant_role(&self, org_id: &str, user_id: &str, role_key: &str) -> Result<()>;
    async fn set_member_role(&self, org_id: &str, user_id: &str, role_key: &str) -> Result<()>;
    async fn invite_member(
        &self,
        org_id: &str,
        req: &InviteMemberRequest,
    ) -> Result<(String, String)>;
    async fn accept_invite(&self, req: &AcceptInviteRequest) -> Result<()>;
    async fn delete_user(&self, user_id: &str) -> Result<()>;
    async fn client_credentials_grant(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<(String, i32)>;
    async fn create_machine_user(
        &self,
        org_id: &str,
        name: &str,
        description: &str,
        role_key: &str,
    ) -> Result<(String, String)>;
    async fn rotate_machine_secret(&self, org_id: &str, user_id: &str) -> Result<String>;
    async fn remove_machine_user(&self, org_id: &str, user_id: &str) -> Result<()>;
}

#[derive(Debug, Clone)]
struct CachedCaller {
    caller: Caller,
    expires: Instant,
}

/// Zitadel `Provider` implementing `Authenticator`, `AuthServiceHandler`, and `Provider`.
pub struct Provider {
    app: String,
    issuer: String,
    secure_cookies: bool,
    invite_only: bool,
    backend: Arc<dyn ZitadelBackend>,
    callers: RwLock<HashMap<SessionRef, CachedCaller>>,
}

impl Provider {
    pub fn with_backend(opts: Options, backend: Arc<dyn ZitadelBackend>) -> Result<Self> {
        validate_options(&opts)?;
        Ok(Self {
            app: opts.app,
            issuer: opts.issuer.trim_end_matches('/').to_string(),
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

    pub fn session_from_cookie(&self, headers: &HeaderMap) -> Option<SessionRef> {
        let cookie_name = self.session_cookie_name();
        for header_val in headers.get_all(http::header::COOKIE) {
            if let Ok(raw) = header_val.to_str() {
                for part in raw.split(';') {
                    let trimmed = part.trim();
                    if let Some((k, v)) = trimmed.split_once('=')
                        && k.trim() == cookie_name
                        && let Some(parsed) = SessionRef::parse(v.trim())
                    {
                        return Some(parsed);
                    }
                }
            }
        }
        None
    }

    pub fn service_account_scopes(&self) -> Vec<String> {
        vec![
            "openid".to_string(),
            "urn:zitadel:iam:user:resourceowner".to_string(),
            format!(
                "urn:zitadel:iam:org:project:id:{}:aud",
                self.backend.project_id()
            ),
            "urn:zitadel:iam:org:projects:roles".to_string(),
        ]
    }

    async fn authenticate_token(&self, bearer: &str) -> Result<Caller> {
        let claims = self.backend.verify_token(bearer).await?;
        if claims.org_id.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::Unauthenticated,
                "token carries no organization; request the resourceowner scope",
            ));
        }
        let mut roles = Vec::new();
        for key in &claims.roles {
            let role = role_from_key(key);
            if role != Role::Unspecified {
                roles.push(role);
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
            tenant_external_id: claims.org_id,
            tenant_name: claims.org_name,
            roles,
            ..Caller::default()
        })
    }

    async fn authenticate_session(&self, session_ref: SessionRef) -> Result<Caller> {
        let now = Instant::now();
        if let Ok(cache) = self.callers.read()
            && let Some(entry) = cache.get(&session_ref)
            && now < entry.expires
        {
            return Ok(entry.caller.clone());
        }
        let info = self.backend.get_session(&session_ref).await?;
        if info.expired {
            return Err(IdentityError::new(
                ErrorCode::Unauthenticated,
                "session expired",
            ));
        }
        if info.user_id.is_empty() || info.org_id.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::Unauthenticated,
                "session carries no user",
            ));
        }
        let roles = self.backend.user_roles(&info.user_id).await?;
        let caller = Caller {
            user_id: info.user_id,
            tenant_external_id: info.org_id,
            roles,
            ..Caller::default()
        };
        if let Ok(mut cache) = self.callers.write() {
            cache.retain(|_, v| now < v.expires);
            cache.insert(
                session_ref,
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
}

pub fn validate_options(opts: &Options) -> Result<()> {
    if opts.app.is_empty() {
        return Err(IdentityError::new(
            ErrorCode::InvalidArgument,
            "zitadel: app is required",
        ));
    }
    if opts.issuer.is_empty() {
        return Err(IdentityError::new(
            ErrorCode::InvalidArgument,
            "zitadel: issuer is required",
        ));
    }
    if opts.pat.is_empty() {
        return Err(IdentityError::new(
            ErrorCode::InvalidArgument,
            "zitadel: personal access token is required",
        ));
    }
    if opts.bootstrap.is_set() && !opts.bootstrap.is_complete() {
        return Err(IdentityError::new(
            ErrorCode::InvalidArgument,
            "zitadel: bootstrap needs a tenant, an admin email, and an admin password",
        ));
    }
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
        if let Some(session_ref) = self.session_from_cookie(headers) {
            return self.authenticate_session(session_ref).await;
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
            service_account_scopes: self.service_account_scopes(),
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
        let session = self
            .backend
            .create_session(&req.msg.login_name, &req.msg.password)
            .await?;
        let mut res = ConnectResponse::new(LoginResponse {});
        let max_age = i64::try_from(SESSION_LIFETIME.as_secs()).unwrap_or(2_592_000);
        res.add_header(
            "Set-Cookie",
            self.session_cookie(&session.as_cookie_value(), max_age),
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
            self.backend.delete_session(&session).await;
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
        let user = self.backend.get_user_by_id(&caller.user_id).await?;
        Ok(ConnectResponse::new(GetSessionResponse {
            user_id: caller.user_id,
            name: user.display_name,
            email: user.email,
            avatar_url: user.avatar_url,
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
        let (org_id, admin_user_id) = self.backend.register_org_and_admin(m).await?;
        self.backend
            .grant_role(&org_id, &admin_user_id, role_key(Role::Admin))
            .await?;
        Ok(ConnectResponse::new(RegisterResponse { tenant_id: org_id }))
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
        self.backend.accept_invite(m).await?;
        Ok(ConnectResponse::new(AcceptInviteResponse {}))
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
        let org_id = &caller.tenant_external_id;
        let users = self.backend.list_human_users(org_id).await?;
        let roles = self.backend.roles_by_user(org_id).await?;
        let mut members = Vec::with_capacity(users.len());
        for u in users {
            let name = format!("{} {}", u.given_name, u.family_name)
                .trim()
                .to_string();
            let role = roles.get(&u.user_id).copied().unwrap_or(Role::Unspecified);
            members.push(Member {
                user_id: u.user_id,
                name,
                email: u.email,
                role,
            });
        }
        Ok(ConnectResponse::new(ListMembersResponse {
            members,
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
        let (user_id, code) = self
            .backend
            .invite_member(&caller.tenant_external_id, m)
            .await?;
        if let Err(e) = self
            .backend
            .grant_role(&caller.tenant_external_id, &user_id, rkey)
            .await
        {
            let _ = self.backend.delete_user(&user_id).await;
            return Err(e);
        }
        Ok(ConnectResponse::new(InviteMemberResponse { user_id, code }))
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
        self.backend
            .set_member_role(&caller.tenant_external_id, &req.msg.user_id, rkey)
            .await?;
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
        let target = self
            .backend
            .get_user_by_id(user_id)
            .await
            .map_err(|_| IdentityError::new(ErrorCode::NotFound, "member not found"))?;
        if target.org_id != caller.tenant_external_id {
            return Err(IdentityError::new(ErrorCode::NotFound, "member not found"));
        }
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
        let (access_token, expires_in) = self
            .backend
            .client_credentials_grant(&req.msg.client_id, &req.msg.client_secret)
            .await?;
        Ok(ConnectResponse::new(GetTokenResponse {
            access_token,
            expires_in,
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
        let org_id = &caller.tenant_external_id;
        let users = self.backend.list_machine_users(org_id).await?;
        let roles = self.backend.roles_by_user(org_id).await?;
        let mut accounts = Vec::with_capacity(users.len());
        for u in users {
            let role = roles.get(&u.user_id).copied().unwrap_or(Role::Unspecified);
            accounts.push(ServiceAccount {
                user_id: u.user_id.clone(),
                client_id: u.user_id,
                name: u.display_name,
                description: u.machine_description,
                role,
            });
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
        let description = req.msg.description.trim().to_string();
        let (user_id, secret) = self
            .backend
            .create_machine_user(&caller.tenant_external_id, &name, &description, rkey)
            .await?;
        Ok(ConnectResponse::new(CreateServiceAccountResponse {
            service_account: Some(ServiceAccount {
                user_id: user_id.clone(),
                client_id: user_id,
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
        let secret = self
            .backend
            .rotate_machine_secret(&caller.tenant_external_id, &req.msg.user_id)
            .await?;
        Ok(ConnectResponse::new(RotateServiceAccountSecretResponse {
            client_id: req.msg.user_id,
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
        self.backend
            .remove_machine_user(&caller.tenant_external_id, &req.msg.user_id)
            .await?;
        Ok(ConnectResponse::new(RemoveServiceAccountResponse {}))
    }
}

impl ProviderTrait for Provider {}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_session_ref_parse() {
        let parsed = SessionRef::parse("sess123.tok456").unwrap();
        assert_eq!(parsed.id, "sess123");
        assert_eq!(parsed.token, "tok456");
        assert_eq!(parsed.as_cookie_value(), "sess123.tok456");

        assert!(SessionRef::parse("sess123").is_none());
        assert!(SessionRef::parse(".tok456").is_none());
        assert!(SessionRef::parse("sess123.").is_none());
    }
}

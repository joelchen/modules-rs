use std::collections::HashMap;

use async_trait::async_trait;
use http::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::{IdentityError, Result};

/// `Role` is an application permission level (`auth.v1.Role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(i32)]
pub enum Role {
    #[default]
    #[serde(rename = "ROLE_UNSPECIFIED")]
    Unspecified = 0,
    #[serde(rename = "ROLE_ADMIN", alias = "admin")]
    Admin = 1,
    #[serde(rename = "ROLE_CREATOR", alias = "creator")]
    Creator = 2,
    #[serde(rename = "ROLE_VIEWER", alias = "viewer")]
    Viewer = 3,
}

impl Role {
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    pub const fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Admin,
            2 => Self::Creator,
            3 => Self::Viewer,
            _ => Self::Unspecified,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GetAuthConfigRequest {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GetAuthConfigResponse {
    #[serde(alias = "issuer")]
    pub issuer: String,
    #[serde(alias = "service_account_scopes")]
    pub service_account_scopes: Vec<String>,
    #[serde(alias = "invite_only")]
    pub invite_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LoginRequest {
    #[serde(alias = "login_name")]
    pub login_name: String,
    #[serde(alias = "password")]
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LoginResponse {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GetTokenRequest {
    #[serde(alias = "client_id")]
    pub client_id: String,
    #[serde(alias = "client_secret")]
    pub client_secret: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GetTokenResponse {
    #[serde(alias = "access_token")]
    pub access_token: String,
    #[serde(alias = "expires_in")]
    pub expires_in: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LogoutRequest {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LogoutResponse {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GetSessionRequest {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GetSessionResponse {
    #[serde(alias = "user_id")]
    pub user_id: String,
    #[serde(alias = "name")]
    pub name: String,
    #[serde(alias = "email")]
    pub email: String,
    #[serde(alias = "avatar_url")]
    pub avatar_url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RegisterRequest {
    #[serde(alias = "org_name")]
    pub org_name: String,
    #[serde(alias = "given_name")]
    pub given_name: String,
    #[serde(alias = "family_name")]
    pub family_name: String,
    #[serde(alias = "email")]
    pub email: String,
    #[serde(alias = "password")]
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RegisterResponse {
    #[serde(alias = "tenant_id")]
    pub tenant_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AcceptInviteRequest {
    #[serde(alias = "user_id")]
    pub user_id: String,
    #[serde(alias = "code")]
    pub code: String,
    #[serde(alias = "password")]
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AcceptInviteResponse {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Member {
    #[serde(alias = "user_id")]
    pub user_id: String,
    #[serde(alias = "name")]
    pub name: String,
    #[serde(alias = "email")]
    pub email: String,
    #[serde(alias = "role")]
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ListMembersRequest {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ListMembersResponse {
    #[serde(alias = "members")]
    pub members: Vec<Member>,
    #[serde(alias = "can_manage")]
    pub can_manage: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct InviteMemberRequest {
    #[serde(alias = "email")]
    pub email: String,
    #[serde(alias = "given_name")]
    pub given_name: String,
    #[serde(alias = "family_name")]
    pub family_name: String,
    #[serde(alias = "role")]
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct InviteMemberResponse {
    #[serde(alias = "user_id")]
    pub user_id: String,
    #[serde(alias = "code")]
    pub code: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SetMemberRoleRequest {
    #[serde(alias = "user_id")]
    pub user_id: String,
    #[serde(alias = "role")]
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SetMemberRoleResponse {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RemoveMemberRequest {
    #[serde(alias = "user_id")]
    pub user_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RemoveMemberResponse {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ServiceAccount {
    #[serde(alias = "user_id")]
    pub user_id: String,
    #[serde(alias = "client_id")]
    pub client_id: String,
    #[serde(alias = "name")]
    pub name: String,
    #[serde(alias = "description")]
    pub description: String,
    #[serde(alias = "role")]
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ListServiceAccountsRequest {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ListServiceAccountsResponse {
    #[serde(alias = "service_accounts")]
    pub service_accounts: Vec<ServiceAccount>,
    #[serde(alias = "can_manage")]
    pub can_manage: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CreateServiceAccountRequest {
    #[serde(alias = "name")]
    pub name: String,
    #[serde(alias = "description")]
    pub description: String,
    #[serde(alias = "role")]
    pub role: Role,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CreateServiceAccountResponse {
    #[serde(alias = "service_account")]
    pub service_account: Option<ServiceAccount>,
    #[serde(alias = "client_secret")]
    pub client_secret: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RotateServiceAccountSecretRequest {
    #[serde(alias = "user_id")]
    pub user_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RotateServiceAccountSecretResponse {
    #[serde(alias = "client_id")]
    pub client_id: String,
    #[serde(alias = "client_secret")]
    pub client_secret: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RemoveServiceAccountRequest {
    #[serde(alias = "user_id")]
    pub user_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RemoveServiceAccountResponse {}

/// ConnectRPC-compatible request envelope carrying headers and message payload.
#[derive(Debug, Clone)]
pub struct ConnectRequest<T> {
    pub msg: T,
    pub headers: HeaderMap,
}

impl<T> ConnectRequest<T> {
    pub fn new(msg: T) -> Self {
        Self {
            msg,
            headers: HeaderMap::new(),
        }
    }

    pub fn with_headers(msg: T, headers: HeaderMap) -> Self {
        Self { msg, headers }
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }
}

/// ConnectRPC-compatible response envelope carrying response headers and message payload.
#[derive(Debug, Clone)]
pub struct ConnectResponse<T> {
    pub msg: T,
    pub headers: HashMap<String, Vec<String>>,
}

impl<T> ConnectResponse<T> {
    pub fn new(msg: T) -> Self {
        Self {
            msg,
            headers: HashMap::new(),
        }
    }

    pub fn add_header(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.headers
            .entry(key.into())
            .or_default()
            .push(value.into());
    }
}

/// `AuthServiceHandler` mirrors `authv1connect.AuthServiceHandler` from `galaxy-io/modules/identity`.
#[async_trait]
pub trait AuthServiceHandler: Send + Sync {
    async fn get_auth_config(
        &self,
        _req: ConnectRequest<GetAuthConfigRequest>,
    ) -> Result<ConnectResponse<GetAuthConfigResponse>> {
        Err(IdentityError::unimplemented("GetAuthConfig"))
    }

    async fn login(
        &self,
        _req: ConnectRequest<LoginRequest>,
    ) -> Result<ConnectResponse<LoginResponse>> {
        Err(IdentityError::unimplemented("Login"))
    }

    async fn get_token(
        &self,
        _req: ConnectRequest<GetTokenRequest>,
    ) -> Result<ConnectResponse<GetTokenResponse>> {
        Err(IdentityError::unimplemented("GetToken"))
    }

    async fn logout(
        &self,
        _req: ConnectRequest<LogoutRequest>,
    ) -> Result<ConnectResponse<LogoutResponse>> {
        Err(IdentityError::unimplemented("Logout"))
    }

    async fn register(
        &self,
        _req: ConnectRequest<RegisterRequest>,
    ) -> Result<ConnectResponse<RegisterResponse>> {
        Err(IdentityError::unimplemented("Register"))
    }

    async fn accept_invite(
        &self,
        _req: ConnectRequest<AcceptInviteRequest>,
    ) -> Result<ConnectResponse<AcceptInviteResponse>> {
        Err(IdentityError::unimplemented("AcceptInvite"))
    }

    async fn get_session(
        &self,
        _req: ConnectRequest<GetSessionRequest>,
    ) -> Result<ConnectResponse<GetSessionResponse>> {
        Err(IdentityError::unimplemented("GetSession"))
    }

    async fn list_members(
        &self,
        _req: ConnectRequest<ListMembersRequest>,
    ) -> Result<ConnectResponse<ListMembersResponse>> {
        Err(IdentityError::unimplemented("ListMembers"))
    }

    async fn invite_member(
        &self,
        _req: ConnectRequest<InviteMemberRequest>,
    ) -> Result<ConnectResponse<InviteMemberResponse>> {
        Err(IdentityError::unimplemented("InviteMember"))
    }

    async fn set_member_role(
        &self,
        _req: ConnectRequest<SetMemberRoleRequest>,
    ) -> Result<ConnectResponse<SetMemberRoleResponse>> {
        Err(IdentityError::unimplemented("SetMemberRole"))
    }

    async fn remove_member(
        &self,
        _req: ConnectRequest<RemoveMemberRequest>,
    ) -> Result<ConnectResponse<RemoveMemberResponse>> {
        Err(IdentityError::unimplemented("RemoveMember"))
    }

    async fn list_service_accounts(
        &self,
        _req: ConnectRequest<ListServiceAccountsRequest>,
    ) -> Result<ConnectResponse<ListServiceAccountsResponse>> {
        Err(IdentityError::unimplemented("ListServiceAccounts"))
    }

    async fn create_service_account(
        &self,
        _req: ConnectRequest<CreateServiceAccountRequest>,
    ) -> Result<ConnectResponse<CreateServiceAccountResponse>> {
        Err(IdentityError::unimplemented("CreateServiceAccount"))
    }

    async fn rotate_service_account_secret(
        &self,
        _req: ConnectRequest<RotateServiceAccountSecretRequest>,
    ) -> Result<ConnectResponse<RotateServiceAccountSecretResponse>> {
        Err(IdentityError::unimplemented("RotateServiceAccountSecret"))
    }

    async fn remove_service_account(
        &self,
        _req: ConnectRequest<RemoveServiceAccountRequest>,
    ) -> Result<ConnectResponse<RemoveServiceAccountResponse>> {
        Err(IdentityError::unimplemented("RemoveServiceAccount"))
    }
}

//! Package `modules-identity` is the identity port of Galaxy-IO apps (`galaxy-io/modules/identity`).

pub mod keycloak;
pub mod proto;
pub mod proxy;
pub mod zitadel;

use std::future::Future;

use async_trait::async_trait;
use http::{Extensions, HeaderMap};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use proto::{AuthServiceHandler, Role};

/// ConnectRPC / gRPC status code equivalents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
    Unauthenticated,
    PermissionDenied,
    InvalidArgument,
    NotFound,
    AlreadyExists,
    Unavailable,
    Unimplemented,
    Internal,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{code:?}: {message}")]
pub struct IdentityError {
    pub code: ErrorCode,
    pub message: String,
}

impl IdentityError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn unimplemented(method: &str) -> Self {
        Self::new(
            ErrorCode::Unimplemented,
            format!("{method} is unimplemented"),
        )
    }
}

pub type Result<T> = std::result::Result<T, IdentityError>;

/// `Caller` is the resolved identity of a request's sender.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caller {
    /// `user_id` is the identity provider's unique identifier for the user.
    pub user_id: String,
    /// `id` is the app's own user identifier, populated once the server's
    /// interceptor resolves `user_id` against its datastore.
    pub id: String,
    /// `tenant` is the app's own tenant identifier, populated once the server's
    /// interceptor resolves `tenant_external_id` against its datastore.
    pub tenant: String,
    /// `tenant_external_id` is the tenant identifier carried on the wire.
    pub tenant_external_id: String,
    /// `tenant_name` is the human-readable tenant name when the provider carries one.
    pub tenant_name: String,
    /// `roles` are the app roles the caller holds in their tenant.
    pub roles: Vec<Role>,
    /// `service` names a trusted internal caller acting on its own behalf.
    pub service: String,
}

impl Caller {
    /// Reports whether the caller holds `want` in their tenant.
    pub fn has_role(&self, want: Role) -> bool {
        self.roles.contains(&want)
    }

    /// Reports whether the caller administers their tenant.
    pub fn is_admin(&self) -> bool {
        self.has_role(Role::Admin)
    }
}

/// `Authenticator` verifies who sent a request from its HTTP headers.
#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller>;
}

/// `Provider` is a full identity backend: it authenticates requests and serves
/// the `AuthService` RPCs that back sign-in, the team page, and service accounts.
pub trait Provider: Authenticator + AuthServiceHandler {}

const ROLE_KEY_LIST: &[&str] = &["admin", "creator", "viewer"];

/// Returns the wire key a provider stores for an app role, or `""` for `Role::Unspecified`.
pub const fn role_key(role: Role) -> &'static str {
    match role {
        Role::Admin => "admin",
        Role::Creator => "creator",
        Role::Viewer => "viewer",
        Role::Unspecified => "",
    }
}

/// Maps a provider's stored role key onto the app's `Role` enum.
pub fn role_from_key(key: &str) -> Role {
    match key {
        "admin" => Role::Admin,
        "creator" => Role::Creator,
        "viewer" => Role::Viewer,
        _ => Role::Unspecified,
    }
}

/// Returns the wire keys for every defined app role.
pub const fn role_keys() -> &'static [&'static str] {
    ROLE_KEY_LIST
}

tokio::task_local! {
    static CURRENT_CALLER: Caller;
}

/// Runs an async future with `Caller` bound to the task-local context (equivalent to Go's `WithCaller(ctx, c)`).
pub async fn with_caller_scope<F, T>(caller: Caller, fut: F) -> T
where
    F: Future<Output = T>,
{
    CURRENT_CALLER.scope(caller, fut).await
}

/// Reads the `Caller` bound to the current task-local context, if any.
pub fn caller_from_current() -> Option<Caller> {
    CURRENT_CALLER.try_with(Clone::clone).ok()
}

/// Stores `Caller` inside an `http::Extensions` map (used by Axum/Tonic request extensions).
pub fn insert_caller(ext: &mut Extensions, caller: Caller) {
    ext.insert(caller);
}

/// Extracts `Caller` from an `http::Extensions` map (equivalent to Go's `CallerFrom(ctx)`).
pub fn caller_from_extensions(ext: &Extensions) -> Option<&Caller> {
    ext.get::<Caller>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roles_and_caller() {
        assert_eq!(role_key(Role::Admin), "admin");
        assert_eq!(role_key(Role::Creator), "creator");
        assert_eq!(role_key(Role::Viewer), "viewer");
        assert_eq!(role_key(Role::Unspecified), "");

        assert_eq!(role_from_key("admin"), Role::Admin);
        assert_eq!(role_from_key("creator"), Role::Creator);
        assert_eq!(role_from_key("viewer"), Role::Viewer);
        assert_eq!(role_from_key("unknown"), Role::Unspecified);
        assert_eq!(role_keys(), &["admin", "creator", "viewer"]);

        let c = Caller {
            user_id: "u1".to_string(),
            roles: vec![Role::Admin, Role::Viewer],
            ..Caller::default()
        };
        assert!(c.is_admin());
        assert!(c.has_role(Role::Viewer));
        assert!(!c.has_role(Role::Creator));
    }

    #[tokio::test]
    async fn test_caller_context_and_extensions() {
        let caller = Caller {
            user_id: "u42".to_string(),
            tenant_external_id: "t1".to_string(),
            roles: vec![Role::Admin],
            ..Caller::default()
        };
        let mut ext = Extensions::new();
        insert_caller(&mut ext, caller.clone());
        assert_eq!(caller_from_extensions(&ext), Some(&caller));

        let resolved = with_caller_scope(caller.clone(), async { caller_from_current() }).await;
        assert_eq!(resolved, Some(caller));
    }
}

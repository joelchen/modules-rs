//! Package `proxy` trusts identity headers set by an authenticating gateway in
//! front of an app (`X-Forwarded-User`, `X-Forwarded-Tenant`, `X-Forwarded-Service`).

use async_trait::async_trait;
use http::HeaderMap;

use crate::{Authenticator as AuthenticatorTrait, Caller, ErrorCode, IdentityError, Result};

/// `USER_HEADER` carries the gateway's stable user id.
pub const USER_HEADER: &str = "X-Forwarded-User";
/// `TENANT_HEADER` carries the gateway's tenant id.
pub const TENANT_HEADER: &str = "X-Forwarded-Tenant";
/// `SERVICE_HEADER` names a trusted service calling on its own behalf.
pub const SERVICE_HEADER: &str = "X-Forwarded-Service";

/// `Authenticator` reads callers off trusted gateway headers.
#[derive(Debug, Clone, Default)]
pub struct Authenticator {
    tenant: String,
}

impl Authenticator {
    /// Returns an `Authenticator`. A non-empty `tenant` pins the deployment to
    /// that gateway tenant and refuses any other; empty serves whatever tenant
    /// the gateway names.
    pub fn new(tenant: impl Into<String>) -> Self {
        Self {
            tenant: tenant.into(),
        }
    }

    fn header_get<'a>(headers: &'a HeaderMap, key: &str) -> &'a str {
        headers.get(key).and_then(|v| v.to_str().ok()).unwrap_or("")
    }
}

#[async_trait]
impl AuthenticatorTrait for Authenticator {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller> {
        let tenant = Self::header_get(headers, TENANT_HEADER);
        if tenant.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::Unauthenticated,
                "no tenant header",
            ));
        }
        if !self.tenant.is_empty() && tenant != self.tenant {
            return Err(IdentityError::new(
                ErrorCode::PermissionDenied,
                "tenant is not served here",
            ));
        }
        let service = Self::header_get(headers, SERVICE_HEADER);
        if !service.is_empty() {
            return Ok(Caller {
                tenant_external_id: tenant.to_string(),
                service: service.to_string(),
                ..Caller::default()
            });
        }
        let user = Self::header_get(headers, USER_HEADER);
        if user.is_empty() {
            return Err(IdentityError::new(
                ErrorCode::Unauthenticated,
                "no user header",
            ));
        }
        Ok(Caller {
            user_id: user.to_string(),
            tenant_external_id: tenant.to_string(),
            ..Caller::default()
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn make_headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for &(k, v) in pairs {
            if let (Ok(name), Ok(val)) = (
                http::header::HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                map.insert(name, val);
            }
        }
        map
    }

    #[tokio::test]
    async fn test_authenticate_unpinned() {
        let auth = Authenticator::new("");
        let headers = make_headers(&[(TENANT_HEADER, "tenant-2"), (USER_HEADER, "u1")]);
        let caller = auth.authenticate(&headers).await;
        assert!(caller.is_ok());
        let caller = caller.unwrap_or_default();
        assert_eq!(caller.tenant_external_id, "tenant-2");
        assert_eq!(caller.user_id, "u1");
    }

    #[tokio::test]
    async fn test_authenticate_pinned_cases() {
        let auth = Authenticator::new("tenant-1");

        // 1. no tenant header
        let err = auth
            .authenticate(&make_headers(&[(USER_HEADER, "u1")]))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unauthenticated);

        // 2. wrong tenant
        let err = auth
            .authenticate(&make_headers(&[
                (TENANT_HEADER, "tenant-2"),
                (USER_HEADER, "u1"),
            ]))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);

        // 3. no user header
        let err = auth
            .authenticate(&make_headers(&[(TENANT_HEADER, "tenant-1")]))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unauthenticated);

        // 4. user caller
        let caller = auth
            .authenticate(&make_headers(&[
                (TENANT_HEADER, "tenant-1"),
                (USER_HEADER, "u1"),
            ]))
            .await
            .unwrap_or_default();
        assert_eq!(caller.tenant_external_id, "tenant-1");
        assert_eq!(caller.user_id, "u1");
        assert_eq!(caller.service, "");

        // 5. service caller
        let caller = auth
            .authenticate(&make_headers(&[
                (TENANT_HEADER, "tenant-1"),
                (SERVICE_HEADER, "operator"),
            ]))
            .await
            .unwrap_or_default();
        assert_eq!(caller.tenant_external_id, "tenant-1");
        assert_eq!(caller.user_id, "");
        assert_eq!(caller.service, "operator");

        // 6. service wins over user
        let caller = auth
            .authenticate(&make_headers(&[
                (TENANT_HEADER, "tenant-1"),
                (USER_HEADER, "u1"),
                (SERVICE_HEADER, "operator"),
            ]))
            .await
            .unwrap_or_default();
        assert_eq!(caller.tenant_external_id, "tenant-1");
        assert_eq!(caller.user_id, "");
        assert_eq!(caller.service, "operator");
    }
}

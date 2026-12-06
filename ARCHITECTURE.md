# Modules-RS (`modules-rs`) System Architecture

> **Source Repository**: `galaxy-io/modules` (Go)
> **Rust Edition / MSRV**: Rust `2024` edition (`rustc 1.85+`)
> **Architectural Objectives**: Shared identity, secret-reference, and terminal-UI foundations for Galaxy apps: request authentication and `AuthService` handlers, tenant-scoped secret resolution, and a `ratatui` theme and navigation layer. The three workspace crates do not depend on one another.

---

## 1. Go-to-Rust Package & Module Mapping

`modules-rs` is a Cargo workspace of three library crates. Rust module paths below are the modules that exist in this workspace. Go package names follow the package docs on those modules (`galaxy-io/modules/identity`, `galaxy-io/modules/secret`, and their subpackages). The TUI crate is the shared theme and widget layer named by `galaxy-tui-core` itself.

| Go Package (`galaxy-io/modules`) | Responsibility | Rust Crate & Module (`modules-rs`) |
|---|---|---|
| `identity` | `Caller`, `Authenticator`, `Provider`, role wire keys (`admin`, `creator`, `viewer`), task-local and `http::Extensions` caller propagation | `modules-identity` |
| `identity` auth service (`auth.v1` / `AuthServiceHandler`) | Connect-style request and response messages and the `AuthService` method set (`GetAuthConfig`, `Login`, `GetToken`, `Logout`, `Register`, `AcceptInvite`, `GetSession`, `ListMembers`, `InviteMember`, `SetMemberRole`, `RemoveMember`, `ListServiceAccounts`, `CreateServiceAccount`, `RotateServiceAccountSecret`, `RemoveServiceAccount`) | `modules-identity::proto` |
| `identity/proxy` | Trusted gateway headers `X-Forwarded-User`, `X-Forwarded-Tenant`, `X-Forwarded-Service`, with an optional pinned tenant | `modules-identity::proxy` |
| `identity/keycloak` | Keycloak realm adapter: issuer split, organization alias, password and refresh grants, `<app>_sid` session cookie, 60-second caller cache, members, invites, and service accounts | `modules-identity::keycloak` |
| `identity/zitadel` | Zitadel adapter: `<id>.<token>` session cookie, resource-owner claims, project roles, human members, and machine-user service accounts | `modules-identity::zitadel` |
| `secret` | `Secret`, `Secrets`, `Rotator`, `Scope` (`<prefix><tenant>/<rest>`), `SecretError` | `modules-secret` |
| `secret/env` | Read-only process-environment provider (`postgres-creds/dsn.v1` → `POSTGRES_CREDS_DSN_V1`) | `modules-secret::env` |
| `secret/datastore` | AES-128-GCM and AES-256-GCM `Store` provider; 12-byte nonce and ciphertext stored on separate row fields; JSON metadata | `modules-secret::datastore` |
| `secret/aws` | AWS Secrets Manager provider over an injectable `Api`, JSON envelope (`value`, `meta`), `with_prefix`, and an unmanaged-secret guard | `modules-secret::aws` |
| `secret/gcp` | Google Cloud Secret Manager provider over an injectable `Api`, SHA-256 secret ids, `managed-by` labels, `<root>-ref` annotations, and version rotation | `modules-secret::gcp` |
| Shared TUI themes and widgets | 26 built-in themes (`DEFAULT_THEME = "tokyonight-night"`), hex color parsing, vim table navigation, command and filter bars | `galaxy-tui-core` (`themes`, `widgets`) |

---

## 2. Rust Architecture & Dependency Graph

### 2.1 Crate Dependency Graph

The workspace members are three roots. No `Cargo.toml` in this workspace declares a path dependency on another member. Arrows below point only at external crates that define each crate's architecture. `modules-secret` uses `tokio` as a dev-dependency for its async tests; it is not a normal dependency of that library.

```mermaid
flowchart TD
    ID["modules-identity"]
    SEC["modules-secret"]
    TUI["galaxy-tui-core"]

    HTTP["http"]
    TOKIO["tokio"]
    SUBTLE["subtle"]
    SHA["sha2"]
    AES["aes-gcm"]
    RATA["ratatui"]
    CROSS["crossterm"]
    SERDE["serde / serde_json"]
    ERR["thiserror"]
    AT["async-trait"]

    ID --> HTTP
    ID --> TOKIO
    ID --> SUBTLE
    ID --> SHA
    ID --> AT
    ID --> SERDE
    ID --> ERR

    SEC --> AES
    SEC --> SHA
    SEC --> AT
    SEC --> SERDE
    SEC --> ERR

    TUI --> RATA
    TUI --> CROSS
    TUI --> SERDE
    TUI --> ERR
```

`modules-identity` also depends on `url`, `hex`, `base64`, `rand`, and `tracing`. `modules-secret` also depends on `hex`, `base64`, `rand`, and `regex`. Those crates support encoding, randomness, and GCP id checks; they do not connect the three workspace members.

### 2.2 Workspace Directory Tree

```text
modules-rs/
├── Cargo.toml                              # Workspace: edition 2024, shared deps, rust and clippy lints
├── LICENSE
├── README.md
├── ARCHITECTURE.md
└── crates/
    ├── modules-identity/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs                      # Caller, Authenticator, Provider, task-local and Extensions helpers
    │       ├── proto.rs                    # Role, AuthService messages, ConnectRequest/ConnectResponse, AuthServiceHandler
    │       ├── proxy.rs                    # Gateway-header Authenticator
    │       ├── keycloak.rs                 # KeycloakBackend + Provider
    │       └── zitadel.rs                  # ZitadelBackend + Provider
    ├── modules-secret/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs                      # Secret, Secrets, Rotator, Scope, SecretError
    │       ├── env.rs                      # Read-only environment provider
    │       ├── datastore.rs                # AES-GCM Store provider
    │       ├── aws.rs                      # AWS Secrets Manager Api + Provider
    │       └── gcp.rs                      # Google Cloud Secret Manager Api + Provider
    └── galaxy-tui-core/
        ├── Cargo.toml
        └── src/
            ├── lib.rs                      # Re-exports
            ├── themes.rs                   # THEME_NAMES, parse_hex_color, resolve_theme, next_theme, prev_theme
            └── widgets.rs                  # TableNavState, CommandBarState, key hints, centered rects, confirm modal
```

Tests live in `#[cfg(test)]` modules inside these sources. The workspace has no `tests/` directory.

---

## 3. Go-to-Rust Idiom, Memory & Concurrency Mapping

| Go construct (as named by the Rust sources) | Rust idiom | What the code does |
|---|---|---|
| `WithCaller` / `CallerFrom` | `tokio::task_local!` (`with_caller_scope`, `caller_from_current`) and `http::Extensions` (`insert_caller`, `caller_from_extensions`) | `with_caller_scope` binds a `Caller` for one future. `caller_from_current` clones it out of the task-local. Extensions store the same `Caller` for Axum or Tonic request extensions. Keycloak and Zitadel admin RPCs read the task-local caller. |
| In-process caller cache | `RwLock<HashMap<K, CachedCaller>>` plus `Instant` expiry | Keycloak keys the map by refresh-token string. Zitadel keys it by `SessionRef`. A hit returns the cached `Caller` while `now < expires`. A miss refreshes the session, drops expired entries, and inserts a clone with `CALLER_CACHE_TTL` (`Duration::from_secs(60)`). |
| AEAD secret encryption | Private `CipherImpl` enum: `Aes128(Box<Aes128Gcm>)` or `Aes256(Box<Aes256Gcm>)` | `CipherImpl::from_key` accepts 16-byte or 32-byte keys and rejects every other length. `seal` / `open` require a 12-byte nonce. The provider owns the cipher; `Store` receives ciphertext, nonce, `key_id`, and metadata bytes. |
| Constant-time invite comparison | `subtle::ConstantTimeEq` (`ct_eq`) in `keycloak::Provider` invite acceptance | The invite code is stored as a SHA-256 hex digest (`invite_hash`). Acceptance compares that digest with `ct_eq` and also rejects an expired `{app}.invite_expires` attribute. |
| Sentinel secret errors | `SecretError` (`thiserror::Error`) and `IdentityError { code, message }` | `SecretError::is_not_found` matches `NotFound` and `NotFoundWithContext`. Other variants are `ReadOnly`, `Unmanaged`, `InvalidArgument`, `Crypto`, and `Storage`. Identity failures carry an `ErrorCode` (`Unauthenticated`, `PermissionDenied`, `InvalidArgument`, `NotFound`, `AlreadyExists`, `Unavailable`, `Unimplemented`, `Internal`). |
| Theme color strings | `ratatui::style::Color` via `parse_hex_color` / `Theme::parse` | `ThemeColors` keeps `#RRGGBB` strings, including gnat/sparktop fields (`healthy`, `warning`, `error`, `paused`, `inactive`) and tempo fields (`running`, `completed`, `failed`, `canceled`, `terminated`, `timed_out`). `ParsedTheme` holds the parsed `Color` values. |

Async provider traits use `async_trait` and require `Send + Sync`. `galaxy-tui-core` is synchronous. Workspace lint `unsafe_code = "forbid"` applies to every member. `clippy::unwrap_used` and `clippy::expect_used` are `deny`; test modules that need them opt in with `#[allow(clippy::unwrap_used, clippy::expect_used)]`.

---

## 4. Core Rust Trait & Type Signatures

```rust
#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller>;
}

/// Marker: authenticates requests and serves AuthService RPCs.
pub trait Provider: Authenticator + AuthServiceHandler {}

#[async_trait]
pub trait AuthServiceHandler: Send + Sync {
    async fn get_auth_config(
        &self,
        _req: ConnectRequest<GetAuthConfigRequest>,
    ) -> Result<ConnectResponse<GetAuthConfigResponse>>;
    async fn login(
        &self,
        _req: ConnectRequest<LoginRequest>,
    ) -> Result<ConnectResponse<LoginResponse>>;
    async fn get_token(
        &self,
        _req: ConnectRequest<GetTokenRequest>,
    ) -> Result<ConnectResponse<GetTokenResponse>>;
    async fn logout(
        &self,
        _req: ConnectRequest<LogoutRequest>,
    ) -> Result<ConnectResponse<LogoutResponse>>;
    async fn register(
        &self,
        _req: ConnectRequest<RegisterRequest>,
    ) -> Result<ConnectResponse<RegisterResponse>>;
    async fn accept_invite(
        &self,
        _req: ConnectRequest<AcceptInviteRequest>,
    ) -> Result<ConnectResponse<AcceptInviteResponse>>;
    async fn get_session(
        &self,
        _req: ConnectRequest<GetSessionRequest>,
    ) -> Result<ConnectResponse<GetSessionResponse>>;
    async fn list_members(
        &self,
        _req: ConnectRequest<ListMembersRequest>,
    ) -> Result<ConnectResponse<ListMembersResponse>>;
    async fn invite_member(
        &self,
        _req: ConnectRequest<InviteMemberRequest>,
    ) -> Result<ConnectResponse<InviteMemberResponse>>;
    async fn set_member_role(
        &self,
        _req: ConnectRequest<SetMemberRoleRequest>,
    ) -> Result<ConnectResponse<SetMemberRoleResponse>>;
    async fn remove_member(
        &self,
        _req: ConnectRequest<RemoveMemberRequest>,
    ) -> Result<ConnectResponse<RemoveMemberResponse>>;
    async fn list_service_accounts(
        &self,
        _req: ConnectRequest<ListServiceAccountsRequest>,
    ) -> Result<ConnectResponse<ListServiceAccountsResponse>>;
    async fn create_service_account(
        &self,
        _req: ConnectRequest<CreateServiceAccountRequest>,
    ) -> Result<ConnectResponse<CreateServiceAccountResponse>>;
    async fn rotate_service_account_secret(
        &self,
        _req: ConnectRequest<RotateServiceAccountSecretRequest>,
    ) -> Result<ConnectResponse<RotateServiceAccountSecretResponse>>;
    async fn remove_service_account(
        &self,
        _req: ConnectRequest<RemoveServiceAccountRequest>,
    ) -> Result<ConnectResponse<RemoveServiceAccountResponse>>;
}

#[async_trait]
pub trait Secrets: Send + Sync {
    async fn read(&self, reference: &str) -> Result<Secret>;
    async fn write(&self, reference: &str, secret: Secret) -> Result<()>;
    async fn delete(&self, reference: &str) -> Result<()>;
    fn name(&self) -> &str;
}

#[async_trait]
pub trait Rotator: Send + Sync {
    async fn rotate_secret(&self, reference: &str, secret: Secret) -> Result<()>;
}

#[async_trait]
pub trait Store: Send + Sync {
    async fn put(&self, row: Row) -> Result<()>;
    async fn replace(&self, row: Row) -> Result<bool>;
    async fn get(&self, tenant: &str, reference: &str) -> Result<Row>;
    async fn delete(&self, tenant: &str, reference: &str) -> Result<()>;
}
```

`AuthServiceHandler` supplies a default body for every method: `Err(IdentityError::unimplemented("<MethodName>"))`. `keycloak::Provider` and `zitadel::Provider` implement `Authenticator`, `AuthServiceHandler`, and the `Provider` marker. `proxy::Authenticator` implements only `Authenticator`. `env::Provider` implements `Secrets` and returns `SecretError::ReadOnly` from `write` and `delete`. `datastore::Provider`, `aws::Provider`, and `gcp::Provider` implement both `Secrets` and `Rotator`.

Backend seams keep HTTP clients out of the provider logic:

```rust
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

#[async_trait]
pub trait Api: Send + Sync {
    // modules_secret::aws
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

#[async_trait]
pub trait Api: Send + Sync {
    // modules_secret::gcp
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
```

The two `Api` traits live in separate modules (`modules_secret::aws` and `modules_secret::gcp`).

Core values:

- `Caller` carries `user_id`, app `id`, app `tenant`, `tenant_external_id`, `tenant_name`, `roles: Vec<Role>`, and `service`. `has_role` / `is_admin` look at `roles`.
- `Role` is `#[repr(i32)]`: `Unspecified = 0`, `Admin = 1`, `Creator = 2`, `Viewer = 3`. `role_key` returns `"admin"`, `"creator"`, `"viewer"`, or `""`.
- `Scope` requires a prefix shaped `<root>/` (one non-empty segment, trailing slash). `ref_for(tenant, parts)` builds `{prefix}{tenant}/{parts joined by /}`. `owner` returns `(Some(owner), true)` for a scoped reference and `(None, false)` when the prefix is absent. `check` rejects a scoped reference whose owner is a different tenant.
- `Secret` is `tenant`, `value: Vec<u8>`, and `meta: HashMap<String, String>`.
- `Row` is `tenant`, `reference`, `ciphertext`, `nonce`, `key_id`, and `meta: Vec<u8>`.
- `Theme` / `ParsedTheme` and `pub const DEFAULT_THEME: &str = "tokyonight-night"`. `THEME_NAMES` lists 26 keys. `TableNavState` tracks `selected`, `offset`, `len`, `page_size`, and a pending `g`. `CommandBarState` tracks `PromptMode` (`Inactive`, `Command`, `Filter`), `input`, `cursor`, and `history`.

Invariants enforced in the providers:

- `Scope::validate` runs when constructing the datastore, AWS, and GCP providers. GCP also requires `scope.root()` to match `^[a-z][a-z0-9_-]{0,62}$`.
- Datastore `write` and `rotate_secret` require a non-empty `secret.tenant` and pass `Scope::check`. `rotate_secret` calls `Store::replace` and returns `SecretError::NotFound` when the row is absent, so rotation does not create a row.
- AWS `delete` returns `SecretError::Unmanaged` when `prefix` is empty and the reference does not start with the scope prefix. `rotate_secret` checks the tenant and then writes with `create = false`, so a missing secret stays missing.
- GCP `check_managed` requires label `managed-by == scope.root()` and annotation `{scope.root()}-ref == reference` before a write, delete, or rotation. `rotate_secret` appends a version and calls `destroy_secret_version` on the previous version only after that append returns a different version number.

---

## 5. Identity Headers, Secret References & Persistence

### 5.1 Gateway headers and bearer or cookie sessions

`modules_identity::proxy` reads three header names:

| Constant | Header | Effect |
|---|---|---|
| `USER_HEADER` | `X-Forwarded-User` | Becomes `Caller.user_id` when no service header is present |
| `TENANT_HEADER` | `X-Forwarded-Tenant` | Becomes `Caller.tenant_external_id`. Empty yields `ErrorCode::Unauthenticated` |
| `SERVICE_HEADER` | `X-Forwarded-Service` | When non-empty, the caller is a service and the user header is ignored |

`Authenticator::new(tenant)` with a non-empty tenant returns `ErrorCode::PermissionDenied` (`"tenant is not served here"`) when the header tenant differs.

Keycloak and Zitadel `authenticate` prefer `Authorization: Bearer <token>` and otherwise read the `Cookie` header. The session cookie name is `{app}_sid`. The `Set-Cookie` value is:

```text
{app}_sid={value}; Path=/; Max-Age={secs}; HttpOnly; SameSite=Lax
```

`Secure` is appended when `ui_origin` starts with `https://`. Login sets `Max-Age` from `SESSION_LIFETIME` (`30 * 24 * 3600` seconds). Logout sets `Max-Age=-1` and an empty value. Keycloak stores the refresh token as the cookie value. Zitadel stores `SessionRef` as `{id}.{token}` (`SessionRef::parse` splits on the first `.` and rejects an empty id or token).

`Role` serializes as `ROLE_UNSPECIFIED`, `ROLE_ADMIN`, `ROLE_CREATOR`, or `ROLE_VIEWER`, with aliases `admin`, `creator`, and `viewer`. Auth messages use `#[serde(default, rename_all = "camelCase")]` and a snake_case `alias` on each field. `ConnectResponse` keeps response headers in `HashMap<String, Vec<String>>`, so repeated `Set-Cookie` values stay a list. Provider names reported by `Secrets::name` are `"env"`, `"datastore"` (or the `with_name` override), `"aws-secrets-manager"`, and `"gcp-secret-manager"`.

### 5.2 Secret reference grammar

A scoped reference is `{prefix}{tenant}/{rest}` where `prefix` is `<root>/`. Examples the scope tests accept: `filament/tenant-a/conn/token/v1` under prefix `filament/`. Unscoped references such as `postgres-creds/dsn` do not match the prefix; `owner` returns `(None, false)` and `check` allows them for any tenant. Malformed scoped tails (`filament/`, `filament/tenant-a`, `filament//conn`) fail `owner` or `check`.

`env::env_key` uppercases the reference and replaces `'-'`, `'/'`, and `'.'` with `'_'`. `postgres-creds/dsn.v1` becomes `POSTGRES_CREDS_DSN_V1`. A missing variable is `NotFoundWithContext`.

### 5.3 Datastore ciphertext

`datastore::Provider::new` rejects a scope that fails `validate` and a key whose length is not 16 (AES-128-GCM) or 32 (AES-256-GCM). `new_from_env` reads standard-base64 `ENCRYPTION_KEY` and `ENCRYPTION_KEY_ID`, defaulting the key id to `"default"`.

Each write draws 12 random nonce bytes, seals `secret.value` with that nonce, and stores:

| `Row` field | Contents |
|---|---|
| `tenant`, `reference` | Caller-supplied tenant and the reference string |
| `ciphertext` | AES-GCM seal of the raw value |
| `nonce` | The 12-byte nonce, separate from the ciphertext |
| `key_id` | The provider's key id |
| `meta` | `b"null"` when `secret.meta` is empty; otherwise `serde_json` bytes of the string map |

`read` decrypts with the row nonce, treats empty or `null` metadata as an empty map, and looks up the row with the scope owner or `""` for an unscoped reference.

### 5.4 AWS and GCP envelopes

AWS stores a JSON object `{"value": <bytes>, "meta": { ... }}` (`meta` omitted when empty). A missing `value` is rejected as an unmanaged envelope. The idempotency token is the hex encoding of 20 random bytes, passed as `client_request_token` on `PutSecretValue` and `CreateSecret`. `secret_name` rewrites a scoped reference to `{prefix or scope.root}/{rest}`. An unscoped reference is `{prefix}/{reference}` when a prefix is set, and the reference unchanged otherwise.

GCP secret ids are `{root}-{sha256_hex}` where `root` is `SECRETS_PREFIX` (trailing `-` and `_` trimmed) or else `scope.root()`, and the digest is SHA-256 of the reference string. The resource parent is `projects/{project}/locations/{region}`. Payload JSON is `{"ref", "tenant", "value", "meta"}`. `read_version` requires `ref` to equal the requested reference. `MAX_SECRET_ID` is 255, which caps the prefix at 190 characters once the hyphen and 64 hex digits are reserved.

### 5.5 Theme names

`THEME_NAMES` is this ordered list. `next_theme` and `prev_theme` walk it cyclically. `resolve_theme` parses the named built-in theme and falls back to `tokyonight-night`.

`catppuccin-frappe`, `catppuccin-latte`, `catppuccin-macchiato`, `catppuccin-mocha`, `dracula`, `dracula-light`, `everforest-dark`, `everforest-light`, `github-dark`, `github-light`, `gruvbox-dark`, `gruvbox-light`, `kanagawa`, `monokai`, `nord`, `onedark`, `onelight`, `rosepine`, `rosepine-dawn`, `rosepine-moon`, `solarized-dark`, `solarized-light`, `tokyonight-day`, `tokyonight-moon`, `tokyonight-night`, `tokyonight-storm`.

`parse_hex_rgb` accepts `#RRGGBB` or `RRGGBB` and returns `ThemeError::InvalidHexColor` for any other length.

---

## 6. Testing & Verification Strategy

Tests are `#[cfg(test)]` modules in the crate sources. This workspace does not use `proptest` or `testcontainers`, and it does not ship a CI workflow file. The README documents these commands:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --no-deps --workspace
```

`Cargo.toml` lints, applied to every member with `[lints] workspace = true`:

```toml
[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
all = { level = "warn", priority = -1 }
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"
module_name_repetitions = "allow"
missing_errors_doc = "allow"
missing_panics_doc = "allow"
must_use_candidate = "allow"
return_self_not_must_use = "allow"
similar_names = "allow"
too_many_lines = "allow"
struct_excessive_bools = "allow"
needless_pass_by_value = "allow"
duration_suboptimal_units = "allow"
doc_markdown = "allow"
```

There is no `rust-version` key. The edition is `2024`.

**`modules-identity`**

- `tests::test_roles_and_caller` checks `role_key`, `role_from_key`, `role_keys`, `Caller::has_role`, and `Caller::is_admin`.
- `tests::test_caller_context_and_extensions` checks `insert_caller` / `caller_from_extensions` and `with_caller_scope` / `caller_from_current`.
- `proxy::tests::test_authenticate_unpinned` and `test_authenticate_pinned_cases` cover a matching user, a missing tenant, a tenant mismatch, a missing user, a service caller, and service-over-user precedence.
- `keycloak::tests::test_split_issuer`, `test_alias`, and `test_bootstrap_validation` cover `<server>/realms/<realm>` parsing, alias folding, and bootstrap completeness.
- `zitadel::tests::test_session_ref_parse` covers `<id>.<token>` parsing and the empty-side rejections.

**`modules-secret`**

- `tests::test_scope` and `test_scope_validate` cover `ref_for`, `owner`, cross-tenant `check`, unscoped references, and prefix shape.
- `env::tests::test_env_provider_and_key` covers `env_key`, `Secrets::name`, a missing variable, and `ReadOnly` writes and deletes.
- `datastore::tests::test_round_trip_and_rotation`, `test_unscoped_refs`, `test_store_receives_owner`, and `test_new_validates` use an in-memory `Store`. The round-trip test checks that stored ciphertext differs from the plaintext, that `key_id` is persisted, that metadata round-trips, that a cross-tenant write or rotation fails, and that rotation after delete is not found. `test_unscoped_refs` writes an unscoped reference and rejects rotation under another tenant. `test_store_receives_owner` shows a read miss after the stored tenant no longer matches the scope owner. `test_new_validates` rejects a bad scope and a bad key length.
- `aws::tests::test_rotation_keeps_secret_name` and `test_write_can_create_secret` inject a fake `Api`. Rotation keeps the prefixed secret id (`company/tenant/connection/token/v1`), does not call create, and sends a client-request token of at least 32 characters. A missing secret stays not found. Create and put share one client-request token.
- `gcp::tests::test_immutable_versions_keep_secret_name`, `test_rotation_destroys_previous_version`, `test_failed_append_does_not_destroy_old_version`, and `test_rotation_reports_cleanup_failure` inject a fake `Api`. A failed `add_secret_version` leaves `destroy` unset. A successful append destroys the previous version. A destroy failure is returned after the append.

**`galaxy-tui-core`**

- `tests::test_all_26_builtin_themes_parse_cleanly` requires `theme_names()` to contain 26 names, `DEFAULT_THEME == "tokyonight-night"`, and every `builtin_theme` to parse with a matching key.
- `tests::test_theme_cycling_and_lerp` checks `next_theme("tokyonight-night") == "tokyonight-storm"`, the inverse `prev_theme`, and `lerp_color` at ratio `0.5`.
- `tests::test_vim_table_nav_state` drives `j`, `G`, and `gg` on `TableNavState`.
- `tests::test_command_bar_ghost_suggestion` checks that input `"th"` against `"theme"` yields the suffix `"eme"`.

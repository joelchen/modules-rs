# galaxy-io/modules (`modules-rs`)

[![CI](https://github.com/galaxy-io/modules/actions/workflows/ci.yaml/badge.svg)](https://github.com/galaxy-io/modules/actions/workflows/ci.yaml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust: 2024 Edition](https://img.shields.io/badge/rust-2024_edition-orange.svg)](Cargo.toml)

Shared Rust (`2024 edition`) building blocks for Galaxy apps, ported from [galaxy-io/modules](https://github.com/galaxy-io/modules).

## Architecture

For a deep dive into the crate layout, Go-to-Rust design mappings, and core traits, see [ARCHITECTURE.md](./ARCHITECTURE.md).

| Crate | Go Equivalent | Description |
| --- | --- | --- |
| [`modules-identity`](crates/modules-identity) | [`identity`](https://github.com/galaxy-io/modules/tree/main/identity) | Authentication & `AuthService` with Keycloak, Zitadel, or a trusted gateway proxy (`X-Forwarded-User`, `X-Forwarded-Tenant`, `X-Forwarded-Service`). |
| [`modules-secret`](crates/modules-secret) | [`secret`](https://github.com/galaxy-io/modules/tree/main/secret) | Resolves secret references to values, scoped per tenant (`env`, AES-GCM `datastore`, AWS Secrets Manager, and Google Cloud Secret Manager). |
| [`galaxy-tui-core`](crates/galaxy-tui-core) | Shared TUI (`dado`/`jig` themes & widgets) | Shared `ratatui` + `crossterm` foundation providing all 26 built-in color themes (`DEFAULT_THEME = "tokyonight-night"`), vim table navigation, and command/filter bars for `gnat-rs`, `sparktop-rs`, and `tempo-rs`. |

## Usage

Add the desired crate from this workspace to your `Cargo.toml`:

```toml
[dependencies]
modules-identity = { git = "https://github.com/joelchen/modules-rs" }
modules-secret = { git = "https://github.com/joelchen/modules-rs" }
galaxy-tui-core = { git = "https://github.com/joelchen/modules-rs" }
```

## Development

With Rust (`1.85+` / `2024 edition`) installed:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --no-deps --workspace
```

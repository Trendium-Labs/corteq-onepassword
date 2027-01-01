//! # corteq-onepassword
//!
//! Secure 1Password SDK wrapper for Rust applications.
//!
//! This crate provides a safe, ergonomic interface to 1Password secrets
//! using FFI bindings to the official 1Password SDK Core library.
//!
//! ## Features
//!
//! - **Secure by default** - Secrets are wrapped in [`SecretString`] with automatic
//!   memory zeroization
//! - **Simple API** - Retrieve secrets with a single function call
//! - **Thread-safe** - Client is `Send + Sync` for use in async applications
//! - **Builder pattern** - Flexible configuration with sensible defaults
//!
//! ## Quick Start
//!
//! ```no_run
//! use corteq_onepassword::{OnePassword, ExposeSecret};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Create a read-only client from OP_SERVICE_ACCOUNT_TOKEN
//!     let reader = OnePassword::from_env()?
//!         .integration("my-app", "1.0.0")
//!         .read()
//!         .await?;
//!
//!     // Resolve a secret
//!     let api_key = reader.secret("op://vault/item/api-key").await?;
//!
//!     // Use the secret (expose only when needed)
//!     println!("API key length: {}", api_key.expose_secret().len());
//!
//!     Ok(())
//! }
//! ```
//!
//! ## Authentication
//!
//! This crate uses 1Password service account tokens for authentication.
//! Personal account tokens are not supported.
//!
//! ### Environment Variable (Recommended)
//!
//! Set the `OP_SERVICE_ACCOUNT_TOKEN` environment variable:
//!
//! ```bash
//! export OP_SERVICE_ACCOUNT_TOKEN="ops_..."
//! ```
//!
//! Then use [`OnePassword::from_env()`]:
//!
//! ```no_run
//! use corteq_onepassword::OnePassword;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let reader = OnePassword::from_env()?.read().await?;
//!     Ok(())
//! }
//! ```
//!
//! ### Explicit Token
//!
//! For testing or special deployments, use [`OnePassword::from_token()`]:
//!
//! ```no_run
//! use corteq_onepassword::OnePassword;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let token = std::env::var("MY_TOKEN")?;
//!     let reader = OnePassword::from_token(&token)?
//!         .read()
//!         .await?;
//!     Ok(())
//! }
//! ```
//!
//! ## Secret References
//!
//! Secrets are referenced using the `op://vault/item/field` format:
//!
//! - `op://Production/Database/password` - Simple reference
//! - `op://Production/Database/admin/password` - Section-scoped reference
//!
//! ## Batch Operations
//!
//! Resolve multiple secrets efficiently:
//!
//! ```no_run
//! use corteq_onepassword::{OnePassword, ExposeSecret};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let reader = OnePassword::from_env()?.read().await?;
//!
//!     // Batch resolution (returns Vec)
//!     let secrets = reader.secrets(&[
//!         "op://prod/db/host",
//!         "op://prod/db/user",
//!         "op://prod/db/pass",
//!     ]).await?;
//!
//!     // Named resolution (returns SecretMap)
//!     let secrets = reader.secrets_named(&[
//!         ("host", "op://prod/db/host"),
//!         ("user", "op://prod/db/user"),
//!         ("pass", "op://prod/db/pass"),
//!     ]).await?;
//!
//!     let host = secrets.get("host").expect("host secret").expose_secret();
//!     Ok(())
//! }
//! ```
//!
//! ## Sharing the Client
//!
//! The client is thread-safe and can be shared via `Arc`:
//!
//! ```no_run
//! use std::sync::Arc;
//! use corteq_onepassword::OnePassword;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let reader = Arc::new(OnePassword::from_env()?.read().await?);
//!
//!     let r1 = Arc::clone(&reader);
//!     let r2 = Arc::clone(&reader);
//!
//!     tokio::join!(
//!         async move { r1.secret("op://vault/item/field1").await },
//!         async move { r2.secret("op://vault/item/field2").await },
//!     );
//!     Ok(())
//! }
//! ```
//!
//! ## Error Handling
//!
//! Failures are classified by cause, so that a token 1Password no longer
//! accepts is never confused with 1Password being unreachable. See [`Error`]
//! for the variants, and use [`Error::is_auth_error()`] and
//! [`Error::is_retriable()`] to decide between rotating the token and
//! retrying:
//!
//! ```no_run
//! use corteq_onepassword::OnePassword;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let reader = OnePassword::from_env()?.read().await?;
//!
//!     match reader.secret("op://vault/item/field").await {
//!         Ok(secret) => { /* use the secret */ }
//!         Err(e) if e.is_auth_error() => eprintln!("credentials rejected: {e}"),
//!         Err(e) if e.is_retriable() => eprintln!("temporary failure: {e}"),
//!         Err(e) => eprintln!("{e}"),
//!     }
//!     Ok(())
//! }
//! ```
//!
//! ## Async Behavior
//!
//! The SDK does its network I/O synchronously and waits up to 30 seconds for
//! an answer. The async methods of this crate run those calls on a blocking
//! thread (Tokio's blocking pool, or a thread of their own under another
//! executor), so awaiting them does not stall the async executor.
//!
//! ## Feature Flags
//!
//! - `download-sdk` - Download the native library from PyPI at build time
//! - `blocking` - Enable synchronous API via [`OnePasswordBuilder::read_blocking()`]
//!   and [`OnePasswordBuilder::write_blocking()`]
//! - `tracing` - Enable tracing spans for observability
//!
//! ## Security
//!
//! This crate is designed with security as a primary concern:
//!
//! - **Tokens** are wrapped in [`SecretString`] and zeroized on drop
//! - **Secrets** are never logged or included in error messages
//! - **Debug** implementations redact sensitive data
//! - **Native library** is downloaded only if you opt in, and then checked
//!   against PyPI's SHA256 checksum
//!
//! ## The Native Library
//!
//! The crate loads 1Password's SDK Core library at runtime. Set
//! `ONEPASSWORD_LIB_PATH` to its path, or enable the `download-sdk` feature to
//! have the build script fetch it from PyPI.
//!
//! ## Platform Support
//!
//! | Platform | Architecture | Status |
//! |----------|--------------|--------|
//! | Linux    | x86_64       | ✅ Supported |
//! | Linux    | aarch64      | ✅ Supported |
//! | macOS    | x86_64       | ✅ Supported |
//! | macOS    | aarch64      | ✅ Supported |
//! | Windows  | -            | ❌ Not supported |
//! | Alpine   | -            | ❌ Not supported (musl) |

#![warn(missing_docs)]
#![warn(clippy::all)]
#![deny(unsafe_op_in_unsafe_fn)]

mod client;
mod error;
mod ffi;
mod item;
mod secret;

// Public API
pub use client::{OnePassword, OnePasswordBuilder, OnePasswordReader, OnePasswordWriter};
pub use error::{Error, Result};
pub use item::{
    CreateItemBuilder, FieldType, ItemCategory, ItemCreateResult, ItemField, ItemUpdateResult,
    UpdateItemBuilder,
};
pub use secret::{SecretMap, SecretReference};

// Re-export secrecy types for user convenience
pub use secrecy::{ExposeSecret, SecretString};

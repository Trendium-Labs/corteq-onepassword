//! Basic usage example for corteq-onepassword.
//!
//! This is the simplest example showing how to connect to 1Password
//! and retrieve a secret. For real-world usage patterns, see:
//! - `postgres.rs` - Database connection with credentials
//! - `api_client.rs` - HTTP API authentication
//!
//! # Prerequisites
//!
//! Set the `OP_SERVICE_ACCOUNT_TOKEN` environment variable:
//! ```bash
//! export OP_SERVICE_ACCOUNT_TOKEN="ops_..."
//! ```
//!
//! # Running
//!
//! ```bash
//! cargo run --example basic
//! ```

use corteq_onepassword::{ExposeSecret, OnePassword};
use std::error::Error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // Connect to 1Password using token from environment
    let client = OnePassword::from_env()?
        .integration("example-app", "1.0.0")
        .connect()
        .await?;

    println!("Connected to 1Password!");

    // Retrieve a secret by reference
    // Format: op://vault/item/field
    let secret_ref = std::env::var("TEST_SECRET_REF")
        .unwrap_or_else(|_| "op://Development/example/password".to_string());

    let secret = client.secret(&secret_ref).await?;

    // Use the secret - it's wrapped in SecretString for protection
    // Call expose_secret() only when passing to APIs that need the raw value
    println!("Secret retrieved: {} bytes", secret.expose_secret().len());

    // In real code, you'd pass the secret directly to where it's needed:
    // - Database connection string
    // - HTTP Authorization header
    // - Encryption key
    // See other examples for realistic usage patterns.

    Ok(())
}

//! Basic usage example for corteq-onepassword.
//!
//! This example demonstrates how to connect to 1Password and retrieve a secret.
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
    // Create a client from environment variable
    let client = OnePassword::from_env()?
        .integration("example-app", "1.0.0")
        .connect()
        .await?;

    println!("Connected to 1Password!");

    // Resolve a single secret
    // Replace with your actual secret reference
    let secret_ref =
        std::env::var("TEST_SECRET_REF").unwrap_or_else(|_| "op://IT/GitHub/password".to_string());

    match client.secret(&secret_ref).await {
        Ok(secret) => {
            // The secret is wrapped in SecretString for security
            // Use expose_secret() only when you need the actual value
            println!("Secret retrieved successfully!");
            println!("Secret length: {} characters", secret.expose_secret().len());
            // Never print the actual secret value in production!
        }
        Err(e) => {
            eprintln!("Failed to retrieve secret: {}", e);
        }
    }

    Ok(())
}

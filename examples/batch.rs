//! Batch secret retrieval example.
//!
//! This example demonstrates how to retrieve multiple secrets at once.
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
//! cargo run --example batch
//! ```

use corteq_onepassword::{ExposeSecret, OnePassword};
use std::error::Error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let client = OnePassword::from_env()?
        .integration("batch-example", "1.0.0")
        .connect()
        .await?;

    println!("Connected to 1Password!");

    // Example: Retrieving database credentials
    // Replace with your actual secret references
    let db_secrets = client
        .secrets_named(&[
            ("host", "op://Development/database/host"),
            ("port", "op://Development/database/port"),
            ("username", "op://Development/database/username"),
            ("password", "op://Development/database/password"),
        ])
        .await;

    match db_secrets {
        Ok(secrets) => {
            println!("Database secrets retrieved successfully!");

            // Access secrets by name - never print actual values!
            // In production, pass these directly to your database driver.
            if let Some(host) = secrets.get("host") {
                println!("Host: [retrieved, {} chars]", host.expose_secret().len());
            }
            if let Some(port) = secrets.get("port") {
                println!("Port: [retrieved, {} chars]", port.expose_secret().len());
            }
            if let Some(username) = secrets.get("username") {
                println!(
                    "Username: [retrieved, {} chars]",
                    username.expose_secret().len()
                );
            }
            if let Some(password) = secrets.get("password") {
                println!(
                    "Password: [retrieved, {} chars]",
                    password.expose_secret().len()
                );
            }

            // Example: Use secrets securely (pass to driver, not logged)
            // let pool = PgPool::connect_with(
            //     PgConnectOptions::new()
            //         .host(secrets.get("host").unwrap().expose_secret())
            //         .port(secrets.get("port").unwrap().expose_secret().parse().unwrap())
            //         .username(secrets.get("username").unwrap().expose_secret())
            //         .password(secrets.get("password").unwrap().expose_secret())
            // ).await?;
        }
        Err(e) => {
            eprintln!("Failed to retrieve secrets: {}", e);
        }
    }

    Ok(())
}

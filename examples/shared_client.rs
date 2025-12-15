//! Example demonstrating thread-safe client sharing.
//!
//! This example shows how to share a 1Password client across multiple
//! async tasks using `Arc`. This is useful when you have multiple services
//! or workers that each need access to different secrets.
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
//! cargo run --example shared_client
//! ```

use corteq_onepassword::{ExposeSecret, OnePassword};
use std::error::Error;
use std::sync::Arc;

/// Simulates a database service that needs credentials
async fn database_service(op: Arc<OnePassword>) -> Result<(), Box<dyn Error + Send + Sync>> {
    println!("[DB Service] Starting...");

    // Each service fetches only the secrets it needs
    let password = op.secret("op://Development/postgres/password").await?;

    // In a real app, you'd use this to connect to the database
    println!(
        "[DB Service] Got database password ({} chars), ready to connect",
        password.expose_secret().len()
    );

    Ok(())
}

/// Simulates an external API service that needs an API key
async fn api_service(op: Arc<OnePassword>) -> Result<(), Box<dyn Error + Send + Sync>> {
    println!("[API Service] Starting...");

    let api_key = op.secret("op://Development/external-api/key").await?;

    // In a real app, you'd use this to authenticate API requests
    println!(
        "[API Service] Got API key ({} chars), ready to make requests",
        api_key.expose_secret().len()
    );

    Ok(())
}

/// Simulates a notification service that needs SMTP credentials
async fn notification_service(op: Arc<OnePassword>) -> Result<(), Box<dyn Error + Send + Sync>> {
    println!("[Notification Service] Starting...");

    // Batch fetch multiple related secrets
    let secrets = op
        .secrets_named(&[
            ("smtp_user", "op://Development/smtp/username"),
            ("smtp_pass", "op://Development/smtp/password"),
        ])
        .await?;

    println!(
        "[Notification Service] Got SMTP credentials (user: {} chars, pass: {} chars)",
        secrets.get("smtp_user").unwrap().expose_secret().len(),
        secrets.get("smtp_pass").unwrap().expose_secret().len()
    );

    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // Create the client once and wrap in Arc for sharing
    let client = Arc::new(
        OnePassword::from_env()?
            .integration("shared-client-example", "1.0.0")
            .connect()
            .await?,
    );

    println!("Connected to 1Password!");
    println!("Starting services concurrently...\n");

    // Clone Arc handles for each service
    let db_client = Arc::clone(&client);
    let api_client = Arc::clone(&client);
    let notif_client = Arc::clone(&client);

    // Spawn concurrent tasks - each service initializes independently
    let db_task = tokio::spawn(async move {
        if let Err(e) = database_service(db_client).await {
            eprintln!("[DB Service] Error: {e}");
        }
    });

    let api_task = tokio::spawn(async move {
        if let Err(e) = api_service(api_client).await {
            eprintln!("[API Service] Error: {e}");
        }
    });

    let notif_task = tokio::spawn(async move {
        if let Err(e) = notification_service(notif_client).await {
            eprintln!("[Notification Service] Error: {e}");
        }
    });

    // Wait for all services to initialize
    let _ = tokio::join!(db_task, api_task, notif_task);

    println!("\nAll services initialized!");

    Ok(())
}

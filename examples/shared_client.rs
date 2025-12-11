//! Example demonstrating thread-safe client sharing.
//!
//! This example shows how to share a 1Password client across multiple
//! async tasks using `Arc`.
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // Create the client and wrap in Arc for sharing
    let client = Arc::new(
        OnePassword::from_env()?
            .integration("shared-client-example", "1.0.0")
            .connect()
            .await?,
    );

    println!("Connected to 1Password!");

    // Clone Arc handles for each task
    let client1 = Arc::clone(&client);
    let client2 = Arc::clone(&client);
    let client3 = Arc::clone(&client);

    // Spawn multiple concurrent tasks
    let task1 = tokio::spawn(async move {
        println!("Task 1: Fetching secret...");
        let result = client1.secret("op://IT/GitHub/username").await;
        match result {
            // Never print actual secret values - only metadata like length
            Ok(secret) => println!(
                "Task 1: Got secret ({} chars)",
                secret.expose_secret().len()
            ),
            Err(e) => eprintln!("Task 1: Error - {}", e),
        }
    });

    let task2 = tokio::spawn(async move {
        println!("Task 2: Fetching secret...");
        let result = client2.secret("op://IT/GitHub/password").await;
        match result {
            Ok(secret) => println!(
                "Task 2: Got secret ({} chars)",
                secret.expose_secret().len()
            ),
            Err(e) => eprintln!("Task 2: Error - {}", e),
        }
    });

    let task3 = tokio::spawn(async move {
        println!("Task 3: Fetching secret...");
        let result = client3.secret("op://IT/dockerhub/password").await;
        match result {
            Ok(secret) => println!(
                "Task 3: Got secret ({} chars)",
                secret.expose_secret().len()
            ),
            Err(e) => eprintln!("Task 3: Error - {}", e),
        }
    });

    // Wait for all tasks to complete
    let _ = tokio::join!(task1, task2, task3);

    println!("All tasks completed!");

    Ok(())
}

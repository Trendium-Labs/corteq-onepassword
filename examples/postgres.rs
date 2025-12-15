//! PostgreSQL connection example using 1Password secrets.
//!
//! This example demonstrates a real-world use case: connecting to a PostgreSQL
//! database using credentials stored in 1Password.
//!
//! # Prerequisites
//!
//! 1. Set the `OP_SERVICE_ACCOUNT_TOKEN` environment variable
//! 2. Create a 1Password item with database credentials:
//!    - vault: `Development` (or update the references below)
//!    - item: `postgres`
//!    - fields: `host`, `port`, `username`, `password`, `database`
//! 3. Have a PostgreSQL server running
//!
//! # Running
//!
//! ```bash
//! export OP_SERVICE_ACCOUNT_TOKEN="ops_..."
//! cargo run --example postgres
//! ```

use corteq_onepassword::{ExposeSecret, OnePassword};
use sqlx::postgres::PgPoolOptions;
use std::error::Error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // Connect to 1Password
    let op = OnePassword::from_env()?
        .integration("postgres-example", "1.0.0")
        .connect()
        .await?;

    println!("Connected to 1Password, fetching database credentials...");

    // Fetch all database credentials in a single batch
    // Update these references to match your 1Password vault structure
    let secrets = op
        .secrets_named(&[
            ("host", "op://Development/postgres/host"),
            ("port", "op://Development/postgres/port"),
            ("username", "op://Development/postgres/username"),
            ("password", "op://Development/postgres/password"),
            ("database", "op://Development/postgres/database"),
        ])
        .await?;

    // Build the connection string using the retrieved secrets
    // The secrets are automatically protected by SecretString
    let connection_string = format!(
        "postgres://{}:{}@{}:{}/{}",
        secrets.get("username").unwrap().expose_secret(),
        secrets.get("password").unwrap().expose_secret(),
        secrets.get("host").unwrap().expose_secret(),
        secrets.get("port").unwrap().expose_secret(),
        secrets.get("database").unwrap().expose_secret(),
    );

    println!("Connecting to PostgreSQL...");

    // Create a connection pool
    // The connection string is consumed here - sqlx handles it securely
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&connection_string)
        .await?;

    println!("Connected to PostgreSQL successfully!");

    // Execute a simple query to verify the connection
    let row: (i64,) = sqlx::query_as("SELECT 1").fetch_one(&pool).await?;

    println!("Query executed successfully: SELECT 1 = {}", row.0);

    // Example: Fetch PostgreSQL version
    let version: (String,) = sqlx::query_as("SELECT version()").fetch_one(&pool).await?;

    println!("PostgreSQL version: {}", version.0);

    // Clean up
    pool.close().await;
    println!("Connection closed.");

    Ok(())
}

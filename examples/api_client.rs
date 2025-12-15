//! API client example using 1Password secrets.
//!
//! This example demonstrates using an API key from 1Password to authenticate
//! HTTP requests. It shows both Bearer token and API-Key header patterns.
//!
//! # Prerequisites
//!
//! 1. Set the `OP_SERVICE_ACCOUNT_TOKEN` environment variable
//! 2. Create a 1Password item with your API credentials:
//!    - vault: `Development` (or update the references below)
//!    - item: `github` (for GitHub API example)
//!    - field: `token` (your personal access token)
//!
//! # Running
//!
//! ```bash
//! export OP_SERVICE_ACCOUNT_TOKEN="ops_..."
//! cargo run --example api_client
//! ```

use corteq_onepassword::{ExposeSecret, OnePassword};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, USER_AGENT};
use std::error::Error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // Connect to 1Password
    let op = OnePassword::from_env()?
        .integration("api-client-example", "1.0.0")
        .connect()
        .await?;

    println!("Connected to 1Password, fetching API credentials...");

    // Fetch the API token from 1Password
    // Update this reference to match your vault structure
    let api_token = op.secret("op://Development/github/token").await?;

    println!("API token retrieved, making authenticated request...");

    // Build the Authorization header with the secret
    // Pattern 1: Bearer token (common for OAuth, GitHub, etc.)
    let auth_value = format!("Bearer {}", api_token.expose_secret());

    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_str(&auth_value)?);
    headers.insert(
        USER_AGENT,
        HeaderValue::from_static("corteq-onepassword-example/1.0"),
    );

    // Create HTTP client with default headers
    let client = reqwest::Client::builder()
        .default_headers(headers)
        .build()?;

    // Make an authenticated request to GitHub API
    let response = client.get("https://api.github.com/user").send().await?;

    let status = response.status();
    println!("Response status: {status}");

    if status.is_success() {
        // Parse the response
        let user: serde_json::Value = response.json().await?;

        println!("Authenticated as: {}", user["login"]);
        println!("Name: {}", user["name"]);
        println!("Public repos: {}", user["public_repos"]);
    } else {
        let error_text = response.text().await?;
        eprintln!("API error: {error_text}");
    }

    // =========================================================================
    // Alternative pattern: X-API-Key header (common for REST APIs)
    // =========================================================================

    println!("\n--- Alternative: X-API-Key header pattern ---");

    // Some APIs use a custom header like X-API-Key instead of Authorization
    // Here's how you'd do that:

    let api_key = op.secret("op://Development/some-api/api-key").await;

    match api_key {
        Ok(key) => {
            let mut custom_headers = HeaderMap::new();
            custom_headers.insert("X-API-Key", HeaderValue::from_str(key.expose_secret())?);

            let _custom_client = reqwest::Client::builder()
                .default_headers(custom_headers)
                .build()?;

            println!("Custom API client configured with X-API-Key header");
            // Use _custom_client.get("https://api.example.com/...").send().await?
        }
        Err(_) => {
            println!("(Skipped - no 'op://Development/some-api/api-key' configured)");
        }
    }

    Ok(())
}

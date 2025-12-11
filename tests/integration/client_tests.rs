//! Client initialization and connection tests.

use corteq_onepassword::{Error, OnePassword};

/// Helper to check if integration tests should run.
fn should_run_integration_tests() -> bool {
    std::env::var("OP_SERVICE_ACCOUNT_TOKEN").is_ok()
}

/// Helper to skip test if no token is available.
macro_rules! skip_if_no_token {
    () => {
        if !should_run_integration_tests() {
            eprintln!("Skipping: OP_SERVICE_ACCOUNT_TOKEN not set");
            return;
        }
    };
}

#[test]
fn test_from_env_returns_error_when_no_token() {
    // Temporarily remove the token
    let original = std::env::var("OP_SERVICE_ACCOUNT_TOKEN").ok();
    std::env::remove_var("OP_SERVICE_ACCOUNT_TOKEN");

    let result = OnePassword::from_env();
    assert!(matches!(result, Err(Error::MissingAuthToken)));

    // Restore
    if let Some(val) = original {
        std::env::set_var("OP_SERVICE_ACCOUNT_TOKEN", val);
    }
}

#[test]
fn test_from_env_returns_error_when_empty_token() {
    let original = std::env::var("OP_SERVICE_ACCOUNT_TOKEN").ok();
    std::env::set_var("OP_SERVICE_ACCOUNT_TOKEN", "");

    let result = OnePassword::from_env();
    assert!(matches!(result, Err(Error::MissingAuthToken)));

    // Restore
    match original {
        Some(val) => std::env::set_var("OP_SERVICE_ACCOUNT_TOKEN", val),
        None => std::env::remove_var("OP_SERVICE_ACCOUNT_TOKEN"),
    }
}

#[test]
fn test_from_token_creates_builder() {
    let _builder = OnePassword::from_token("test-token");
    // Just verify it doesn't panic
}

#[test]
fn test_builder_integration_method() {
    let builder = OnePassword::from_token("test-token").integration("test-app", "1.0.0");
    // Verify chaining works
    let _ = builder;
}

#[tokio::test]
#[ignore = "requires valid OP_SERVICE_ACCOUNT_TOKEN"]
async fn test_connect_with_valid_token() {
    skip_if_no_token!();

    let result = OnePassword::from_env()
        .expect("token should be set")
        .integration("integration-test", "0.1.0")
        .connect()
        .await;

    assert!(result.is_ok(), "Failed to connect: {:?}", result.err());
}

#[tokio::test]
#[ignore = "requires valid OP_SERVICE_ACCOUNT_TOKEN"]
async fn test_connect_with_invalid_token() {
    let result = OnePassword::from_token("invalid-token-12345")
        .integration("integration-test", "0.1.0")
        .connect()
        .await;

    assert!(result.is_err(), "Should fail with invalid token");

    if let Err(e) = result {
        // Should be an authentication error
        let error_str = format!("{:?}", e);
        assert!(
            error_str.contains("Authentication")
                || error_str.contains("auth")
                || error_str.contains("invalid"),
            "Expected auth error, got: {}",
            error_str
        );
    }
}

#[tokio::test]
#[ignore = "requires valid OP_SERVICE_ACCOUNT_TOKEN"]
async fn test_client_is_send_sync() {
    skip_if_no_token!();

    let client = OnePassword::from_env()
        .expect("token should be set")
        .connect()
        .await
        .expect("connect should succeed");

    // Verify Send + Sync by moving to another task
    let client = std::sync::Arc::new(client);
    let client_clone = client.clone();

    let handle = tokio::spawn(async move {
        // If this compiles, the client is Send + Sync
        let _ = &client_clone;
    });

    handle.await.unwrap();
}

#[cfg(feature = "blocking")]
#[test]
#[ignore = "requires valid OP_SERVICE_ACCOUNT_TOKEN"]
fn test_connect_blocking() {
    if !should_run_integration_tests() {
        eprintln!("Skipping: OP_SERVICE_ACCOUNT_TOKEN not set");
        return;
    }

    let result = OnePassword::from_env()
        .expect("token should be set")
        .integration("blocking-test", "0.1.0")
        .connect_blocking();

    assert!(result.is_ok(), "Failed to connect: {:?}", result.err());
}

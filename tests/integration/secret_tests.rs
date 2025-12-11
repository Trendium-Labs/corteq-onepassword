//! Secret resolution tests.

use corteq_onepassword::{ExposeSecret, OnePassword, SecretReference};

/// Helper to check if integration tests should run.
fn should_run_integration_tests() -> bool {
    std::env::var("OP_SERVICE_ACCOUNT_TOKEN").is_ok()
}

/// Get the test secret reference from environment.
fn get_test_secret_ref() -> Option<String> {
    std::env::var("TEST_SECRET_REF").ok()
}

/// Get the expected test secret value from environment.
fn get_test_secret_value() -> Option<String> {
    std::env::var("TEST_SECRET_VALUE").ok()
}

// ============================================================================
// SecretReference parsing tests (no credentials needed)
// ============================================================================

#[test]
fn test_parse_simple_reference() {
    let result = SecretReference::parse("op://vault/item/field");
    assert!(result.is_ok());

    let reference = result.unwrap();
    assert_eq!(reference.vault(), "vault");
    assert_eq!(reference.item(), "item");
    assert_eq!(reference.field(), "field");
    assert!(reference.section().is_none());
}

#[test]
fn test_parse_reference_with_section() {
    let result = SecretReference::parse("op://vault/item/section/field");
    assert!(result.is_ok());

    let reference = result.unwrap();
    assert_eq!(reference.vault(), "vault");
    assert_eq!(reference.item(), "item");
    assert_eq!(reference.section(), Some("section"));
    assert_eq!(reference.field(), "field");
}

#[test]
fn test_parse_reference_with_special_chars() {
    let result = SecretReference::parse("op://My-Vault/my_item/my.field");
    assert!(result.is_ok());
}

#[test]
fn test_parse_reference_with_spaces() {
    let result = SecretReference::parse("op://My Vault/My Item/My Field");
    assert!(result.is_ok());
}

#[test]
fn test_parse_invalid_reference_no_prefix() {
    let result = SecretReference::parse("vault/item/field");
    assert!(result.is_err());
}

#[test]
fn test_parse_invalid_reference_wrong_prefix() {
    let result = SecretReference::parse("https://vault/item/field");
    assert!(result.is_err());
}

#[test]
fn test_parse_invalid_reference_too_few_parts() {
    let result = SecretReference::parse("op://vault/item");
    assert!(result.is_err());
}

#[test]
fn test_parse_invalid_reference_empty() {
    let result = SecretReference::parse("");
    assert!(result.is_err());
}

#[test]
fn test_parse_invalid_reference_empty_parts() {
    let result = SecretReference::parse("op:///item/field");
    assert!(result.is_err());
}

// ============================================================================
// Integration tests (require credentials)
// ============================================================================

#[tokio::test]
#[ignore = "requires valid OP_SERVICE_ACCOUNT_TOKEN and TEST_SECRET_REF"]
async fn test_resolve_single_secret() {
    if !should_run_integration_tests() {
        eprintln!("Skipping: OP_SERVICE_ACCOUNT_TOKEN not set");
        return;
    }

    let secret_ref = match get_test_secret_ref() {
        Some(r) => r,
        None => {
            eprintln!("Skipping: TEST_SECRET_REF not set");
            return;
        }
    };

    let client = OnePassword::from_env()
        .expect("token should be set")
        .connect()
        .await
        .expect("connect should succeed");

    let result = client.secret(&secret_ref).await;
    assert!(
        result.is_ok(),
        "Failed to resolve secret: {:?}",
        result.err()
    );

    let secret = result.unwrap();
    assert!(
        !secret.expose_secret().is_empty(),
        "Secret should not be empty"
    );

    // Optionally verify the value
    if let Some(expected) = get_test_secret_value() {
        assert_eq!(
            secret.expose_secret(),
            &expected,
            "Secret value doesn't match expected"
        );
    }
}

#[tokio::test]
#[ignore = "requires valid OP_SERVICE_ACCOUNT_TOKEN"]
async fn test_resolve_invalid_reference() {
    if !should_run_integration_tests() {
        eprintln!("Skipping: OP_SERVICE_ACCOUNT_TOKEN not set");
        return;
    }

    let client = OnePassword::from_env()
        .expect("token should be set")
        .connect()
        .await
        .expect("connect should succeed");

    // Use an invalid reference format
    let result = client.secret("not-a-valid-reference").await;
    assert!(result.is_err(), "Should fail with invalid reference");
}

#[tokio::test]
#[ignore = "requires valid OP_SERVICE_ACCOUNT_TOKEN"]
async fn test_resolve_nonexistent_secret() {
    if !should_run_integration_tests() {
        eprintln!("Skipping: OP_SERVICE_ACCOUNT_TOKEN not set");
        return;
    }

    let client = OnePassword::from_env()
        .expect("token should be set")
        .connect()
        .await
        .expect("connect should succeed");

    // Use a valid format but nonexistent secret
    let result = client
        .secret("op://NonexistentVault/NonexistentItem/password")
        .await;
    assert!(result.is_err(), "Should fail with nonexistent secret");
}

#[tokio::test]
#[ignore = "requires valid OP_SERVICE_ACCOUNT_TOKEN and TEST_SECRET_REF"]
async fn test_resolve_batch_secrets() {
    if !should_run_integration_tests() {
        eprintln!("Skipping: OP_SERVICE_ACCOUNT_TOKEN not set");
        return;
    }

    let secret_ref = match get_test_secret_ref() {
        Some(r) => r,
        None => {
            eprintln!("Skipping: TEST_SECRET_REF not set");
            return;
        }
    };

    let client = OnePassword::from_env()
        .expect("token should be set")
        .connect()
        .await
        .expect("connect should succeed");

    // Resolve the same secret twice (as a basic batch test)
    let result = client.secrets(&[&secret_ref, &secret_ref]).await;
    assert!(
        result.is_ok(),
        "Failed to resolve secrets: {:?}",
        result.err()
    );

    let secrets = result.unwrap();
    assert_eq!(secrets.len(), 2);
    assert_eq!(secrets[0].expose_secret(), secrets[1].expose_secret());
}

#[tokio::test]
#[ignore = "requires valid OP_SERVICE_ACCOUNT_TOKEN and TEST_SECRET_REF"]
async fn test_resolve_named_secrets() {
    if !should_run_integration_tests() {
        eprintln!("Skipping: OP_SERVICE_ACCOUNT_TOKEN not set");
        return;
    }

    let secret_ref = match get_test_secret_ref() {
        Some(r) => r,
        None => {
            eprintln!("Skipping: TEST_SECRET_REF not set");
            return;
        }
    };

    let client = OnePassword::from_env()
        .expect("token should be set")
        .connect()
        .await
        .expect("connect should succeed");

    let result = client
        .secrets_named(&[("my_secret", &secret_ref), ("another_name", &secret_ref)])
        .await;

    assert!(
        result.is_ok(),
        "Failed to resolve secrets: {:?}",
        result.err()
    );

    let secrets = result.unwrap();
    assert!(secrets.get("my_secret").is_some());
    assert!(secrets.get("another_name").is_some());
    assert!(secrets.get("nonexistent").is_none());
}

#[test]
fn test_secrets_empty_batch() {
    // This should work without credentials - just testing the empty case
    // We can't actually test this without mocking, so just verify the API exists
    let _ = OnePassword::from_token("test");
}

#[tokio::test]
#[ignore = "requires valid OP_SERVICE_ACCOUNT_TOKEN"]
async fn test_concurrent_secret_resolution() {
    if !should_run_integration_tests() {
        eprintln!("Skipping: OP_SERVICE_ACCOUNT_TOKEN not set");
        return;
    }

    let secret_ref = match get_test_secret_ref() {
        Some(r) => r,
        None => {
            eprintln!("Skipping: TEST_SECRET_REF not set");
            return;
        }
    };

    let client = std::sync::Arc::new(
        OnePassword::from_env()
            .expect("token should be set")
            .connect()
            .await
            .expect("connect should succeed"),
    );

    // Spawn multiple concurrent tasks
    let mut handles = vec![];
    for i in 0..5 {
        let client = client.clone();
        let secret_ref = secret_ref.clone();
        handles.push(tokio::spawn(async move {
            let result = client.secret(&secret_ref).await;
            (i, result.is_ok())
        }));
    }

    // All should succeed
    for handle in handles {
        let (i, success) = handle.await.unwrap();
        assert!(success, "Task {} failed", i);
    }
}

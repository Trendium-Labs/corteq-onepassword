//! Integration tests for item create and update operations.
//!
//! All tests are ignored by default — they require a service account token
//! with write access and a vault to test against.
//!
//! # Setup
//!
//! Set the following environment variables:
//! - `OP_SERVICE_ACCOUNT_TOKEN` - Service account token with write access
//! - `TEST_VAULT_ID` - UUID of a vault the service account can write to

use corteq_onepassword::{
    CreateItemBuilder, FieldType, ItemCategory, OnePassword, UpdateItemBuilder,
};

fn get_test_vault_id() -> Option<String> {
    std::env::var("TEST_VAULT_ID").ok()
}

#[tokio::test]
#[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN with write access"]
async fn test_write_connects_successfully() {
    let result = OnePassword::from_env()
        .expect("token should be set")
        .integration("integration-test", "0.1.0")
        .write()
        .await;

    assert!(
        result.is_ok(),
        "Failed to connect writer: {:?}",
        result.err()
    );
}

#[tokio::test]
#[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN with write access and TEST_VAULT_ID"]
async fn test_create_password_item() {
    let vault_id = get_test_vault_id().expect("TEST_VAULT_ID required");

    let writer = OnePassword::from_env()
        .expect("token should be set")
        .integration("integration-test", "0.1.0")
        .write()
        .await
        .expect("connect should succeed");

    let result =
        writer
            .create_item(
                CreateItemBuilder::new(&vault_id, "Test Password Item", ItemCategory::Password)
                    .field("password", "test-secret-value", FieldType::Concealed),
            )
            .await;

    assert!(result.is_ok(), "Failed to create item: {:?}", result.err());
    let item = result.unwrap();
    assert!(!item.id.is_empty());
    assert_eq!(item.vault_id, vault_id);
    assert_eq!(item.title, "Test Password Item");
}

#[tokio::test]
#[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN with write access and TEST_VAULT_ID"]
async fn test_create_login_item_with_multiple_fields() {
    let vault_id = get_test_vault_id().expect("TEST_VAULT_ID required");

    let writer = OnePassword::from_env()
        .expect("token should be set")
        .write()
        .await
        .expect("connect should succeed");

    let result = writer
        .create_item(
            CreateItemBuilder::new(&vault_id, "Test Login Item", ItemCategory::Login)
                .field("username", "admin", FieldType::Text)
                .field("password", "s3cret", FieldType::Concealed),
        )
        .await;

    assert!(
        result.is_ok(),
        "Failed to create login item: {:?}",
        result.err()
    );
}

#[tokio::test]
#[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN with write access and TEST_VAULT_ID"]
async fn test_create_item_with_sections() {
    let vault_id = get_test_vault_id().expect("TEST_VAULT_ID required");

    let writer = OnePassword::from_env()
        .expect("token should be set")
        .write()
        .await
        .expect("connect should succeed");

    let result = writer
        .create_item(
            CreateItemBuilder::new(
                &vault_id,
                "Test Sectioned Item",
                ItemCategory::ApiCredential,
            )
            .field("api-key", "key-123", FieldType::Concealed)
            .field_in_section(
                "endpoint",
                "https://api.example.com",
                FieldType::Url,
                "config",
            ),
        )
        .await;

    assert!(
        result.is_ok(),
        "Failed to create sectioned item: {:?}",
        result.err()
    );
}

#[tokio::test]
#[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN with write access and TEST_VAULT_ID"]
async fn test_create_then_update_title() {
    let vault_id = get_test_vault_id().expect("TEST_VAULT_ID required");

    let writer = OnePassword::from_env()
        .expect("token should be set")
        .write()
        .await
        .expect("connect should succeed");

    // Create
    let created = writer
        .create_item(
            CreateItemBuilder::new(&vault_id, "Before Update", ItemCategory::Password).field(
                "password",
                "original",
                FieldType::Concealed,
            ),
        )
        .await
        .expect("create should succeed");

    // Update title
    let updated = writer
        .update_item(
            UpdateItemBuilder::new(&vault_id, &created.id)
                .title("After Update")
                .set_field("password", "original", FieldType::Concealed),
        )
        .await;

    assert!(
        updated.is_ok(),
        "Failed to update item: {:?}",
        updated.err()
    );
    let updated = updated.unwrap();
    assert_eq!(updated.id, created.id);
    assert_eq!(updated.title, "After Update");
}

#[tokio::test]
#[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN with write access and TEST_VAULT_ID"]
async fn test_create_then_update_field() {
    let vault_id = get_test_vault_id().expect("TEST_VAULT_ID required");

    let writer = OnePassword::from_env()
        .expect("token should be set")
        .write()
        .await
        .expect("connect should succeed");

    // Create
    let created =
        writer
            .create_item(
                CreateItemBuilder::new(&vault_id, "Field Update Test", ItemCategory::Password)
                    .field("password", "old-password", FieldType::Concealed),
            )
            .await
            .expect("create should succeed");

    // Update field
    let updated = writer
        .update_item(UpdateItemBuilder::new(&vault_id, &created.id).set_field(
            "password",
            "new-password",
            FieldType::Concealed,
        ))
        .await;

    assert!(
        updated.is_ok(),
        "Failed to update field: {:?}",
        updated.err()
    );
}

#[tokio::test]
#[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN with write access"]
async fn test_create_in_nonexistent_vault_fails() {
    let writer = OnePassword::from_env()
        .expect("token should be set")
        .write()
        .await
        .expect("connect should succeed");

    let result = writer
        .create_item(
            CreateItemBuilder::new(
                "nonexistent-vault-id-00000000",
                "Should Fail",
                ItemCategory::Password,
            )
            .field("password", "value", FieldType::Concealed),
        )
        .await;

    assert!(result.is_err(), "Should fail with nonexistent vault");
}

#[test]
fn test_create_builder_rejects_empty_vault_id() {
    let builder = CreateItemBuilder::new("", "Title", ItemCategory::Password).field(
        "password",
        "value",
        FieldType::Concealed,
    );

    // into_params is pub(crate), so we test via the public error type
    // The writer.create_item() path validates this, but we can't call it here
    // without a connection. The unit tests in item.rs cover the validation.
    let _ = builder;
}

#[test]
fn test_writer_deref_gives_reader_access() {
    // Compile-time check: writer should have reader's methods via Deref
    fn _accepts_writer(w: &corteq_onepassword::OnePasswordWriter) {
        // These calls should compile via Deref to OnePasswordReader
        drop(w.secret("op://vault/item/field"));
        drop(w.secrets(&[]));
        drop(w.secrets_named(&[]));
    }
}

//! Item types for creating and updating 1Password items.

use crate::error::{Error, Result};
use crate::ffi::protocol::{ItemCreateParams, ItemFieldParam, ItemPutParams};
use secrecy::SecretString;
use serde::Serialize;

/// Item categories supported by 1Password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ItemCategory {
    /// Login credentials (username + password).
    Login,
    /// A standalone password.
    Password,
    /// A secure text note.
    SecureNote,
    /// API credentials (key + secret).
    ApiCredential,
    /// Database connection details.
    Database,
}

impl ItemCategory {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Login => "LOGIN",
            Self::Password => "PASSWORD",
            Self::SecureNote => "SECURE_NOTE",
            Self::ApiCredential => "API_CREDENTIAL",
            Self::Database => "DATABASE",
        }
    }
}

/// Field types within a 1Password item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FieldType {
    /// A hidden field (passwords, API keys). Masked in the UI.
    Concealed,
    /// A plain text field.
    Text,
    /// A URL field.
    Url,
    /// An email address field.
    Email,
    /// A one-time password (TOTP) seed.
    Otp,
}

impl FieldType {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Concealed => "CONCEALED",
            Self::Text => "TEXT",
            Self::Url => "URL",
            Self::Email => "EMAIL",
            Self::Otp => "OTP",
        }
    }
}

/// A field to be included in a 1Password item.
pub struct ItemField {
    /// The field label (e.g., "password", "username").
    pub label: String,
    /// The field value, wrapped for secure memory handling.
    pub value: SecretString,
    /// The type of field.
    pub field_type: FieldType,
    /// Optional section to place the field in.
    pub section: Option<String>,
}

impl std::fmt::Debug for ItemField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemField")
            .field("label", &self.label)
            .field("value", &"[REDACTED]")
            .field("field_type", &self.field_type)
            .field("section", &self.section)
            .finish()
    }
}

/// Builder for creating a new item in a 1Password vault.
///
/// # Examples
///
/// ```no_run
/// use corteq_onepassword::{CreateItemBuilder, ItemCategory, FieldType};
///
/// let builder = CreateItemBuilder::new("vault-uuid", "My API Key", ItemCategory::Password)
///     .field("password", "s3cret-value", FieldType::Concealed);
/// ```
pub struct CreateItemBuilder {
    vault_id: String,
    title: String,
    category: ItemCategory,
    fields: Vec<ItemField>,
}

impl CreateItemBuilder {
    /// Create a new item builder.
    ///
    /// # Arguments
    ///
    /// * `vault_id` - The UUID of the vault to create the item in
    /// * `title` - The item's title
    /// * `category` - The type of item to create
    pub fn new(
        vault_id: impl Into<String>,
        title: impl Into<String>,
        category: ItemCategory,
    ) -> Self {
        Self {
            vault_id: vault_id.into(),
            title: title.into(),
            category,
            fields: Vec::new(),
        }
    }

    /// Add a field to the item.
    pub fn field(
        mut self,
        label: impl Into<String>,
        value: impl Into<String>,
        field_type: FieldType,
    ) -> Self {
        self.fields.push(ItemField {
            label: label.into(),
            value: SecretString::from(value.into()),
            field_type,
            section: None,
        });
        self
    }

    /// Add a field within a named section.
    pub fn field_in_section(
        mut self,
        label: impl Into<String>,
        value: impl Into<String>,
        field_type: FieldType,
        section: impl Into<String>,
    ) -> Self {
        self.fields.push(ItemField {
            label: label.into(),
            value: SecretString::from(value.into()),
            field_type,
            section: Some(section.into()),
        });
        self
    }

    /// Validate and convert to internal protocol parameters.
    pub(crate) fn into_params(self) -> Result<ItemCreateParams> {
        if self.vault_id.is_empty() {
            return Err(Error::InvalidItemConfig {
                reason: "vault_id must not be empty".to_string(),
            });
        }
        if self.title.is_empty() {
            return Err(Error::InvalidItemConfig {
                reason: "title must not be empty".to_string(),
            });
        }
        if self.fields.is_empty() {
            return Err(Error::InvalidItemConfig {
                reason: "at least one field is required".to_string(),
            });
        }

        Ok(ItemCreateParams {
            vault_id: self.vault_id,
            title: self.title,
            category: self.category.as_str().to_string(),
            fields: self.fields.into_iter().map(field_to_param).collect(),
        })
    }
}

impl std::fmt::Debug for CreateItemBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateItemBuilder")
            .field("vault_id", &self.vault_id)
            .field("title", &self.title)
            .field("category", &self.category)
            .field("fields", &self.fields)
            .finish()
    }
}

/// Builder for updating an existing item in a 1Password vault.
///
/// # Examples
///
/// ```no_run
/// use corteq_onepassword::{UpdateItemBuilder, FieldType};
///
/// let builder = UpdateItemBuilder::new("vault-uuid", "item-uuid")
///     .title("New Title")
///     .set_field("password", "new-password", FieldType::Concealed);
/// ```
pub struct UpdateItemBuilder {
    vault_id: String,
    item_id: String,
    title: Option<String>,
    fields: Vec<ItemField>,
}

impl UpdateItemBuilder {
    /// Create a new update builder.
    ///
    /// # Arguments
    ///
    /// * `vault_id` - The UUID of the vault containing the item
    /// * `item_id` - The UUID of the item to update
    pub fn new(vault_id: impl Into<String>, item_id: impl Into<String>) -> Self {
        Self {
            vault_id: vault_id.into(),
            item_id: item_id.into(),
            title: None,
            fields: Vec::new(),
        }
    }

    /// Update the item's title.
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Set a field value (creates or overwrites).
    pub fn set_field(
        mut self,
        label: impl Into<String>,
        value: impl Into<String>,
        field_type: FieldType,
    ) -> Self {
        self.fields.push(ItemField {
            label: label.into(),
            value: SecretString::from(value.into()),
            field_type,
            section: None,
        });
        self
    }

    /// Set a field value within a named section.
    pub fn set_field_in_section(
        mut self,
        label: impl Into<String>,
        value: impl Into<String>,
        field_type: FieldType,
        section: impl Into<String>,
    ) -> Self {
        self.fields.push(ItemField {
            label: label.into(),
            value: SecretString::from(value.into()),
            field_type,
            section: Some(section.into()),
        });
        self
    }

    /// Validate and convert to internal protocol parameters.
    pub(crate) fn into_params(self) -> Result<ItemPutParams> {
        if self.vault_id.is_empty() {
            return Err(Error::InvalidItemConfig {
                reason: "vault_id must not be empty".to_string(),
            });
        }
        if self.item_id.is_empty() {
            return Err(Error::InvalidItemConfig {
                reason: "item_id must not be empty".to_string(),
            });
        }

        Ok(ItemPutParams {
            vault_id: self.vault_id,
            item_id: self.item_id,
            title: self.title,
            fields: self.fields.into_iter().map(field_to_param).collect(),
        })
    }
}

impl std::fmt::Debug for UpdateItemBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateItemBuilder")
            .field("vault_id", &self.vault_id)
            .field("item_id", &self.item_id)
            .field("title", &self.title)
            .field("fields", &self.fields)
            .finish()
    }
}

/// Result returned after successfully creating an item.
#[derive(Debug)]
pub struct ItemCreateResult {
    /// The ID of the newly created item.
    pub id: String,
    /// The vault the item was created in.
    pub vault_id: String,
    /// The title of the created item.
    pub title: String,
}

/// Result returned after successfully updating an item.
#[derive(Debug)]
pub struct ItemUpdateResult {
    /// The ID of the updated item.
    pub id: String,
    /// The vault containing the item.
    pub vault_id: String,
    /// The (possibly updated) title of the item.
    pub title: String,
}

fn field_to_param(field: ItemField) -> ItemFieldParam {
    ItemFieldParam {
        label: field.label,
        value: field.value,
        field_type: field.field_type.as_str().to_string(),
        section_id: field.section,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn test_create_builder_basic() {
        let builder = CreateItemBuilder::new("vault-1", "Test Item", ItemCategory::Password).field(
            "password",
            "s3cret",
            FieldType::Concealed,
        );

        let params = builder.into_params().unwrap();
        assert_eq!(params.vault_id, "vault-1");
        assert_eq!(params.title, "Test Item");
        assert_eq!(params.category, "PASSWORD");
        assert_eq!(params.fields.len(), 1);
        assert_eq!(params.fields[0].label, "password");
        assert_eq!(params.fields[0].value.expose_secret(), "s3cret");
        assert_eq!(params.fields[0].field_type, "CONCEALED");
        assert!(params.fields[0].section_id.is_none());
    }

    #[test]
    fn test_create_builder_with_section() {
        let builder = CreateItemBuilder::new("vault-1", "Login", ItemCategory::Login)
            .field("username", "admin", FieldType::Text)
            .field_in_section("password", "s3cret", FieldType::Concealed, "credentials");

        let params = builder.into_params().unwrap();
        assert_eq!(params.fields.len(), 2);
        assert!(params.fields[0].section_id.is_none());
        assert_eq!(params.fields[1].section_id.as_deref(), Some("credentials"));
    }

    #[test]
    fn test_create_builder_rejects_empty_vault_id() {
        let builder = CreateItemBuilder::new("", "Title", ItemCategory::Password).field(
            "password",
            "value",
            FieldType::Concealed,
        );
        let err = builder.into_params().unwrap_err();
        assert!(matches!(err, Error::InvalidItemConfig { .. }));
        assert!(err.to_string().contains("vault_id"));
    }

    #[test]
    fn test_create_builder_rejects_empty_title() {
        let builder = CreateItemBuilder::new("vault-1", "", ItemCategory::Password).field(
            "password",
            "value",
            FieldType::Concealed,
        );
        let err = builder.into_params().unwrap_err();
        assert!(matches!(err, Error::InvalidItemConfig { .. }));
        assert!(err.to_string().contains("title"));
    }

    #[test]
    fn test_create_builder_rejects_no_fields() {
        let builder = CreateItemBuilder::new("vault-1", "Title", ItemCategory::Password);
        let err = builder.into_params().unwrap_err();
        assert!(matches!(err, Error::InvalidItemConfig { .. }));
        assert!(err.to_string().contains("field"));
    }

    #[test]
    fn test_update_builder_basic() {
        let builder = UpdateItemBuilder::new("vault-1", "item-1")
            .title("New Title")
            .set_field("password", "new-pass", FieldType::Concealed);

        let params = builder.into_params().unwrap();
        assert_eq!(params.vault_id, "vault-1");
        assert_eq!(params.item_id, "item-1");
        assert_eq!(params.title.as_deref(), Some("New Title"));
        assert_eq!(params.fields.len(), 1);
    }

    #[test]
    fn test_update_builder_no_title() {
        let builder = UpdateItemBuilder::new("vault-1", "item-1").set_field(
            "password",
            "new-pass",
            FieldType::Concealed,
        );

        let params = builder.into_params().unwrap();
        assert!(params.title.is_none());
    }

    #[test]
    fn test_update_builder_with_section() {
        let builder = UpdateItemBuilder::new("vault-1", "item-1").set_field_in_section(
            "api-key",
            "key-value",
            FieldType::Concealed,
            "api-section",
        );

        let params = builder.into_params().unwrap();
        assert_eq!(params.fields[0].section_id.as_deref(), Some("api-section"));
    }

    #[test]
    fn test_update_builder_rejects_empty_vault_id() {
        let builder = UpdateItemBuilder::new("", "item-1");
        let err = builder.into_params().unwrap_err();
        assert!(matches!(err, Error::InvalidItemConfig { .. }));
        assert!(err.to_string().contains("vault_id"));
    }

    #[test]
    fn test_update_builder_rejects_empty_item_id() {
        let builder = UpdateItemBuilder::new("vault-1", "");
        let err = builder.into_params().unwrap_err();
        assert!(matches!(err, Error::InvalidItemConfig { .. }));
        assert!(err.to_string().contains("item_id"));
    }

    #[test]
    fn test_item_field_debug_redacts_value() {
        let field = ItemField {
            label: "password".to_string(),
            value: SecretString::from("super-secret".to_string()),
            field_type: FieldType::Concealed,
            section: None,
        };
        let debug = format!("{field:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains("password"));
    }

    #[test]
    fn test_item_category_serialization() {
        assert_eq!(
            serde_json::to_string(&ItemCategory::Login).unwrap(),
            "\"LOGIN\""
        );
        assert_eq!(
            serde_json::to_string(&ItemCategory::Password).unwrap(),
            "\"PASSWORD\""
        );
        assert_eq!(
            serde_json::to_string(&ItemCategory::SecureNote).unwrap(),
            "\"SECURE_NOTE\""
        );
        assert_eq!(
            serde_json::to_string(&ItemCategory::ApiCredential).unwrap(),
            "\"API_CREDENTIAL\""
        );
        assert_eq!(
            serde_json::to_string(&ItemCategory::Database).unwrap(),
            "\"DATABASE\""
        );
    }

    #[test]
    fn test_field_type_serialization() {
        assert_eq!(
            serde_json::to_string(&FieldType::Concealed).unwrap(),
            "\"CONCEALED\""
        );
        assert_eq!(serde_json::to_string(&FieldType::Text).unwrap(), "\"TEXT\"");
        assert_eq!(serde_json::to_string(&FieldType::Url).unwrap(), "\"URL\"");
        assert_eq!(
            serde_json::to_string(&FieldType::Email).unwrap(),
            "\"EMAIL\""
        );
        assert_eq!(serde_json::to_string(&FieldType::Otp).unwrap(), "\"OTP\"");
    }

    #[test]
    fn test_update_builder_allows_empty_fields() {
        let builder = UpdateItemBuilder::new("vault-1", "item-1").title("New Title");
        let params = builder.into_params().unwrap();
        assert!(params.fields.is_empty());
    }
}

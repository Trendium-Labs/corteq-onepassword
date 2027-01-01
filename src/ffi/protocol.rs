//! Protocol types for communicating with the 1Password SDK.
//!
//! The 1Password SDK uses a custom "invocation" format for all operations.
//! This module defines the request and response types for serialization.

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

// ============================================================================
// Serialization of requests that carry secrets
// ============================================================================

/// Counts the bytes written to it and keeps none of them.
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialize to JSON that is wiped from memory when dropped.
///
/// `serde_json::to_string` grows its buffer as it writes, and every
/// reallocation frees a partial copy of the plaintext that nothing can wipe
/// afterwards. This measures the output first and allocates it once.
pub(crate) fn to_zeroizing_json<T: Serialize>(
    value: &T,
) -> Result<Zeroizing<String>, serde_json::Error> {
    let mut length = ByteCounter(0);
    serde_json::to_writer(&mut length, value)?;

    let mut buffer = Zeroizing::new(Vec::with_capacity(length.0));
    serde_json::to_writer(&mut *buffer, value)?;

    String::from_utf8(std::mem::take(&mut *buffer))
        .map(Zeroizing::new)
        .map_err(|e| {
            // Unreachable: serde_json only writes UTF-8
            e.into_bytes().zeroize();
            serde::ser::Error::custom("serialized JSON is not UTF-8")
        })
}

// ============================================================================
// SDK Invocation Request Types
// ============================================================================

/// SDK invocation request wrapper.
///
/// All SDK method calls are wrapped in this structure.
#[derive(Debug, Serialize)]
pub(crate) struct SdkInvocation<P: Serialize> {
    pub invocation: InvocationPayload<P>,
}

impl<P: Serialize> SdkInvocation<P> {
    /// Create a new SDK invocation.
    pub fn new(client_id: u64, method: &'static str, parameters: P) -> Self {
        Self {
            invocation: InvocationPayload {
                client_id,
                parameters: MethodCall {
                    name: method,
                    parameters,
                },
            },
        }
    }

    /// Serialize the invocation to a JSON string.
    ///
    /// The parameters may hold secrets, so the string is wiped on drop.
    pub fn to_json(&self) -> Result<Zeroizing<String>, serde_json::Error> {
        to_zeroizing_json(self)
    }
}

/// The payload of an SDK invocation.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InvocationPayload<P: Serialize> {
    pub client_id: u64,
    pub parameters: MethodCall<P>,
}

/// A method call with name and parameters.
#[derive(Debug, Serialize)]
pub(crate) struct MethodCall<P: Serialize> {
    pub name: &'static str,
    pub parameters: P,
}

// ============================================================================
// SDK-specific request parameters
// ============================================================================

/// Helper to serialize SecretString by exposing its value.
fn serialize_secret<S>(secret: &SecretString, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(secret.expose_secret())
}

/// Parameters for initializing the 1Password client.
///
/// Note: `init_client` uses a different format, just the raw config JSON,
/// not wrapped in an invocation.
///
/// All fields are required by the SDK (based on Python SDK's `defaults.py`).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InitClientParams {
    /// The service account token for authentication.
    /// Wrapped in SecretString to prevent exposure in Debug output (CWE-532).
    #[serde(serialize_with = "serialize_secret")]
    pub service_account_token: SecretString,
    /// Programming language identifier (e.g., "Rust").
    pub programming_language: String,
    /// SDK version string.
    pub sdk_version: String,
    /// Integration name (for audit logs).
    pub integration_name: String,
    /// Integration version.
    pub integration_version: String,
    /// HTTP request library name (e.g., "reqwest").
    pub request_library_name: String,
    /// HTTP request library version.
    pub request_library_version: String,
    /// Operating system (e.g., "linux", "macos").
    pub os: String,
    /// Operating system version.
    pub os_version: String,
    /// CPU architecture (e.g., "aarch64", "x86_64").
    pub architecture: String,
}

/// Parameters for resolving a single secret.
#[derive(Debug, Serialize)]
pub(crate) struct ResolveSecretParams {
    pub secret_reference: String,
}

/// Parameters for creating a new item in a vault.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ItemCreateParams {
    pub vault_id: String,
    pub title: String,
    pub category: String,
    pub fields: Vec<ItemFieldParam>,
}

impl std::fmt::Debug for ItemCreateParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemCreateParams")
            .field("vault_id", &self.vault_id)
            .field("title", &self.title)
            .field("category", &self.category)
            .field("fields", &self.fields)
            .finish()
    }
}

/// Parameters for updating an existing item.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ItemPutParams {
    pub vault_id: String,
    pub item_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub fields: Vec<ItemFieldParam>,
}

impl std::fmt::Debug for ItemPutParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemPutParams")
            .field("vault_id", &self.vault_id)
            .field("item_id", &self.item_id)
            .field("title", &self.title)
            .field("fields", &self.fields)
            .finish()
    }
}

/// A field in an item create/update request.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ItemFieldParam {
    pub label: String,
    #[serde(serialize_with = "serialize_secret")]
    pub value: SecretString,
    pub field_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section_id: Option<String>,
}

impl std::fmt::Debug for ItemFieldParam {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemFieldParam")
            .field("label", &self.label)
            .field("value", &"[REDACTED]")
            .field("field_type", &self.field_type)
            .field("section_id", &self.section_id)
            .finish()
    }
}

/// Response from item create or update operations.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ItemResponse {
    pub id: String,
    pub vault_id: String,
    pub title: String,
}

// ============================================================================
// SDK method names
// ============================================================================

/// SDK method names as constants.
pub(crate) mod methods {
    /// Resolve a single secret reference.
    pub const SECRETS_RESOLVE: &str = "SecretsResolve";
    /// Create a new item in a vault.
    pub const ITEM_CREATE: &str = "ItemCreate";
    /// Update an existing item in a vault.
    pub const ITEM_PUT: &str = "ItemPut";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_invocation_serialization() {
        let params = ResolveSecretParams {
            secret_reference: "op://vault/item/field".to_string(),
        };
        let invocation = SdkInvocation::new(123, methods::SECRETS_RESOLVE, params);

        let json = invocation.to_json().unwrap();

        // Check the structure matches expected format
        assert!(json.contains("\"invocation\""));
        assert!(json.contains("\"clientId\":123")); // Number, not string!
        assert!(json.contains("\"parameters\""));
        assert!(json.contains("\"name\":\"SecretsResolve\""));
        assert!(json.contains("\"secret_reference\":\"op://vault/item/field\""));
    }

    #[test]
    fn test_invocation_structure() {
        let params = ResolveSecretParams {
            secret_reference: "op://test/test/test".to_string(),
        };
        let invocation = SdkInvocation::new(42, methods::SECRETS_RESOLVE, params);

        // Verify the JSON parses to expected structure
        let json = invocation.to_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert!(parsed.get("invocation").is_some());
        let inv = &parsed["invocation"];
        assert_eq!(inv["clientId"], 42); // Number, not string!
        assert_eq!(inv["parameters"]["name"], "SecretsResolve");
        assert_eq!(
            inv["parameters"]["parameters"]["secret_reference"],
            "op://test/test/test"
        );
    }

    #[test]
    fn test_zeroizing_json_is_allocated_once() {
        // Long enough to force several reallocations of a growing buffer,
        // with characters that JSON escapes to more than one byte
        let params = ItemPutParams {
            vault_id: "vault-123".to_string(),
            item_id: "item-456".to_string(),
            title: None,
            fields: vec![ItemFieldParam {
                label: "private key".to_string(),
                value: SecretString::from("line\n\"quoted\"\\\u{1}é".repeat(500)),
                field_type: "CONCEALED".to_string(),
                section_id: None,
            }],
        };

        let json = to_zeroizing_json(&params).unwrap();

        assert_eq!(json.as_str(), serde_json::to_string(&params).unwrap());
        assert_eq!(json.capacity(), json.len(), "the buffer must not regrow");
    }

    #[test]
    fn test_init_client_params_serialization() {
        let params = InitClientParams {
            service_account_token: SecretString::from("ops_test".to_string()),
            programming_language: "Rust".to_string(),
            sdk_version: "0.1.0".to_string(),
            integration_name: "test-app".to_string(),
            integration_version: "1.0.0".to_string(),
            request_library_name: "reqwest".to_string(),
            request_library_version: "0.11".to_string(),
            os: "linux".to_string(),
            os_version: "0.0.0".to_string(),
            architecture: "aarch64".to_string(),
        };

        let json = serde_json::to_string(&params).unwrap();

        // Check camelCase field names
        assert!(json.contains("\"serviceAccountToken\":\"ops_test\""));
        assert!(json.contains("\"programmingLanguage\":\"Rust\""));
        assert!(json.contains("\"sdkVersion\":\"0.1.0\""));
        assert!(json.contains("\"integrationName\":\"test-app\""));
        assert!(json.contains("\"integrationVersion\":\"1.0.0\""));
        assert!(json.contains("\"requestLibraryName\":\"reqwest\""));
        assert!(json.contains("\"os\":\"linux\""));
        assert!(json.contains("\"architecture\":\"aarch64\""));
    }

    #[test]
    fn test_init_client_params_debug_redacts_token() {
        let params = InitClientParams {
            service_account_token: SecretString::from("ops_secret_token_12345".to_string()),
            programming_language: "Rust".to_string(),
            sdk_version: "0.1.0".to_string(),
            integration_name: "test-app".to_string(),
            integration_version: "1.0.0".to_string(),
            request_library_name: "reqwest".to_string(),
            request_library_version: "0.11".to_string(),
            os: "linux".to_string(),
            os_version: "0.0.0".to_string(),
            architecture: "aarch64".to_string(),
        };

        let debug_output = format!("{params:?}");

        // Token should NOT appear in debug output
        assert!(!debug_output.contains("ops_secret_token_12345"));
        assert!(!debug_output.contains("secret_token"));

        // SecretString shows [REDACTED] instead
        assert!(debug_output.contains("[REDACTED]") || debug_output.contains("Secret"));

        // Other fields should still be visible
        assert!(debug_output.contains("Rust"));
        assert!(debug_output.contains("test-app"));
    }

    #[test]
    fn test_item_create_params_serialization() {
        let params = ItemCreateParams {
            vault_id: "vault-123".to_string(),
            title: "My Item".to_string(),
            category: "LOGIN".to_string(),
            fields: vec![ItemFieldParam {
                label: "password".to_string(),
                value: SecretString::from("s3cret".to_string()),
                field_type: "CONCEALED".to_string(),
                section_id: None,
            }],
        };

        let json = serde_json::to_string(&params).unwrap();
        assert!(json.contains("\"vaultId\":\"vault-123\""));
        assert!(json.contains("\"title\":\"My Item\""));
        assert!(json.contains("\"category\":\"LOGIN\""));
        assert!(json.contains("\"label\":\"password\""));
        assert!(json.contains("\"value\":\"s3cret\""));
        assert!(json.contains("\"fieldType\":\"CONCEALED\""));
        assert!(!json.contains("sectionId"));
    }

    #[test]
    fn test_item_put_params_serialization() {
        let params = ItemPutParams {
            vault_id: "vault-123".to_string(),
            item_id: "item-456".to_string(),
            title: Some("Updated Title".to_string()),
            fields: vec![],
        };

        let json = serde_json::to_string(&params).unwrap();
        assert!(json.contains("\"vaultId\":\"vault-123\""));
        assert!(json.contains("\"itemId\":\"item-456\""));
        assert!(json.contains("\"title\":\"Updated Title\""));
    }

    #[test]
    fn test_item_put_params_omits_null_title() {
        let params = ItemPutParams {
            vault_id: "vault-123".to_string(),
            item_id: "item-456".to_string(),
            title: None,
            fields: vec![],
        };

        let json = serde_json::to_string(&params).unwrap();
        assert!(!json.contains("\"title\""));
    }

    #[test]
    fn test_item_field_param_with_section() {
        let params = ItemFieldParam {
            label: "username".to_string(),
            value: SecretString::from("admin".to_string()),
            field_type: "TEXT".to_string(),
            section_id: Some("login-details".to_string()),
        };

        let json = serde_json::to_string(&params).unwrap();
        assert!(json.contains("\"sectionId\":\"login-details\""));
    }

    #[test]
    fn test_item_field_param_debug_redacts_value() {
        let param = ItemFieldParam {
            label: "password".to_string(),
            value: SecretString::from("super-secret-password".to_string()),
            field_type: "CONCEALED".to_string(),
            section_id: None,
        };

        let debug = format!("{param:?}");
        assert!(!debug.contains("super-secret-password"));
        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains("password"));
    }

    #[test]
    fn test_item_response_deserialization() {
        let json = r#"{"id":"item-789","vaultId":"vault-123","title":"My Item"}"#;
        let response: ItemResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.id, "item-789");
        assert_eq!(response.vault_id, "vault-123");
        assert_eq!(response.title, "My Item");
    }

    #[test]
    fn test_item_create_invocation_structure() {
        let params = ItemCreateParams {
            vault_id: "vault-123".to_string(),
            title: "Test".to_string(),
            category: "PASSWORD".to_string(),
            fields: vec![],
        };
        let invocation = SdkInvocation::new(42, methods::ITEM_CREATE, params);
        let json = invocation.to_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["invocation"]["parameters"]["name"], "ItemCreate");
    }

    #[test]
    fn test_item_put_invocation_structure() {
        let params = ItemPutParams {
            vault_id: "vault-123".to_string(),
            item_id: "item-456".to_string(),
            title: None,
            fields: vec![],
        };
        let invocation = SdkInvocation::new(42, methods::ITEM_PUT, params);
        let json = invocation.to_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["invocation"]["parameters"]["name"], "ItemPut");
    }
}

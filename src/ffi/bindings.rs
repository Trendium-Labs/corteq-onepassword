//! Safe Rust bindings to the 1Password SDK FFI.
//!
//! This module provides a safe interface over the raw FFI calls,
//! handling JSON serialization and error mapping.

use crate::error::{Error, Result};
use crate::ffi::loader::NativeLibrary;
use crate::ffi::protocol::*;
use crate::ffi::sdk_error::Operation;
use secrecy::{ExposeSecret, SecretString};
use std::sync::Arc;
use zeroize::Zeroize;

/// SDK client wrapper providing safe access to 1Password operations.
///
/// This struct holds a client ID obtained from the SDK and provides
/// methods for secret resolution.
pub(crate) struct SdkClient {
    /// The client ID returned by the SDK's init_client.
    /// The SDK returns it as a string but it's used as a number in invocations.
    client_id: u64,

    /// Reference to the loaded native library.
    library: Arc<NativeLibrary>,
}

impl SdkClient {
    /// Initialize a new SDK client session.
    ///
    /// # Arguments
    ///
    /// * `library` - The loaded native library
    /// * `token` - The service account token
    /// * `integration_name` - Name of the integration (for audit logs)
    /// * `integration_version` - Version of the integration
    ///
    /// # Returns
    ///
    /// A new `SdkClient` on success, or an error if initialization fails.
    ///
    /// # Blocking
    ///
    /// Signs in over the network and blocks the calling thread while doing so.
    /// Do not call this on an async executor thread.
    pub fn init(
        library: Arc<NativeLibrary>,
        token: &SecretString,
        integration_name: &str,
        integration_version: &str,
    ) -> Result<Self> {
        let params = InitClientParams {
            service_account_token: SecretString::from(token.expose_secret().to_string()),
            programming_language: "Rust".to_string(),
            // SDK version must match the native library's build number format
            // "0050001" = version 0.5.0, build 01 (matching Python SDK's libop_uniffi_core.so)
            sdk_version: "0050001".to_string(),
            integration_name: integration_name.to_string(),
            integration_version: integration_version.to_string(),
            request_library_name: "reqwest".to_string(),
            request_library_version: "0.11".to_string(),
            os: std::env::consts::OS.to_string(),
            os_version: "0.0.0".to_string(),
            architecture: std::env::consts::ARCH.to_string(),
        };

        let mut config_json = serde_json::to_string(&params)?;

        // init_client returns a String, but the SDK uses it as a number in invocations
        let result = library.init_client(&config_json);

        // Zeroize the JSON string containing the service account token
        // to prevent exposure in memory dumps
        config_json.zeroize();

        let client_id_str = result.map_err(|failure| failure.into_error(Operation::Connect))?;
        let client_id = client_id_str.parse::<u64>().map_err(|e| Error::SdkError {
            message: format!("invalid client_id '{client_id_str}': {e}"),
        })?;

        Ok(Self { client_id, library })
    }

    /// Resolve a single secret reference.
    ///
    /// # Arguments
    ///
    /// * `reference` - The secret reference in `op://vault/item/field` format
    ///
    /// # Returns
    ///
    /// The secret value wrapped in `SecretString`.
    ///
    /// # Blocking
    ///
    /// Talks to 1Password over the network and blocks the calling thread
    /// while doing so. Do not call this on an async executor thread.
    pub fn resolve_secret(&self, reference: &str) -> Result<SecretString> {
        let params = ResolveSecretParams {
            secret_reference: reference.to_string(),
        };

        // Create SDK invocation with proper format (client_id is in the JSON payload)
        let invocation = SdkInvocation::new(self.client_id, methods::SECRETS_RESOLVE, params);
        let request_json = invocation.to_json()?;

        let mut response_json = self
            .library
            .invoke_sync(&request_json)
            .map_err(|failure| failure.into_error(Operation::Resolve { reference }))?;

        // Parse the secret from JSON response
        let parse_result: std::result::Result<String, _> = serde_json::from_str(&response_json);

        // Zeroize response_json immediately after parsing (contains secret in plaintext)
        response_json.zeroize();

        let mut secret = parse_result.map_err(|e| Error::SdkError {
            message: format!("failed to parse secret response: {e}"),
        })?;

        // Convert to SecretString and zeroize the intermediate string
        let result = SecretString::from(secret.clone());
        secret.zeroize();

        Ok(result)
    }

    /// Create a new item in a vault.
    ///
    /// # Arguments
    ///
    /// * `params` - The item creation parameters
    ///
    /// # Returns
    ///
    /// An `ItemResponse` with the created item's ID, vault ID and title.
    ///
    /// # Blocking
    ///
    /// Blocks the calling thread like [`resolve_secret`](Self::resolve_secret).
    pub fn create_item(&self, params: ItemCreateParams) -> Result<ItemResponse> {
        let vault_id = params.vault_id.clone();
        let invocation = SdkInvocation::new(self.client_id, methods::ITEM_CREATE, params);
        let request_json = invocation.to_json()?;

        let mut response_json = self
            .library
            .invoke_sync(&request_json)
            .map_err(|failure| {
                failure.into_error(Operation::CreateItem {
                    vault_id: &vault_id,
                })
            })?;

        let parse_result: std::result::Result<ItemResponse, _> =
            serde_json::from_str(&response_json);

        response_json.zeroize();

        parse_result.map_err(|e| Error::SdkError {
            message: format!("failed to parse item create response: {e}"),
        })
    }

    /// Update an existing item in a vault.
    ///
    /// # Arguments
    ///
    /// * `params` - The item update parameters
    ///
    /// # Returns
    ///
    /// An `ItemResponse` with the updated item's ID, vault ID and title.
    ///
    /// # Blocking
    ///
    /// Blocks the calling thread like [`resolve_secret`](Self::resolve_secret).
    pub fn update_item(&self, params: ItemPutParams) -> Result<ItemResponse> {
        let vault_id = params.vault_id.clone();
        let item_id = params.item_id.clone();
        let invocation = SdkInvocation::new(self.client_id, methods::ITEM_PUT, params);
        let request_json = invocation.to_json()?;

        let mut response_json = self
            .library
            .invoke_sync(&request_json)
            .map_err(|failure| {
                failure.into_error(Operation::UpdateItem {
                    vault_id: &vault_id,
                    item_id: &item_id,
                })
            })?;

        let parse_result: std::result::Result<ItemResponse, _> =
            serde_json::from_str(&response_json);

        response_json.zeroize();

        parse_result.map_err(|e| Error::SdkError {
            message: format!("failed to parse item update response: {e}"),
        })
    }

    /// Resolve multiple secrets in a batch.
    ///
    /// # Arguments
    ///
    /// * `references` - The secret references to resolve
    ///
    /// # Returns
    ///
    /// A vector of secret values in the same order as the input references.
    ///
    /// # Blocking
    ///
    /// Blocks the calling thread like [`resolve_secret`](Self::resolve_secret),
    /// once per reference.
    pub fn resolve_secrets_batch(&self, references: &[&str]) -> Result<Vec<SecretString>> {
        if references.is_empty() {
            return Ok(Vec::new());
        }

        // For now, resolve sequentially since batch API may vary by SDK version
        // TODO: Use batch API when available
        let mut secrets = Vec::with_capacity(references.len());
        for reference in references {
            secrets.push(self.resolve_secret(reference)?);
        }
        Ok(secrets)
    }
}

#[cfg(test)]
impl SdkClient {
    /// A client for a session the SDK does not know.
    ///
    /// Every call on it fails inside the SDK without touching the network,
    /// which lets tests exercise the real FFI error path offline.
    pub(crate) fn unknown_session(library: Arc<NativeLibrary>) -> Self {
        Self {
            client_id: u64::from(u32::MAX),
            library,
        }
    }
}

impl Drop for SdkClient {
    fn drop(&mut self) {
        #[cfg(feature = "tracing")]
        tracing::debug!(client_id = self.client_id, "releasing SDK client");

        // release_client expects the client_id as a string (RustBuffer)
        self.library.release_client(&self.client_id.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::loader::load_library;
    use serial_test::serial;

    fn get_test_token() -> Option<String> {
        std::env::var("OP_SERVICE_ACCOUNT_TOKEN").ok()
    }

    fn get_test_secret_ref() -> Option<String> {
        std::env::var("TEST_SECRET_REF").ok()
    }

    /// A token with the structure of a service account token and made-up
    /// content, for a 1Password that cannot be reached.
    ///
    /// The SDK accepts it as well-formed, so it gets as far as the network.
    fn unreachable_account_token() -> SecretString {
        use base64::Engine;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let secret_key = ["A3", "ABCDEF", "GHJKLM", "NPQRS", "TVWXY", "Z2345", "6789A"].join("-");
        let credentials = serde_json::json!({
            // .invalid is reserved and never resolves (RFC 2606)
            "signInAddress": "my.1password.invalid",
            "email": "nobody@example.com",
            "deviceUuid": "abcdefghijklmnopqrstuvwxyz",
            "secretKey": secret_key,
            "srpX": "ab".repeat(32),
            "muk": {
                "alg": "A256GCM",
                "ext": true,
                "k": engine.encode([1u8; 32]),
                "key_ops": ["encrypt", "decrypt"],
                "kty": "oct",
                "kid": "mp",
            },
            "userAuth": {
                "method": "SRPg-4096",
                "alg": "PBES2g-HS256",
                "iterations": 650_000,
                "salt": engine.encode([2u8; 16]),
            },
            "throttleSecret": {
                "seed": "cd".repeat(32),
                "uuid": "abcdefghijklmnopqrstuvwxyz",
            },
        });
        SecretString::from(format!("ops_{}", engine.encode(credentials.to_string())))
    }

    // ==========================================================================
    // Error classification against the real library (no credentials needed)
    //
    // Serialized with the tests that point ONEPASSWORD_LIB_PATH elsewhere.
    // ==========================================================================

    #[test]
    #[serial]
    fn test_sdk_client_init_with_malformed_token_is_invalid_token() {
        let library = load_library().expect("should load library");

        // The SDK rejects this before it makes any network request
        let result = SdkClient::init(
            library,
            &SecretString::from("invalid-token-12345".to_string()),
            "test-bindings",
            "0.1.0",
        );

        assert!(
            matches!(result, Err(Error::InvalidToken)),
            "expected InvalidToken, got {:?}",
            result.err()
        );
    }

    #[test]
    #[serial]
    fn test_sdk_failure_message_is_decoded() {
        let library = load_library().expect("should load library");
        let client = SdkClient::unknown_session(library);

        let error = client
            .resolve_secret("op://vault/item/field")
            .expect_err("the SDK does not know this session");

        // The SDK answers `{"name":"Internal","message":"...invalid client id"}`
        // behind an 8-byte binary header. Neither the header nor the JSON
        // envelope may leak into the message.
        match &error {
            Error::SdkError { message } => {
                assert!(message.contains("invalid client id"), "{message}");
                assert!(!message.contains('{'), "{message}");
                assert!(!message.chars().any(char::is_control), "{message:?}");
            }
            other => panic!("expected SdkError, got {other:?}"),
        }
        assert!(!error.is_auth_error());
        assert!(!error.is_retriable());
    }

    #[test]
    #[serial]
    #[ignore = "makes a network request to a reserved .invalid host"]
    fn test_sdk_client_init_unreachable_is_network_error() {
        let library = load_library().expect("should load library");

        let result = SdkClient::init(
            library,
            &unreachable_account_token(),
            "test-bindings",
            "0.1.0",
        );

        // The SDK reports this as `{"name":"Auth", ...}`. It must not come
        // out as an authentication failure: nothing rejected the token.
        let error = result.err().expect("an unreachable host cannot sign in");
        assert!(
            matches!(error, Error::NetworkError { .. }),
            "expected NetworkError, got {error:?}"
        );
        assert!(error.is_retriable());
        assert!(!error.is_auth_error());
    }

    // ==========================================================================
    // Integration tests (require OP_SERVICE_ACCOUNT_TOKEN)
    // ==========================================================================

    #[test]
    #[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN"]
    fn test_sdk_client_init_success() {
        let token = get_test_token().expect("OP_SERVICE_ACCOUNT_TOKEN required");
        let library = load_library().expect("should load library");

        let client = SdkClient::init(
            library,
            &SecretString::from(token),
            "test-bindings",
            "0.1.0",
        )
        .expect("should init client");

        // Client ID should be non-zero
        assert!(client.client_id > 0, "client_id should be positive");
    }

    #[test]
    #[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN"]
    fn test_sdk_client_init_with_invalid_token() {
        let library = load_library().expect("should load library");

        let result = SdkClient::init(
            library,
            &SecretString::from("invalid-token-12345".to_string()),
            "test-bindings",
            "0.1.0",
        );

        assert!(result.is_err(), "should fail with invalid token");
    }

    #[test]
    #[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN and TEST_SECRET_REF"]
    fn test_sdk_client_resolve_secret() {
        let token = get_test_token().expect("OP_SERVICE_ACCOUNT_TOKEN required");
        let secret_ref = get_test_secret_ref().expect("TEST_SECRET_REF required");
        let library = load_library().expect("should load library");

        let client = SdkClient::init(
            library,
            &SecretString::from(token),
            "test-bindings",
            "0.1.0",
        )
        .expect("should init client");

        let secret = client
            .resolve_secret(&secret_ref)
            .expect("should resolve secret");

        // Secret should not be empty
        assert!(
            !secret.expose_secret().is_empty(),
            "secret should not be empty"
        );
    }

    #[test]
    #[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN"]
    fn test_sdk_client_resolve_invalid_reference() {
        let token = get_test_token().expect("OP_SERVICE_ACCOUNT_TOKEN required");
        let library = load_library().expect("should load library");

        let client = SdkClient::init(
            library,
            &SecretString::from(token),
            "test-bindings",
            "0.1.0",
        )
        .expect("should init client");

        let result = client.resolve_secret("op://nonexistent/vault/field");

        assert!(result.is_err(), "should fail with invalid reference");
    }

    #[test]
    #[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN and TEST_SECRET_REF"]
    fn test_sdk_client_resolve_secrets_batch() {
        let token = get_test_token().expect("OP_SERVICE_ACCOUNT_TOKEN required");
        let secret_ref = get_test_secret_ref().expect("TEST_SECRET_REF required");
        let library = load_library().expect("should load library");

        let client = SdkClient::init(
            library,
            &SecretString::from(token),
            "test-bindings",
            "0.1.0",
        )
        .expect("should init client");

        // Resolve the same secret twice
        let secrets = client
            .resolve_secrets_batch(&[&secret_ref, &secret_ref])
            .expect("should resolve batch");

        assert_eq!(secrets.len(), 2);
        assert_eq!(secrets[0].expose_secret(), secrets[1].expose_secret());
    }

    #[test]
    #[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN"]
    fn test_sdk_client_resolve_secrets_batch_empty() {
        let token = get_test_token().expect("OP_SERVICE_ACCOUNT_TOKEN required");
        let library = load_library().expect("should load library");

        let client = SdkClient::init(
            library,
            &SecretString::from(token),
            "test-bindings",
            "0.1.0",
        )
        .expect("should init client");

        let secrets = client
            .resolve_secrets_batch(&[])
            .expect("should handle empty batch");

        assert!(secrets.is_empty());
    }

    #[test]
    #[ignore = "requires OP_SERVICE_ACCOUNT_TOKEN"]
    fn test_sdk_client_drop_releases_client() {
        let token = get_test_token().expect("OP_SERVICE_ACCOUNT_TOKEN required");
        let library = load_library().expect("should load library");

        {
            let _client = SdkClient::init(
                library.clone(),
                &SecretString::from(token.clone()),
                "test-bindings",
                "0.1.0",
            )
            .expect("should init client");
            // Client will be dropped here
        }

        // Create another client to verify the first was properly released
        let _client2 = SdkClient::init(
            library,
            &SecretString::from(token),
            "test-bindings-2",
            "0.1.0",
        )
        .expect("should init another client after first was released");
    }
}

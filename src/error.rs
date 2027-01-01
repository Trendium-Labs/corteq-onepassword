//! Error types for the corteq-onepassword crate.
//!
//! All error types are designed to be informative while ensuring
//! sensitive data (tokens, secret values) is never included in error messages.

use thiserror::Error;

/// Result type alias using the crate's Error type.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors that can occur when using the 1Password client.
///
/// Error messages are designed to be helpful for debugging while
/// ensuring that sensitive data (tokens, secret values) is never exposed.
///
/// # Telling a dead token from an outage
///
/// Failures reported by 1Password are classified by cause, so that callers
/// can react to them differently:
///
/// | Cause | Variant | [`is_auth_error`](Self::is_auth_error) | [`is_retriable`](Self::is_retriable) |
/// |-------|---------|:---:|:---:|
/// | Token revoked, deleted, expired or otherwise rejected | [`AuthenticationFailed`](Self::AuthenticationFailed) | yes | no |
/// | Token cannot be parsed | [`InvalidToken`](Self::InvalidToken) | yes | no |
/// | No permission for the vault | [`AccessDenied`](Self::AccessDenied) | yes | no |
/// | 1Password could not be reached | [`NetworkError`](Self::NetworkError) | no | yes |
/// | 1Password answered with a server error | [`ServiceUnavailable`](Self::ServiceUnavailable) | no | yes |
/// | 1Password throttled the request | [`RateLimited`](Self::RateLimited) | no | yes |
///
/// No error is both an authentication error and retriable.
///
/// ```no_run
/// use corteq_onepassword::OnePasswordReader;
///
/// # async fn example(reader: OnePasswordReader) {
/// match reader.secret("op://prod/database/password").await {
///     Ok(secret) => { /* use the secret */ }
///     // The token will not start working again: rotate it, do not retry.
///     Err(e) if e.is_auth_error() => eprintln!("credentials rejected: {e}"),
///     // 1Password is unreachable, failing or throttling: retry with backoff.
///     Err(e) if e.is_retriable() => eprintln!("temporary failure: {e}"),
///     Err(e) => eprintln!("{e}"),
/// }
/// # }
/// ```
///
/// This enum is `#[non_exhaustive]`: match on the variants you handle and
/// keep a wildcard arm for the rest.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum Error {
    /// The `OP_SERVICE_ACCOUNT_TOKEN` environment variable is not set
    /// and no explicit token was provided via `from_token()`.
    #[error("missing authentication token: set OP_SERVICE_ACCOUNT_TOKEN or use from_token()")]
    MissingAuthToken,

    /// The provided token has an invalid format.
    ///
    /// Returned before connecting when the token does not look like a service
    /// account token, and by `read()` or `write()` when the SDK cannot parse it.
    #[error("invalid authentication token format")]
    InvalidToken,

    /// 1Password rejected the service account token.
    ///
    /// The token was revoked, deleted, expired, or is otherwise not accepted.
    /// Retrying with the same token will not help.
    ///
    /// An unreachable or failing 1Password is never reported as this variant;
    /// see [`NetworkError`](Self::NetworkError) and
    /// [`ServiceUnavailable`](Self::ServiceUnavailable).
    #[error("authentication failed: {message}")]
    AuthenticationFailed {
        /// A message describing the authentication failure (never contains the token).
        message: String,
    },

    /// Failed to establish or maintain the SDK session.
    #[error("session error: {message}")]
    SessionError {
        /// A message describing the session error.
        message: String,
    },

    /// The secret reference format is invalid.
    ///
    /// Valid format: `op://vault/item/field` or `op://vault/item/section/field`
    #[error("invalid secret reference '{reference}': {reason}")]
    InvalidReference {
        /// The invalid reference string (safe to display, contains no secrets).
        reference: String,
        /// The reason the reference is invalid.
        reason: String,
    },

    /// The requested secret was not found in 1Password.
    ///
    /// No vault, item, section or field matches the reference. A vault the
    /// service account has no access to can be reported this way as well.
    #[error("secret not found: {reference}")]
    SecretNotFound {
        /// The reference that was not found.
        reference: String,
    },

    /// Access to the specified vault was denied.
    /// This typically means the service account lacks permission for this vault.
    #[error("access denied to vault: {vault}")]
    AccessDenied {
        /// The vault name that access was denied to.
        vault: String,
    },

    /// 1Password could not be reached.
    ///
    /// The request never completed: DNS failure, refused or reset connection,
    /// TLS failure, proxy failure, or timeout. This says nothing about the
    /// token.
    #[error("network error: {message}")]
    NetworkError {
        /// A message describing the network error.
        message: String,
    },

    /// 1Password answered with a server-side failure (HTTP 5xx).
    ///
    /// This says nothing about the token.
    #[error("1Password service unavailable: {message}")]
    ServiceUnavailable {
        /// A message describing the server-side failure.
        message: String,
    },

    /// 1Password throttled the request (HTTP 429).
    ///
    /// Service accounts have hourly and daily request limits. Back off for
    /// considerably longer than for a network error before trying again.
    #[error("rate limited by 1Password: {message}")]
    RateLimited {
        /// A message describing the rate limit.
        message: String,
    },

    /// An error occurred in the underlying 1Password SDK.
    #[error("SDK error: {message}")]
    SdkError {
        /// A message describing the SDK error.
        message: String,
    },

    /// Failed to load the native 1Password library.
    #[error("failed to load native library: {message}")]
    LibraryLoadError {
        /// A message describing the library loading error.
        message: String,
    },

    /// The item configuration passed to create or update is invalid.
    #[error("invalid item configuration: {reason}")]
    InvalidItemConfig {
        /// A description of the validation failure.
        reason: String,
    },

    /// The item to update was not found.
    #[error("item not found in vault '{vault_id}': {item_id}")]
    ItemNotFound {
        /// The vault that was searched.
        vault_id: String,
        /// The item ID that was not found.
        item_id: String,
    },

    /// JSON serialization or deserialization error.
    #[error("JSON error: {message}")]
    JsonError {
        /// A message describing the JSON error.
        message: String,
    },
}

impl Error {
    /// Check if this error is transient, so that the same call can succeed
    /// later without any change on the caller's side.
    ///
    /// True when 1Password could not be reached, answered with a server
    /// error, or throttled the request. Retry with backoff.
    ///
    /// Never true for an error that [`is_auth_error`](Self::is_auth_error).
    pub fn is_retriable(&self) -> bool {
        matches!(
            self,
            Error::NetworkError { .. }
                | Error::ServiceUnavailable { .. }
                | Error::RateLimited { .. }
                | Error::SessionError { .. }
        )
    }

    /// Check if this error indicates a problem with the credentials or their
    /// permissions.
    ///
    /// Retrying will not help: the token has to be provided, replaced, or
    /// granted access.
    ///
    /// Never true for an error that [`is_retriable`](Self::is_retriable).
    pub fn is_auth_error(&self) -> bool {
        matches!(
            self,
            Error::MissingAuthToken
                | Error::InvalidToken
                | Error::AuthenticationFailed { .. }
                | Error::AccessDenied { .. }
        )
    }
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Error::JsonError {
            message: err.to_string(),
        }
    }
}

impl From<libloading::Error> for Error {
    fn from(err: libloading::Error) -> Self {
        Error::LibraryLoadError {
            message: err.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Error>();
    }

    #[test]
    fn test_error_display_no_secrets() {
        let error = Error::AuthenticationFailed {
            message: "token expired".to_string(),
        };
        let display = error.to_string();
        assert!(!display.contains("ops_"));
    }

    // ==========================================================================
    // is_retriable() tests
    // ==========================================================================

    #[test]
    fn test_is_retriable_network_error() {
        let error = Error::NetworkError {
            message: "connection reset".to_string(),
        };
        assert!(error.is_retriable());
    }

    #[test]
    fn test_is_retriable_session_error() {
        let error = Error::SessionError {
            message: "session expired".to_string(),
        };
        assert!(error.is_retriable());
    }

    #[test]
    fn test_is_retriable_service_unavailable() {
        let error = Error::ServiceUnavailable {
            message: "internal server error".to_string(),
        };
        assert!(error.is_retriable());
    }

    #[test]
    fn test_is_retriable_rate_limited() {
        let error = Error::RateLimited {
            message: "rate limit exceeded".to_string(),
        };
        assert!(error.is_retriable());
    }

    #[test]
    fn test_is_retriable_non_retriable_errors() {
        // All these should NOT be retriable
        let non_retriable = vec![
            Error::MissingAuthToken,
            Error::InvalidToken,
            Error::AuthenticationFailed {
                message: "bad token".to_string(),
            },
            Error::InvalidReference {
                reference: "op://x".to_string(),
                reason: "too short".to_string(),
            },
            Error::SecretNotFound {
                reference: "op://vault/item/field".to_string(),
            },
            Error::AccessDenied {
                vault: "private".to_string(),
            },
            Error::InvalidItemConfig {
                reason: "missing title".to_string(),
            },
            Error::ItemNotFound {
                vault_id: "vault-1".to_string(),
                item_id: "item-1".to_string(),
            },
            Error::SdkError {
                message: "internal".to_string(),
            },
            Error::LibraryLoadError {
                message: "not found".to_string(),
            },
            Error::JsonError {
                message: "parse error".to_string(),
            },
        ];

        for error in non_retriable {
            assert!(!error.is_retriable(), "{error:?} should not be retriable");
        }
    }

    // ==========================================================================
    // is_auth_error() tests
    // ==========================================================================

    #[test]
    fn test_is_auth_error_missing_token() {
        assert!(Error::MissingAuthToken.is_auth_error());
    }

    #[test]
    fn test_is_auth_error_invalid_token() {
        assert!(Error::InvalidToken.is_auth_error());
    }

    #[test]
    fn test_is_auth_error_auth_failed() {
        let error = Error::AuthenticationFailed {
            message: "token expired".to_string(),
        };
        assert!(error.is_auth_error());
    }

    #[test]
    fn test_is_auth_error_access_denied() {
        let error = Error::AccessDenied {
            vault: "private-vault".to_string(),
        };
        assert!(error.is_auth_error());
    }

    #[test]
    fn test_is_auth_error_non_auth_errors() {
        // All these should NOT be auth errors
        let non_auth = vec![
            Error::SessionError {
                message: "session expired".to_string(),
            },
            Error::InvalidReference {
                reference: "op://x".to_string(),
                reason: "too short".to_string(),
            },
            Error::SecretNotFound {
                reference: "op://vault/item/field".to_string(),
            },
            Error::NetworkError {
                message: "timeout".to_string(),
            },
            Error::ServiceUnavailable {
                message: "internal server error".to_string(),
            },
            Error::RateLimited {
                message: "rate limit exceeded".to_string(),
            },
            Error::InvalidItemConfig {
                reason: "missing title".to_string(),
            },
            Error::ItemNotFound {
                vault_id: "vault-1".to_string(),
                item_id: "item-1".to_string(),
            },
            Error::SdkError {
                message: "internal".to_string(),
            },
            Error::LibraryLoadError {
                message: "not found".to_string(),
            },
            Error::JsonError {
                message: "parse error".to_string(),
            },
        ];

        for error in non_auth {
            assert!(!error.is_auth_error(), "{error:?} should not be auth error");
        }
    }

    #[test]
    fn test_no_error_is_both_auth_and_retriable() {
        let text = || "x".to_string();
        let all = vec![
            Error::MissingAuthToken,
            Error::InvalidToken,
            Error::AuthenticationFailed { message: text() },
            Error::SessionError { message: text() },
            Error::InvalidReference {
                reference: text(),
                reason: text(),
            },
            Error::SecretNotFound { reference: text() },
            Error::AccessDenied { vault: text() },
            Error::NetworkError { message: text() },
            Error::ServiceUnavailable { message: text() },
            Error::RateLimited { message: text() },
            Error::InvalidItemConfig { reason: text() },
            Error::ItemNotFound {
                vault_id: text(),
                item_id: text(),
            },
            Error::SdkError { message: text() },
            Error::LibraryLoadError { message: text() },
            Error::JsonError { message: text() },
        ];

        for error in all {
            assert!(
                !(error.is_auth_error() && error.is_retriable()),
                "{error:?} is both an auth error and retriable"
            );
        }
    }

    // ==========================================================================
    // From implementations tests
    // ==========================================================================

    #[test]
    fn test_from_serde_json_error() {
        // Create an actual serde_json error by trying to parse invalid JSON
        let json_err = serde_json::from_str::<String>("not valid json").unwrap_err();
        let error: Error = json_err.into();

        assert!(matches!(error, Error::JsonError { .. }));
        let display = error.to_string();
        assert!(display.contains("JSON error"));
    }

    #[test]
    fn test_from_libloading_error() {
        // Create a libloading error by trying to load a non-existent library
        let lib_err =
            unsafe { libloading::Library::new("/nonexistent/path/to/lib.so") }.unwrap_err();
        let error: Error = lib_err.into();

        assert!(matches!(error, Error::LibraryLoadError { .. }));
        let display = error.to_string();
        assert!(display.contains("native library"));
    }

    // ==========================================================================
    // Display message tests
    // ==========================================================================

    #[test]
    fn test_error_display_missing_auth_token() {
        let error = Error::MissingAuthToken;
        let display = error.to_string();
        assert!(display.contains("missing authentication token"));
        assert!(display.contains("OP_SERVICE_ACCOUNT_TOKEN"));
    }

    #[test]
    fn test_error_display_invalid_token() {
        let error = Error::InvalidToken;
        let display = error.to_string();
        assert!(display.contains("invalid authentication token format"));
    }

    #[test]
    fn test_error_display_authentication_failed() {
        let error = Error::AuthenticationFailed {
            message: "token expired".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("authentication failed"));
        assert!(display.contains("token expired"));
    }

    #[test]
    fn test_error_display_session_error() {
        let error = Error::SessionError {
            message: "connection lost".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("session error"));
        assert!(display.contains("connection lost"));
    }

    #[test]
    fn test_error_display_invalid_reference() {
        let error = Error::InvalidReference {
            reference: "op://vault".to_string(),
            reason: "missing item and field".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("invalid secret reference"));
        assert!(display.contains("op://vault"));
        assert!(display.contains("missing item and field"));
    }

    #[test]
    fn test_error_display_secret_not_found() {
        let error = Error::SecretNotFound {
            reference: "op://vault/item/field".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("secret not found"));
        assert!(display.contains("op://vault/item/field"));
    }

    #[test]
    fn test_error_display_access_denied() {
        let error = Error::AccessDenied {
            vault: "private-vault".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("access denied"));
        assert!(display.contains("private-vault"));
    }

    #[test]
    fn test_error_display_network_error() {
        let error = Error::NetworkError {
            message: "connection timed out".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("network error"));
        assert!(display.contains("connection timed out"));
    }

    #[test]
    fn test_error_display_service_unavailable() {
        let error = Error::ServiceUnavailable {
            message: "internal server error".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("service unavailable"));
        assert!(display.contains("internal server error"));
    }

    #[test]
    fn test_error_display_rate_limited() {
        let error = Error::RateLimited {
            message: "rate limit exceeded".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("rate limited"));
        assert!(display.contains("rate limit exceeded"));
    }

    #[test]
    fn test_error_display_sdk_error() {
        let error = Error::SdkError {
            message: "internal SDK failure".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("SDK error"));
        assert!(display.contains("internal SDK failure"));
    }

    #[test]
    fn test_error_display_library_load_error() {
        let error = Error::LibraryLoadError {
            message: "library not found".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("native library"));
        assert!(display.contains("library not found"));
    }

    #[test]
    fn test_error_display_json_error() {
        let error = Error::JsonError {
            message: "unexpected token".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("JSON error"));
        assert!(display.contains("unexpected token"));
    }

    #[test]
    fn test_error_display_invalid_item_config() {
        let error = Error::InvalidItemConfig {
            reason: "title must not be empty".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("invalid item configuration"));
        assert!(display.contains("title must not be empty"));
    }

    #[test]
    fn test_error_display_item_not_found() {
        let error = Error::ItemNotFound {
            vault_id: "vault-abc".to_string(),
            item_id: "item-xyz".to_string(),
        };
        let display = error.to_string();
        assert!(display.contains("item not found"));
        assert!(display.contains("vault-abc"));
        assert!(display.contains("item-xyz"));
    }

    // ==========================================================================
    // Debug trait test
    // ==========================================================================

    #[test]
    fn test_error_debug_impl() {
        let error = Error::SdkError {
            message: "test".to_string(),
        };
        let debug_str = format!("{error:?}");
        assert!(debug_str.contains("SdkError"));
    }
}

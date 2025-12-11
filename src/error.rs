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
#[derive(Error, Debug)]
pub enum Error {
    /// The `OP_SERVICE_ACCOUNT_TOKEN` environment variable is not set
    /// and no explicit token was provided via `from_token()`.
    #[error("missing authentication token: set OP_SERVICE_ACCOUNT_TOKEN or use from_token()")]
    MissingAuthToken,

    /// The provided token has an invalid format.
    #[error("invalid authentication token format")]
    InvalidToken,

    /// Authentication with 1Password failed.
    /// This typically means the token is expired or revoked.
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

    /// A network error occurred while communicating with 1Password.
    #[error("network error: {message}")]
    NetworkError {
        /// A message describing the network error.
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

    /// JSON serialization or deserialization error.
    #[error("JSON error: {message}")]
    JsonError {
        /// A message describing the JSON error.
        message: String,
    },
}

impl Error {
    /// Check if this error is retriable (e.g., transient network issues).
    pub fn is_retriable(&self) -> bool {
        matches!(
            self,
            Error::NetworkError { .. } | Error::SessionError { .. }
        )
    }

    /// Check if this error indicates an authentication problem.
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
}

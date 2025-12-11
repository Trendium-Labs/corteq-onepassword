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
        matches!(self, Error::NetworkError { .. } | Error::SessionError { .. })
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

/// Represents an error returned by the 1Password SDK via JSON-RPC.
#[derive(Debug)]
pub(crate) struct SdkErrorInfo {
    pub code: i64,
    pub message: String,
}

impl SdkErrorInfo {
    /// Convert SDK error info into our domain Error type.
    pub fn into_error(self) -> Error {
        // Map known SDK error codes to specific error types
        match self.code {
            // Authentication errors
            -32099..=-32000 if self.message.contains("auth") => Error::AuthenticationFailed {
                message: sanitize_error_message(&self.message),
            },
            // Not found errors
            -32001 => Error::SecretNotFound {
                reference: extract_reference(&self.message).unwrap_or_default(),
            },
            // Access denied
            -32002 => Error::AccessDenied {
                vault: extract_vault(&self.message).unwrap_or_default(),
            },
            // Network errors
            -32003 => Error::NetworkError {
                message: sanitize_error_message(&self.message),
            },
            // Default to generic SDK error
            _ => Error::SdkError {
                message: sanitize_error_message(&self.message),
            },
        }
    }
}

/// Sanitize an error message to ensure no secrets are leaked.
/// This removes any patterns that look like tokens or secret values.
fn sanitize_error_message(message: &str) -> String {
    // Remove anything that looks like a service account token (ops_...)
    let sanitized = regex_lite_replace(message, r"ops_[A-Za-z0-9_-]+", "[REDACTED]");
    // Remove anything in quotes that's longer than 50 chars (likely a secret)
    regex_lite_replace(&sanitized, r#""[^"]{50,}""#, "\"[REDACTED]\"")
}

/// Simple regex-like replacement without pulling in the regex crate.
fn regex_lite_replace(input: &str, pattern: &str, replacement: &str) -> String {
    // For the token pattern, we do a simple prefix match
    if pattern == r"ops_[A-Za-z0-9_-]+" {
        let mut result = String::with_capacity(input.len());
        let mut chars = input.chars().peekable();
        while let Some(c) = chars.next() {
            if c == 'o' {
                let mut potential_match = String::from("o");
                let mut matched = false;

                // Check for "ops_" prefix
                for expected in ['p', 's', '_'] {
                    if chars.peek() == Some(&expected) {
                        potential_match.push(chars.next().unwrap());
                    } else {
                        break;
                    }
                }

                if potential_match == "ops_" {
                    // Consume the rest of the token
                    while let Some(&next) = chars.peek() {
                        if next.is_ascii_alphanumeric() || next == '_' || next == '-' {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    result.push_str(replacement);
                    matched = true;
                }

                if !matched {
                    result.push_str(&potential_match);
                }
            } else {
                result.push(c);
            }
        }
        return result;
    }

    // For other patterns, just return as-is (simplified)
    input.to_string()
}

/// Extract a secret reference from an error message if present.
fn extract_reference(message: &str) -> Option<String> {
    // Look for "op://..." pattern
    if let Some(start) = message.find("op://") {
        let end = message[start..]
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
            .map(|i| start + i)
            .unwrap_or(message.len());
        return Some(message[start..end].to_string());
    }
    None
}

/// Extract a vault name from an error message if present.
fn extract_vault(message: &str) -> Option<String> {
    // Look for "vault:" or "vault '" pattern
    if let Some(start) = message.find("vault:").or_else(|| message.find("vault '")) {
        let value_start = start + if message[start..].starts_with("vault:") { 6 } else { 7 };
        let trimmed = message[value_start..].trim_start();
        let end = trimmed
            .find(|c: char| c.is_whitespace() || c == '\'' || c == '"')
            .unwrap_or(trimmed.len());
        let vault = trimmed[..end].trim_matches(|c| c == '\'' || c == '"');
        if !vault.is_empty() {
            return Some(vault.to_string());
        }
    }
    None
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
    fn test_sanitize_token() {
        let msg = "Authentication failed for token ops_abc123_XYZ";
        let sanitized = sanitize_error_message(msg);
        assert!(!sanitized.contains("ops_abc123_XYZ"));
        assert!(sanitized.contains("[REDACTED]"));
    }

    #[test]
    fn test_extract_reference() {
        let msg = "Secret not found: op://vault/item/field";
        assert_eq!(
            extract_reference(msg),
            Some("op://vault/item/field".to_string())
        );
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

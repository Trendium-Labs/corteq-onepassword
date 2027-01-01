//! Decoding and classification of failures reported by the 1Password SDK core.
//!
//! The SDK reports a failed call through `RustCallStatus`:
//!
//! - `CALL_ERROR`: `error_buf` holds a UniFFI-serialized error enum, which is a
//!   big-endian `i32` variant index followed by a string (big-endian `i32`
//!   length, then UTF-8 bytes). The string is usually JSON of the form
//!   `{"name": "...", "message": "..."}` and plain text otherwise.
//! - `CALL_PANIC`: `error_buf` holds the panic message as raw UTF-8.
//!
//! The `name` is not enough to tell failures apart. While signing in, the SDK
//! reports a rejected token, an HTTP 503 and a connection that never opened all
//! under the name `Auth`, and only the message differs. Classification
//! therefore looks at the message for the SDK's transport-level wording before
//! it falls back to the name, so that an outage is never reported as an
//! authentication failure and a rejected token is never reported as an outage.
//!
//! The wording matched here was captured from the bundled SDK library. It has
//! to be reviewed whenever that library is updated; the tests in this module
//! and in `bindings.rs` pin it.

use crate::error::Error;
use crate::ffi::uniffi_types::CALL_PANIC;
use crate::secret::SecretReference;
use serde::Deserialize;

/// Name the SDK gives to failures of the sign-in flow, whatever their cause.
const NAME_AUTH: &str = "Auth";
/// Name the SDK gives to a service account token it cannot parse.
const NAME_TOKEN_PARSING: &str = "ServiceAccountTokenParsing";
/// Name the SDK gives to rejected client configuration.
const NAME_INVALID_CONFIGURATION: &str = "InvalidConfiguration";
/// Name the SDK gives to a secret reference it cannot parse.
const NAME_PARSING_REFERENCE: &str = "ParsingSecretReference";
/// Name the SDK gives to rate limiting on API calls.
const NAME_RATE_LIMIT: &str = "RateLimitExceeded";

/// The request to 1Password never completed (DNS, TLS, connect, timeout).
const TRANSPORT_MARKERS: &[&str] = &[
    "error sending request",
    "request library compatibility issue",
    "request timeout",
];
/// 1Password throttled the request (HTTP 429).
const RATE_LIMIT_MARKERS: &[&str] = &["rate limit exceeded"];
/// 1Password answered with a server-side failure (HTTP 500).
const SERVER_ERROR_MARKERS: &[&str] = &["internal server error"];
/// Prefix of the SDK's message for HTTP statuses it has no wording for.
const UNEXPECTED_STATUS_MARKER: &str = "unexpected status code in response: ";
/// 1Password rejected the credentials (HTTP 401).
const CREDENTIAL_MARKERS: &[&str] = &[
    "you are not authenticated",
    "bad service account token",
    "failed to authenticate",
];
/// 1Password refused the request for lack of permission (HTTP 403).
const PERMISSION_MARKERS: &[&str] = &[
    "you don't have the right permissions",
    "you do not have the right permissions",
    "not sufficient permissions",
];
/// The reference is well-formed but nothing matches it.
const NOT_FOUND_MARKERS: &[&str] = &[
    "no vault matched the secret reference",
    "no item matched the secret reference",
    "no section matched the secret reference",
    "field cannot be found within the item",
    "file couldn't be found",
];
/// The SDK could not parse the reference.
const UNPARSABLE_REFERENCE_MARKERS: &[&str] = &["secret reference could not be parsed"];

/// The item could not be found during an update.
const ITEM_NOT_FOUND_MARKERS: &[&str] = &[
    "item not found",
    "no item matched",
    "item does not exist",
    "could not find item",
];

/// What the crate asked the SDK to do when the failure was reported.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Operation<'a> {
    /// Signing in with the service account token (`init_client`).
    Connect,
    /// Resolving a secret reference.
    Resolve {
        /// The reference being resolved.
        reference: &'a str,
    },
    /// Creating a new item in a vault.
    CreateItem {
        /// The vault the item was being created in.
        vault_id: &'a str,
    },
    /// Updating an existing item.
    UpdateItem {
        /// The vault the item is in.
        vault_id: &'a str,
        /// The item being updated.
        item_id: &'a str,
    },
}

/// Where a failure came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// The SDK returned an error.
    Reported,
    /// The SDK panicked.
    Panic,
    /// The FFI layer of this crate saw something it cannot interpret.
    Ffi,
}

/// A failed SDK call, decoded from the FFI error buffer.
///
/// This is the raw material for an [`Error`]; call
/// [`into_error`](Self::into_error) with the operation that failed to classify it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SdkFailure {
    origin: Origin,
    /// The `name` of the SDK's typed error, when it sent one.
    name: Option<String>,
    /// The SDK's description of the failure.
    message: String,
}

/// JSON shape of the SDK's typed errors.
#[derive(Deserialize)]
struct TypedError {
    name: Option<String>,
    message: Option<String>,
}

impl SdkFailure {
    /// Decode the error buffer of a failed call.
    ///
    /// `code` is the `RustCallStatus` code of the call and must not be
    /// `CALL_SUCCESS`. `error_buf` is the content of its error buffer, which
    /// may be empty.
    pub fn decode(code: i8, error_buf: &[u8]) -> Self {
        if code == CALL_PANIC {
            let text = printable(&String::from_utf8_lossy(error_buf));
            return Self {
                origin: Origin::Panic,
                name: None,
                message: if text.is_empty() {
                    "SDK panicked".to_string()
                } else {
                    format!("SDK panicked: {text}")
                },
            };
        }

        if error_buf.is_empty() {
            return Self {
                origin: Origin::Reported,
                name: None,
                message: format!("SDK error with no details (call status {code})"),
            };
        }

        let Some(text) = read_error_string(error_buf) else {
            // Not the layout this crate knows. Keep whatever is readable so the
            // failure can still be diagnosed, and let it fall through to
            // `Error::SdkError`.
            return Self {
                origin: Origin::Ffi,
                name: None,
                message: printable(&String::from_utf8_lossy(error_buf)),
            };
        };

        match serde_json::from_str::<TypedError>(text) {
            Ok(TypedError { name, message }) if name.is_some() || message.is_some() => Self {
                origin: Origin::Reported,
                name,
                message: message.unwrap_or_else(|| text.to_string()),
            },
            _ => Self {
                origin: Origin::Reported,
                name: None,
                message: text.to_string(),
            },
        }
    }

    /// A failure detected by this crate's FFI layer, not reported by the SDK.
    pub fn ffi(message: impl Into<String>) -> Self {
        Self {
            origin: Origin::Ffi,
            name: None,
            message: message.into(),
        }
    }

    /// Classify the failure into the crate's public error type.
    pub fn into_error(self, operation: Operation<'_>) -> Error {
        let Self {
            origin,
            name,
            message,
        } = self;

        if origin != Origin::Reported {
            return Error::SdkError { message };
        }

        let name = name.as_deref().unwrap_or_default();
        let text = message.to_ascii_lowercase();
        let mentions = |markers: &[&str]| markers.iter().any(|marker| text.contains(marker));

        // The token never reached 1Password: the SDK could not parse it.
        if name == NAME_TOKEN_PARSING
            || (name == NAME_INVALID_CONFIGURATION && text.contains("service account token"))
        {
            return Error::InvalidToken;
        }

        // Outcomes specific to the reference. These come first because they
        // are the only messages that may quote caller-supplied text.
        if let Operation::Resolve { reference } = operation {
            if name == NAME_PARSING_REFERENCE || mentions(UNPARSABLE_REFERENCE_MARKERS) {
                return Error::InvalidReference {
                    reference: reference.to_string(),
                    reason: message,
                };
            }
            if mentions(NOT_FOUND_MARKERS) {
                return Error::SecretNotFound {
                    reference: reference.to_string(),
                };
            }
        }

        // Outcomes specific to item operations.
        if let Operation::UpdateItem { vault_id, item_id } = operation {
            if mentions(ITEM_NOT_FOUND_MARKERS) || mentions(NOT_FOUND_MARKERS) {
                return Error::ItemNotFound {
                    vault_id: vault_id.to_string(),
                    item_id: item_id.to_string(),
                };
            }
        }

        // Transient conditions, checked before anything credential-related:
        // the SDK files an unreachable or failing server under `Auth` as well.
        if name == NAME_RATE_LIMIT || mentions(RATE_LIMIT_MARKERS) {
            return Error::RateLimited { message };
        }
        if mentions(TRANSPORT_MARKERS) {
            return Error::NetworkError { message };
        }
        if mentions(SERVER_ERROR_MARKERS) || unexpected_status(&text).is_some_and(|s| s >= 500) {
            return Error::ServiceUnavailable { message };
        }

        // 1Password answered and refused the credentials.
        if mentions(CREDENTIAL_MARKERS) {
            return Error::AuthenticationFailed { message };
        }
        if mentions(PERMISSION_MARKERS) {
            return match operation {
                // Signing in was refused, so the token is not usable.
                Operation::Connect => Error::AuthenticationFailed { message },
                Operation::Resolve { reference } => Error::AccessDenied {
                    vault: vault_of(reference),
                },
                Operation::CreateItem { vault_id } | Operation::UpdateItem { vault_id, .. } => {
                    Error::AccessDenied {
                        vault: vault_id.to_string(),
                    }
                }
            };
        }

        // Anything else the SDK files under `Auth` is a sign-in that did not
        // go through for a reason other than the transient ones above.
        if name == NAME_AUTH {
            return Error::AuthenticationFailed { message };
        }

        Error::SdkError { message }
    }
}

/// Read the string of a UniFFI-serialized error enum.
///
/// Layout: `i32` variant index, `i32` string length, UTF-8 bytes (integers
/// are big-endian). Returns `None` if the buffer does not have that layout.
fn read_error_string(buf: &[u8]) -> Option<&str> {
    let len_bytes: [u8; 4] = buf.get(4..8)?.try_into().ok()?;
    let len = usize::try_from(i32::from_be_bytes(len_bytes)).ok()?;
    let text = buf.get(8..8usize.checked_add(len)?)?;
    std::str::from_utf8(text).ok()
}

/// Drop control characters so undecodable buffers cannot corrupt logs.
fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

/// The HTTP status in the SDK's "unexpected status code" message, if any.
fn unexpected_status(text: &str) -> Option<u16> {
    let (_, rest) = text.split_once(UNEXPECTED_STATUS_MARKER)?;
    rest.get(..3)?.parse().ok()
}

/// The vault a reference points into.
fn vault_of(reference: &str) -> String {
    SecretReference::parse(reference)
        .map(|parsed| parsed.vault().to_string())
        .unwrap_or_else(|_| reference.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::uniffi_types::CALL_ERROR;

    const REFERENCE: &str = "op://prod/database/password";
    const RESOLVE: Operation<'static> = Operation::Resolve {
        reference: REFERENCE,
    };

    /// Serialize a message the way the SDK does for `CALL_ERROR`.
    fn error_buf(message: &str) -> Vec<u8> {
        let mut buf = 1i32.to_be_bytes().to_vec();
        buf.extend_from_slice(&(message.len() as i32).to_be_bytes());
        buf.extend_from_slice(message.as_bytes());
        buf
    }

    fn typed(name: &str, message: &str) -> SdkFailure {
        let json = serde_json::json!({ "name": name, "message": message }).to_string();
        SdkFailure::decode(CALL_ERROR, &error_buf(&json))
    }

    // The messages in these constants are verbatim output of the bundled SDK
    // library. The `AUTH_<status>` ones were captured by answering the SDK's
    // sign-in request with that HTTP status.
    const AUTH_401: &str = "authentication error: you are not authenticated";
    const AUTH_403: &str =
        "authentication error: you don't have the right permissions to access this resource";
    const AUTH_404: &str = "authentication error: resource not found";
    const AUTH_400: &str = "authentication error: bad request";
    const AUTH_408: &str = "authentication error: request timeout";
    const AUTH_429: &str = "authentication error: rate limit exceeded";
    const AUTH_500: &str = "authentication error: internal server error";
    const AUTH_503: &str =
        "authentication error: unexpected status code in response: 503 Service Unavailable";
    /// Connection refused, connection reset, DNS failure and a server that
    /// never answers (after the SDK's own 30 second timeout) all read the same.
    const AUTH_UNREACHABLE: &str = "authentication error: request library compatibility issue, \
        check that the your environment uses compatible versions: reqwest library: \
        error sending request for url (<redacted URL>)";
    const TOKEN_UNPARSABLE: &str = "invalid service account token, please make sure you provide \
        a valid service account token as parameter:  service account deserialization failed, \
        please create another token";
    const TOKEN_BAD_FORMAT: &str = "invalid user input: encountered the following errors: \
        service account token had invalid format";
    const INTERNAL: &str = "an internal error occurred, please contact 1Password at \
        support@1password.com or https://developer.1password.com/joinslack: invalid client id";

    // ==========================================================================
    // Decoding
    // ==========================================================================

    #[test]
    fn test_decode_typed_error() {
        let failure = typed("Auth", AUTH_401);
        assert_eq!(failure.origin, Origin::Reported);
        assert_eq!(failure.name.as_deref(), Some("Auth"));
        assert_eq!(failure.message, AUTH_401);
    }

    #[test]
    fn test_decode_plain_text_error() {
        // What the SDK returns when it cannot parse the request itself
        let failure = SdkFailure::decode(CALL_ERROR, &error_buf("expected ident at line 1"));
        assert_eq!(failure.origin, Origin::Reported);
        assert_eq!(failure.name, None);
        assert_eq!(failure.message, "expected ident at line 1");
    }

    #[test]
    fn test_decode_json_without_error_fields_is_plain_text() {
        let failure = SdkFailure::decode(CALL_ERROR, &error_buf(r#"{"other":1}"#));
        assert_eq!(failure.name, None);
        assert_eq!(failure.message, r#"{"other":1}"#);
    }

    #[test]
    fn test_decode_typed_error_without_message_keeps_text() {
        let failure = SdkFailure::decode(CALL_ERROR, &error_buf(r#"{"name":"Auth"}"#));
        assert_eq!(failure.name.as_deref(), Some("Auth"));
        assert_eq!(failure.message, r#"{"name":"Auth"}"#);
    }

    #[test]
    fn test_decode_empty_error_buf() {
        let failure = SdkFailure::decode(CALL_ERROR, &[]);
        assert_eq!(failure.origin, Origin::Reported);
        assert!(failure.message.contains("no details"));
    }

    #[test]
    fn test_decode_panic_message_is_raw_utf8() {
        let failure = SdkFailure::decode(CALL_PANIC, b"index out of bounds");
        assert_eq!(failure.origin, Origin::Panic);
        assert_eq!(failure.message, "SDK panicked: index out of bounds");

        let failure = SdkFailure::decode(CALL_PANIC, &[]);
        assert_eq!(failure.message, "SDK panicked");
    }

    #[test]
    fn test_decode_malformed_buffers_do_not_panic() {
        let truncated_header = [0u8, 0, 0, 1, 0, 0];
        let length_past_end = [0u8, 0, 0, 1, 0, 0, 0, 200, b'a', b'b'];
        let negative_length = [0u8, 0, 0, 1, 0xff, 0xff, 0xff, 0xff, b'a'];
        let invalid_utf8 = [0u8, 0, 0, 1, 0, 0, 0, 2, 0xc3, 0x28];

        for buf in [
            &truncated_header[..],
            &length_past_end[..],
            &negative_length[..],
            &invalid_utf8[..],
        ] {
            let failure = SdkFailure::decode(CALL_ERROR, buf);
            assert_eq!(failure.origin, Origin::Ffi, "{buf:?}");
            assert!(
                !failure.message.chars().any(char::is_control),
                "control characters leaked from {buf:?}"
            );
            assert!(matches!(
                failure.into_error(Operation::Connect),
                Error::SdkError { .. }
            ));
        }
    }

    // ==========================================================================
    // Classification: signing in
    // ==========================================================================

    #[test]
    fn test_rejected_token_is_an_authentication_failure() {
        for message in [AUTH_401, AUTH_403, AUTH_404, AUTH_400] {
            let error = typed("Auth", message).into_error(Operation::Connect);
            assert!(
                matches!(error, Error::AuthenticationFailed { .. }),
                "{message} classified as {error:?}"
            );
            assert!(error.is_auth_error(), "{message}");
            assert!(!error.is_retriable(), "{message}");
        }
    }

    #[test]
    fn test_outage_during_sign_in_is_not_an_authentication_failure() {
        // The SDK names every one of these `Auth`.
        for message in [AUTH_UNREACHABLE, AUTH_408, AUTH_500, AUTH_503, AUTH_429] {
            let error = typed("Auth", message).into_error(Operation::Connect);
            assert!(!error.is_auth_error(), "{message} classified as {error:?}");
            assert!(error.is_retriable(), "{message} classified as {error:?}");
        }
    }

    #[test]
    fn test_unreachable_server_is_a_network_error() {
        for message in [AUTH_UNREACHABLE, AUTH_408] {
            let error = typed("Auth", message).into_error(Operation::Connect);
            assert!(
                matches!(error, Error::NetworkError { .. }),
                "{message} classified as {error:?}"
            );
        }
    }

    #[test]
    fn test_server_failure_is_service_unavailable() {
        for message in [AUTH_500, AUTH_503] {
            let error = typed("Auth", message).into_error(Operation::Connect);
            assert!(
                matches!(error, Error::ServiceUnavailable { .. }),
                "{message} classified as {error:?}"
            );
        }
    }

    #[test]
    fn test_unexpected_client_error_status_is_not_an_outage() {
        let message =
            "authentication error: unexpected status code in response: 402 Payment Required";
        let error = typed("Auth", message).into_error(Operation::Connect);
        assert!(matches!(error, Error::AuthenticationFailed { .. }));
        assert!(!error.is_retriable());
    }

    #[test]
    fn test_rate_limit_by_message_and_by_name() {
        let by_message = typed("Auth", AUTH_429).into_error(Operation::Connect);
        assert!(matches!(by_message, Error::RateLimited { .. }));

        let by_name = typed("RateLimitExceeded", "too many requests").into_error(RESOLVE);
        assert!(matches!(by_name, Error::RateLimited { .. }));
    }

    #[test]
    fn test_unparsable_token_is_invalid_token() {
        let error =
            typed("ServiceAccountTokenParsing", TOKEN_UNPARSABLE).into_error(Operation::Connect);
        assert!(matches!(error, Error::InvalidToken));

        let error = typed("InvalidConfiguration", TOKEN_BAD_FORMAT).into_error(Operation::Connect);
        assert!(matches!(error, Error::InvalidToken));
    }

    #[test]
    fn test_other_invalid_configuration_is_an_sdk_error() {
        let error = typed(
            "InvalidConfiguration",
            "invalid user input: bad integration name",
        )
        .into_error(Operation::Connect);
        assert!(matches!(error, Error::SdkError { .. }));
    }

    #[test]
    fn test_unrecognized_auth_failure_defaults_to_authentication_failed() {
        let error =
            typed("Auth", "authentication error: something new").into_error(Operation::Connect);
        assert!(matches!(error, Error::AuthenticationFailed { .. }));
    }

    // ==========================================================================
    // Classification: resolving
    //
    // Resolving cannot be reached without a real account, so the messages in
    // this section were not captured from a live call. They are the SDK's
    // "error resolving secret reference: " prefix followed by the wording
    // found in the bundled library.
    // ==========================================================================

    #[test]
    fn test_revoked_token_while_resolving_is_an_authentication_failure() {
        for (name, message) in [
            ("Auth", AUTH_401),
            (
                "ResolvingSecretReference",
                "error resolving secret reference: you are not authenticated",
            ),
            (
                "Auth",
                "authentication error: bad service account token, please rotate it: expired",
            ),
        ] {
            let error = typed(name, message).into_error(RESOLVE);
            assert!(
                matches!(error, Error::AuthenticationFailed { .. }),
                "{message} classified as {error:?}"
            );
            assert!(error.is_auth_error());
            assert!(!error.is_retriable());
        }
    }

    #[test]
    fn test_outage_while_resolving_is_retriable() {
        for message in [
            "error resolving secret reference: request library compatibility issue, check that \
             the your environment uses compatible versions: reqwest library: error sending \
             request for url (<redacted URL>)",
            "error resolving secret reference: request timeout",
            "error resolving secret reference: internal server error",
            "error resolving secret reference: unexpected status code in response: 502 Bad Gateway",
        ] {
            let error = typed("ResolvingSecretReference", message).into_error(RESOLVE);
            assert!(error.is_retriable(), "{message} classified as {error:?}");
            assert!(!error.is_auth_error(), "{message} classified as {error:?}");
        }
    }

    #[test]
    fn test_missing_vault_item_or_field_is_secret_not_found() {
        for message in [
            "error resolving secret reference: no vault matched the secret reference query",
            "error resolving secret reference: no item matched the secret reference query",
            "error resolving secret reference: no section matched the secret reference",
            "error resolving secret reference: the specified field cannot be found within the item",
        ] {
            let error = typed("ResolvingSecretReference", message).into_error(RESOLVE);
            assert!(
                matches!(&error, Error::SecretNotFound { reference } if reference == REFERENCE),
                "{message} classified as {error:?}"
            );
        }
    }

    #[test]
    fn test_permission_denied_while_resolving_names_the_vault() {
        let error = typed(
            "ResolvingSecretReference",
            "error resolving secret reference: you don't have the right permissions to access \
             this resource",
        )
        .into_error(RESOLVE);
        assert!(matches!(&error, Error::AccessDenied { vault } if vault == "prod"));
        assert!(error.is_auth_error());
    }

    #[test]
    fn test_reference_rejected_by_sdk_is_invalid_reference() {
        let message =
            "error resolving secret reference: the secret reference could not be parsed: \
                       request timeout is not a valid field";
        let error = typed("ResolvingSecretReference", message).into_error(RESOLVE);
        // Made-up detail: if the SDK quotes the reference, wording in it must
        // not be read as a transport failure
        assert!(
            matches!(&error, Error::InvalidReference { reference, reason }
                if reference == REFERENCE && reason == message),
            "classified as {error:?}"
        );

        let error = typed("ParsingSecretReference", "bad reference").into_error(RESOLVE);
        assert!(matches!(error, Error::InvalidReference { .. }));
    }

    #[test]
    fn test_ambiguous_reference_keeps_the_sdk_message() {
        let message =
            "error resolving secret reference: more than one item matched the secret reference query";
        let error = typed("ResolvingSecretReference", message).into_error(RESOLVE);
        assert!(matches!(&error, Error::SdkError { message: m } if m == message));
    }

    // ==========================================================================
    // Classification: everything else
    // ==========================================================================

    #[test]
    fn test_internal_error_is_an_sdk_error() {
        let error = typed("Internal", INTERNAL).into_error(RESOLVE);
        assert!(matches!(&error, Error::SdkError { message } if message == INTERNAL));
    }

    #[test]
    fn test_panic_is_an_sdk_error_whatever_it_says() {
        // A panic message must never be matched against the wording above
        let error = SdkFailure::decode(CALL_PANIC, b"you are not authenticated")
            .into_error(Operation::Connect);
        assert!(matches!(error, Error::SdkError { .. }));
    }

    // ==========================================================================
    // Classification: item operations
    // ==========================================================================

    const CREATE_ITEM: Operation<'static> = Operation::CreateItem {
        vault_id: "vault-123",
    };
    const UPDATE_ITEM: Operation<'static> = Operation::UpdateItem {
        vault_id: "vault-123",
        item_id: "item-456",
    };

    #[test]
    fn test_item_not_found_during_update() {
        for message in [
            "error updating item: item not found",
            "error updating item: no item matched the query",
            "error updating item: item does not exist",
            "error updating item: could not find item",
        ] {
            let error = typed("ItemOperation", message).into_error(UPDATE_ITEM);
            assert!(
                matches!(&error, Error::ItemNotFound { vault_id, item_id }
                    if vault_id == "vault-123" && item_id == "item-456"),
                "{message} classified as {error:?}"
            );
        }
    }

    #[test]
    fn test_item_not_found_uses_not_found_markers_too() {
        // NOT_FOUND_MARKERS (from secret resolution) should also trigger ItemNotFound
        // during UpdateItem
        let message = "error updating item: no item matched the secret reference query";
        let error = typed("ItemOperation", message).into_error(UPDATE_ITEM);
        assert!(
            matches!(&error, Error::ItemNotFound { .. }),
            "{message} classified as {error:?}"
        );
    }

    #[test]
    fn test_item_not_found_does_not_trigger_during_create() {
        // CreateItem should not produce ItemNotFound — it's creating, not looking up
        let message = "error: item not found";
        let error = typed("ItemOperation", message).into_error(CREATE_ITEM);
        assert!(
            !matches!(error, Error::ItemNotFound { .. }),
            "CreateItem should not produce ItemNotFound"
        );
    }

    #[test]
    fn test_permission_denied_during_create_item() {
        let error = typed(
            "ItemOperation",
            "error creating item: you don't have the right permissions to access this resource",
        )
        .into_error(CREATE_ITEM);
        assert!(
            matches!(&error, Error::AccessDenied { vault } if vault == "vault-123"),
            "classified as {error:?}"
        );
        assert!(error.is_auth_error());
    }

    #[test]
    fn test_permission_denied_during_update_item() {
        let error = typed(
            "ItemOperation",
            "error updating item: you don't have the right permissions to access this resource",
        )
        .into_error(UPDATE_ITEM);
        assert!(
            matches!(&error, Error::AccessDenied { vault } if vault == "vault-123"),
            "classified as {error:?}"
        );
        assert!(error.is_auth_error());
    }

    #[test]
    fn test_transient_errors_during_item_operations() {
        for op in [CREATE_ITEM, UPDATE_ITEM] {
            let error = typed("Auth", AUTH_UNREACHABLE).into_error(op);
            assert!(
                matches!(error, Error::NetworkError { .. }),
                "classified as {error:?}"
            );
            assert!(error.is_retriable());

            let error = typed("Auth", AUTH_500).into_error(op);
            assert!(
                matches!(error, Error::ServiceUnavailable { .. }),
                "classified as {error:?}"
            );
            assert!(error.is_retriable());

            let error = typed("Auth", AUTH_429).into_error(op);
            assert!(
                matches!(error, Error::RateLimited { .. }),
                "classified as {error:?}"
            );
            assert!(error.is_retriable());
        }
    }

    #[test]
    fn test_auth_errors_during_item_operations() {
        for op in [CREATE_ITEM, UPDATE_ITEM] {
            let error = typed("Auth", AUTH_401).into_error(op);
            assert!(
                matches!(error, Error::AuthenticationFailed { .. }),
                "classified as {error:?}"
            );
            assert!(error.is_auth_error());
        }
    }

    // ==========================================================================
    // Classification: everything else
    // ==========================================================================

    #[test]
    fn test_ffi_failure_is_an_sdk_error() {
        let error = SdkFailure::ffi("empty response from SDK").into_error(RESOLVE);
        assert!(
            matches!(&error, Error::SdkError { message } if message == "empty response from SDK")
        );
    }

    #[test]
    fn test_unexpected_status_parsing() {
        assert_eq!(
            unexpected_status("unexpected status code in response: 503 service unavailable"),
            Some(503)
        );
        assert_eq!(
            unexpected_status("unexpected status code in response: "),
            None
        );
        assert_eq!(
            unexpected_status("unexpected status code in response: abc"),
            None
        );
        assert_eq!(unexpected_status("internal server error"), None);
    }
}

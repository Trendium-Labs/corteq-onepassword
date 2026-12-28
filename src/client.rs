//! 1Password client implementation.
//!
//! This module provides the main `OnePassword` client and its builder.

use crate::error::{Error, Result};
use crate::ffi::{load_library, SdkClient};
use crate::secret::{SecretMap, SecretReference};
use base64::Engine;
use secrecy::SecretString;
use std::sync::Arc;
use tokio::sync::Mutex;

/// Prefix for 1Password service account tokens.
const TOKEN_PREFIX: &str = "ops_";

/// Run a blocking SDK call on a thread where blocking is allowed, and wait
/// for its result without blocking the calling task.
///
/// SDK calls do network I/O synchronously and can take up to 30 seconds when
/// 1Password does not answer. Run on an async executor thread, they would
/// stall every other task scheduled on it for that long.
///
/// On a Tokio runtime the call runs on the runtime's blocking pool. Without
/// one (another executor), it runs on a thread of its own.
///
/// Dropping the returned future does not interrupt the call: it runs to
/// completion on its thread and the result is discarded.
async fn run_blocking<T, F>(call: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => match runtime.spawn_blocking(call).await {
            Ok(result) => result,
            Err(e) => match e.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(_) => Err(Error::SdkError {
                    message: "SDK call was cancelled because the runtime is shutting down"
                        .to_string(),
                }),
            },
        },
        Err(_) => {
            let (sender, receiver) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("corteq-onepassword-sdk".to_string())
                .spawn(move || {
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(call));
                    // The receiver is gone if the caller stopped waiting
                    let _ = sender.send(outcome);
                })
                .map_err(|e| Error::SdkError {
                    message: format!("failed to start a thread for the SDK call: {e}"),
                })?;

            match receiver.await {
                Ok(Ok(result)) => result,
                Ok(Err(panic)) => std::panic::resume_unwind(panic),
                Err(_) => Err(Error::SdkError {
                    message: "SDK call ended without a result".to_string(),
                }),
            }
        }
    }
}

/// Validate a 1Password service account token format.
///
/// Tokens must:
/// - Start with "ops_" prefix
/// - Contain valid base64 after the prefix
/// - Decode to JSON with required fields (signInAddress, email, deviceUuid)
///
/// This validation ensures early error detection with clear error messages,
/// rather than cryptic SDK errors at connect time.
fn validate_token(token: &str) -> Result<()> {
    // Check prefix
    if !token.starts_with(TOKEN_PREFIX) {
        return Err(Error::InvalidToken);
    }

    let payload = &token[TOKEN_PREFIX.len()..];

    // Decode base64 (1Password uses URL-safe base64 without padding)
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| Error::InvalidToken)?;

    // Parse JSON and check required fields
    let json: serde_json::Value =
        serde_json::from_slice(&decoded).map_err(|_| Error::InvalidToken)?;

    // Validate required fields exist
    const REQUIRED_FIELDS: &[&str] = &["signInAddress", "email", "deviceUuid"];
    for field in REQUIRED_FIELDS {
        if json.get(*field).is_none() {
            return Err(Error::InvalidToken);
        }
    }

    Ok(())
}

/// Builder for configuring and creating a `OnePassword` client.
///
/// Use [`OnePassword::from_env()`] or [`OnePassword::from_token()`] to create a builder,
/// then configure it and call [`connect()`](OnePasswordBuilder::connect) to establish
/// the connection.
///
/// # Examples
///
/// ```no_run
/// use corteq_onepassword::OnePassword;
///
/// #[tokio::main]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     // From environment variable
///     let client = OnePassword::from_env()?
///         .integration("my-app", "1.0.0")
///         .connect()
///         .await?;
///
///     // From explicit token (use env var in production)
///     let token = std::env::var("MY_TOKEN")?;
///     let client = OnePassword::from_token(&token)?
///         .integration("my-app", "1.0.0")
///         .connect()
///         .await?;
///     Ok(())
/// }
/// ```
pub struct OnePasswordBuilder {
    /// The service account token (wrapped for security).
    token: SecretString,

    /// Integration name for 1Password audit logs.
    integration_name: Option<String>,

    /// Integration version for 1Password audit logs.
    integration_version: Option<String>,
}

impl OnePasswordBuilder {
    /// Create a new builder with the given token.
    fn new(token: impl Into<String>) -> Self {
        Self {
            token: SecretString::from(token.into()),
            integration_name: None,
            integration_version: None,
        }
    }

    /// Set the integration name and version for 1Password audit logs.
    ///
    /// This metadata appears in 1Password's audit logs, helping identify
    /// which application is accessing secrets.
    ///
    /// If not set, defaults to `corteq-onepassword` and the crate version.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use corteq_onepassword::OnePassword;
    ///
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let client = OnePassword::from_env()?
    ///         .integration("contact-guard", "2.1.0")
    ///         .connect()
    ///         .await?;
    ///     Ok(())
    /// }
    /// ```
    pub fn integration(mut self, name: &str, version: &str) -> Self {
        self.integration_name = Some(name.to_string());
        self.integration_version = Some(version.to_string());
        self
    }

    /// Connect to 1Password and create the client.
    ///
    /// This establishes a session with 1Password using the configured
    /// service account token.
    ///
    /// Signing in happens on a blocking thread, so awaiting this does not
    /// stall the async executor.
    ///
    /// # Errors
    ///
    /// - [`Error::LibraryLoadError`] - The native library cannot be loaded
    /// - [`Error::InvalidToken`] - The SDK cannot parse the token
    /// - [`Error::AuthenticationFailed`] - 1Password rejected the token
    ///   (revoked, deleted or expired)
    /// - [`Error::NetworkError`] - 1Password could not be reached
    /// - [`Error::ServiceUnavailable`] - 1Password answered with a server error
    /// - [`Error::RateLimited`] - 1Password throttled the request
    ///
    /// The last three are transient ([`Error::is_retriable`]) and say nothing
    /// about the token.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use corteq_onepassword::OnePassword;
    ///
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let client = OnePassword::from_env()?
    ///         .connect()
    ///         .await?;
    ///     Ok(())
    /// }
    /// ```
    pub async fn connect(self) -> Result<OnePassword> {
        let integration_name = self
            .integration_name
            .unwrap_or_else(|| "corteq-onepassword".to_string());
        let integration_version = self
            .integration_version
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());

        #[cfg(feature = "tracing")]
        tracing::debug!(
            integration_name = %integration_name,
            integration_version = %integration_version,
            "connecting to 1Password"
        );

        // Loading the library reads from disk and signing in goes over the
        // network: keep both off the async executor.
        let token = self.token;
        let client = run_blocking(move || {
            let library = load_library()?;
            SdkClient::init(library, &token, &integration_name, &integration_version)
        })
        .await?;

        #[cfg(feature = "tracing")]
        tracing::info!("connected to 1Password");

        Ok(OnePassword {
            client: Arc::new(Mutex::new(client)),
        })
    }

    /// Connect to 1Password synchronously (blocking).
    ///
    /// This is equivalent to `connect()` but blocks the current thread
    /// instead of returning a future.
    ///
    /// # Feature Flag
    ///
    /// This method requires the `blocking` feature to be enabled.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use corteq_onepassword::OnePassword;
    ///
    /// fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let client = OnePassword::from_env()?
    ///         .connect_blocking()?;
    ///     Ok(())
    /// }
    /// ```
    #[cfg(feature = "blocking")]
    pub fn connect_blocking(self) -> Result<OnePassword> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::SdkError {
                message: format!("failed to create runtime: {e}"),
            })?
            .block_on(self.connect())
    }
}

/// 1Password client for retrieving secrets.
///
/// The client is thread-safe and can be shared across tasks via `Arc<OnePassword>`.
/// It does NOT implement `Clone` to prevent accidental session duplication.
///
/// # Thread Safety
///
/// `OnePassword` is `Send + Sync`, allowing it to be used in async contexts
/// and shared between threads.
///
/// # Examples
///
/// ```no_run
/// use std::sync::Arc;
/// use corteq_onepassword::OnePassword;
///
/// #[tokio::main]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     // Create and share the client
///     let client = Arc::new(OnePassword::from_env()?.connect().await?);
///
///     // Use in multiple tasks
///     let client1 = Arc::clone(&client);
///     let client2 = Arc::clone(&client);
///
///     let (secret1, secret2) = tokio::join!(
///         client1.secret("op://vault/item/field1"),
///         client2.secret("op://vault/item/field2"),
///     );
///
///     Ok(())
/// }
/// ```
pub struct OnePassword {
    /// The underlying SDK client, protected by a mutex for thread safety.
    client: Arc<Mutex<SdkClient>>,
}

// Explicitly implement Send + Sync
// SAFETY: Access to SdkClient is synchronized via Mutex
unsafe impl Send for OnePassword {}
unsafe impl Sync for OnePassword {}

impl OnePassword {
    /// Create a builder using the `OP_SERVICE_ACCOUNT_TOKEN` environment variable.
    ///
    /// This is the recommended way to create a client in production, as it
    /// avoids hardcoding tokens in source code.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MissingAuthToken`] if the environment variable is not set
    /// or is empty.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use corteq_onepassword::OnePassword;
    ///
    /// // Set OP_SERVICE_ACCOUNT_TOKEN in your environment
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let client = OnePassword::from_env()?
    ///         .connect()
    ///         .await?;
    ///     Ok(())
    /// }
    /// ```
    #[must_use = "builder must be used to connect"]
    pub fn from_env() -> Result<OnePasswordBuilder> {
        let token =
            std::env::var("OP_SERVICE_ACCOUNT_TOKEN").map_err(|_| Error::MissingAuthToken)?;

        if token.is_empty() {
            return Err(Error::MissingAuthToken);
        }

        // Validate token format before accepting
        validate_token(&token)?;

        Ok(OnePasswordBuilder::new(token))
    }

    /// Create a builder with an explicit service account token.
    ///
    /// Use this method for testing or when the token is provided through
    /// a mechanism other than environment variables.
    ///
    /// # Security Note
    ///
    /// Avoid hardcoding tokens in source code. Prefer [`from_env()`](Self::from_env)
    /// for production use.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidToken`] if the token format is invalid.
    /// Valid tokens start with "ops_" and contain a base64-encoded JSON payload.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use corteq_onepassword::OnePassword;
    ///
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let token = std::env::var("CUSTOM_TOKEN_VAR")?;
    ///     let client = OnePassword::from_token(&token)?
    ///         .connect()
    ///         .await?;
    ///     Ok(())
    /// }
    /// ```
    #[must_use = "builder must be used to connect"]
    pub fn from_token(token: impl Into<String>) -> Result<OnePasswordBuilder> {
        let token = token.into();

        // Validate token format before accepting
        validate_token(&token)?;

        Ok(OnePasswordBuilder::new(token))
    }

    /// Resolve a single secret by reference.
    ///
    /// # Arguments
    ///
    /// * `reference` - Secret reference in format `op://vault/item/field`
    ///   or `op://vault/item/section/field`
    ///
    /// # Returns
    ///
    /// The secret value wrapped in [`SecretString`] for secure memory handling.
    /// Use [`.expose_secret()`](ExposeSecret::expose_secret) to access the value.
    ///
    /// The SDK call runs on a blocking thread, so awaiting this does not stall
    /// the async executor. If the returned future is dropped early, the call
    /// in flight still runs to completion and its result is discarded.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidReference`] - The reference format is invalid
    /// - [`Error::SecretNotFound`] - The secret doesn't exist, or is in a
    ///   vault the service account cannot see
    /// - [`Error::AccessDenied`] - No permission to access the vault
    /// - [`Error::AuthenticationFailed`] - 1Password no longer accepts the
    ///   token (revoked, deleted or expired)
    /// - [`Error::NetworkError`] - 1Password could not be reached
    /// - [`Error::ServiceUnavailable`] - 1Password answered with a server error
    /// - [`Error::RateLimited`] - 1Password throttled the request
    ///
    /// Use [`Error::is_auth_error`] and [`Error::is_retriable`] to tell a
    /// dead token from a temporary failure.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use corteq_onepassword::{OnePassword, ExposeSecret};
    ///
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let client = OnePassword::from_env()?.connect().await?;
    ///
    ///     let api_key = client.secret("op://prod/stripe/api-key").await?;
    ///     println!("API key length: {}", api_key.expose_secret().len());
    ///     Ok(())
    /// }
    /// ```
    pub async fn secret(&self, reference: &str) -> Result<SecretString> {
        // Validate reference format first
        SecretReference::parse(reference)?;

        #[cfg(feature = "tracing")]
        tracing::debug!(reference = %reference, "resolving secret");

        // Wait for the client here, so that queued calls do not each occupy
        // a blocking thread, then hand it to the blocking thread.
        let client = Arc::clone(&self.client).lock_owned().await;
        let owned_reference = reference.to_owned();
        let result = run_blocking(move || client.resolve_secret(&owned_reference)).await;

        #[cfg(feature = "tracing")]
        if result.is_ok() {
            tracing::debug!(reference = %reference, "secret resolved successfully");
        }

        result
    }

    /// Resolve multiple secrets in a batch.
    ///
    /// Secrets are returned in the same order as the input references.
    /// The operation fails atomically - if any reference fails, none are returned.
    ///
    /// # Arguments
    ///
    /// * `references` - Slice of secret references to resolve
    ///
    /// # Returns
    ///
    /// A vector of [`SecretString`] values in the same order as input.
    ///
    /// # Errors
    ///
    /// Returns an error if any reference is invalid or cannot be resolved,
    /// with the same variants as [`secret()`](Self::secret).
    /// The error will indicate which reference failed.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use corteq_onepassword::{OnePassword, ExposeSecret};
    ///
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let client = OnePassword::from_env()?.connect().await?;
    ///
    ///     let secrets = client.secrets(&[
    ///         "op://prod/database/host",
    ///         "op://prod/database/username",
    ///         "op://prod/database/password",
    ///     ]).await?;
    ///
    ///     let host = secrets[0].expose_secret();
    ///     let user = secrets[1].expose_secret();
    ///     let pass = secrets[2].expose_secret();
    ///     Ok(())
    /// }
    /// ```
    pub async fn secrets(&self, references: &[&str]) -> Result<Vec<SecretString>> {
        // Validate all references first
        for reference in references {
            SecretReference::parse(reference)?;
        }

        if references.is_empty() {
            return Ok(Vec::new());
        }

        #[cfg(feature = "tracing")]
        tracing::debug!(count = references.len(), "resolving batch of secrets");

        let client = Arc::clone(&self.client).lock_owned().await;
        let owned_references: Vec<String> = references.iter().map(|r| (*r).to_owned()).collect();
        run_blocking(move || {
            let references: Vec<&str> = owned_references.iter().map(String::as_str).collect();
            client.resolve_secrets_batch(&references)
        })
        .await
    }

    /// Resolve secrets with user-defined names.
    ///
    /// This method allows you to assign memorable names to secrets,
    /// making your code more readable and decoupling it from specific
    /// vault/item/field paths.
    ///
    /// # Arguments
    ///
    /// * `mappings` - Slice of (name, reference) tuples
    ///
    /// # Returns
    ///
    /// A [`SecretMap`] that can be accessed by name.
    ///
    /// # Errors
    ///
    /// Returns an error if any reference is invalid or cannot be resolved.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use corteq_onepassword::{OnePassword, ExposeSecret};
    ///
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let client = OnePassword::from_env()?.connect().await?;
    ///
    ///     let secrets = client.secrets_named(&[
    ///         ("db_host", "op://prod/database/host"),
    ///         ("db_user", "op://prod/database/username"),
    ///         ("db_pass", "op://prod/database/password"),
    ///     ]).await?;
    ///
    ///     let host = secrets.get("db_host").expect("db_host not found").expose_secret();
    ///     let user = secrets.get("db_user").expect("db_user not found").expose_secret();
    ///     let pass = secrets.get("db_pass").expect("db_pass not found").expose_secret();
    ///     Ok(())
    /// }
    /// ```
    pub async fn secrets_named(&self, mappings: &[(&str, &str)]) -> Result<SecretMap> {
        let references: Vec<&str> = mappings.iter().map(|(_, r)| *r).collect();
        let names: Vec<&str> = mappings.iter().map(|(n, _)| *n).collect();

        let secrets = self.secrets(&references).await?;

        Ok(SecretMap::from_pairs(names.into_iter().zip(secrets)))
    }
}

impl std::fmt::Debug for OnePassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnePassword")
            .field("connected", &true)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    #[test]
    fn test_onepassword_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<OnePassword>();
    }

    #[test]
    fn test_builder_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<OnePasswordBuilder>();
    }

    /// The futures must stay `Send`, or they cannot be spawned on a
    /// multi-threaded runtime. Checked at compile time; never called.
    #[allow(dead_code)]
    fn futures_are_send(client: &OnePassword, builder: OnePasswordBuilder) {
        fn assert_send<T: Send>(_: T) {}
        assert_send(client.secret("op://vault/item/field"));
        assert_send(client.secrets(&[]));
        assert_send(client.secrets_named(&[]));
        assert_send(builder.connect());
    }

    // ==========================================================================
    // run_blocking() tests
    // ==========================================================================

    /// Drive a future to completion without an async runtime.
    fn block_on_without_runtime<F: std::future::Future>(future: F) -> F::Output {
        use std::task::{Context, Poll, Wake, Waker};

        struct Unpark(std::thread::Thread);
        impl Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }

        let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
        let mut context = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(output) => return output,
                Poll::Pending => std::thread::park(),
            }
        }
    }

    #[tokio::test]
    async fn test_run_blocking_leaves_the_executor_thread() {
        let executor_thread = std::thread::current().id();
        let call_thread = run_blocking(|| Ok(std::thread::current().id()))
            .await
            .unwrap();
        assert_ne!(call_thread, executor_thread);
    }

    #[tokio::test]
    async fn test_run_blocking_does_not_block_the_executor() {
        // This runtime has a single thread, so the second future only runs
        // while the first one is pending. A call made on the executor thread
        // would wait for a message that nothing is able to send.
        let (release, released) = std::sync::mpsc::channel::<()>();
        let call = run_blocking(move || {
            released
                .recv_timeout(std::time::Duration::from_secs(10))
                .map_err(|_| Error::SdkError {
                    message: "nothing else ran while the call was blocking".to_string(),
                })
        });

        let (result, ()) = tokio::join!(call, async {
            release.send(()).expect("the call is waiting");
        });

        result.expect("the executor kept running during the call");
    }

    #[tokio::test]
    async fn test_run_blocking_returns_the_error_of_the_call() {
        let result: Result<()> = run_blocking(|| Err(Error::InvalidToken)).await;
        assert!(matches!(result, Err(Error::InvalidToken)));
    }

    #[tokio::test]
    #[should_panic(expected = "bug in the call")]
    async fn test_run_blocking_propagates_panics() {
        let _: Result<()> = run_blocking(|| panic!("bug in the call")).await;
    }

    #[test]
    fn test_run_blocking_works_without_a_tokio_runtime() {
        let caller_thread = std::thread::current().id();
        let call_thread =
            block_on_without_runtime(run_blocking(|| Ok(std::thread::current().id()))).unwrap();
        assert_ne!(call_thread, caller_thread);

        let result: Result<()> =
            block_on_without_runtime(run_blocking(|| Err(Error::InvalidToken)));
        assert!(matches!(result, Err(Error::InvalidToken)));
    }

    #[test]
    #[should_panic(expected = "bug in the call")]
    fn test_run_blocking_propagates_panics_without_a_tokio_runtime() {
        let _: Result<()> = block_on_without_runtime(run_blocking(|| panic!("bug in the call")));
    }

    // ==========================================================================
    // SDK failures through the public API (real library, no credentials needed)
    // ==========================================================================

    /// A client whose session the SDK does not know, so that calls fail
    /// inside the SDK without reaching the network.
    ///
    /// Tests using it are serialized with the tests that point
    /// ONEPASSWORD_LIB_PATH elsewhere.
    fn client_with_unknown_session() -> OnePassword {
        let library = load_library().expect("should load library");
        OnePassword {
            client: Arc::new(Mutex::new(SdkClient::unknown_session(library))),
        }
    }

    /// A token that passes this crate's format check and that the SDK
    /// rejects as unusable before it makes any network request.
    fn token_the_sdk_cannot_use() -> String {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            r#"{"signInAddress":"example.com","email":"test@test.com","deviceUuid":"123"}"#,
        );
        format!("ops_{payload}")
    }

    #[tokio::test]
    #[serial]
    async fn test_connect_reports_unusable_token_as_invalid_token() {
        let result = OnePassword::from_token(token_the_sdk_cannot_use())
            .expect("the format check accepts this token")
            .connect()
            .await;

        let error = result.expect_err("the SDK cannot use this token");
        assert!(
            matches!(error, Error::InvalidToken),
            "expected InvalidToken, got {error:?}"
        );
        assert!(error.is_auth_error());
        assert!(!error.is_retriable());
    }

    #[cfg(feature = "blocking")]
    #[test]
    #[serial]
    fn test_connect_blocking_reports_unusable_token_as_invalid_token() {
        let result = OnePassword::from_token(token_the_sdk_cannot_use())
            .expect("the format check accepts this token")
            .connect_blocking();

        assert!(
            matches!(result, Err(Error::InvalidToken)),
            "expected InvalidToken, got {:?}",
            result.err()
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_secret_reports_sdk_failure_as_typed_error() {
        let client = client_with_unknown_session();

        let error = client
            .secret("op://vault/item/field")
            .await
            .expect_err("the SDK does not know this session");

        assert!(
            matches!(error, Error::SdkError { .. }),
            "expected SdkError, got {error:?}"
        );
        assert!(!error.is_auth_error());
        assert!(!error.is_retriable());
    }

    #[tokio::test]
    #[serial]
    async fn test_secrets_reports_sdk_failure_and_releases_the_client() {
        let client = client_with_unknown_session();

        let first = client.secrets(&["op://vault/item/a", "op://vault/item/b"]);
        assert!(matches!(first.await, Err(Error::SdkError { .. })));

        // The client lock travels to the blocking thread with the call. A
        // second call only completes if the first one gave it back.
        let second = client.secrets_named(&[("a", "op://vault/item/a")]);
        assert!(matches!(second.await, Err(Error::SdkError { .. })));
    }

    #[test]
    #[serial]
    fn test_secret_works_without_a_tokio_runtime() {
        let client = client_with_unknown_session();

        let result = block_on_without_runtime(client.secret("op://vault/item/field"));

        assert!(matches!(result, Err(Error::SdkError { .. })));
    }

    #[test]
    #[serial]
    fn test_from_env_missing_var() {
        // Temporarily unset the variable
        let original = std::env::var("OP_SERVICE_ACCOUNT_TOKEN").ok();
        // SAFETY: Test is serialized to prevent concurrent env var access
        unsafe {
            std::env::remove_var("OP_SERVICE_ACCOUNT_TOKEN");
        }

        let result = OnePassword::from_env();
        assert!(matches!(result, Err(Error::MissingAuthToken)));

        // Restore if it was set
        // SAFETY: Test is serialized to prevent concurrent env var access
        if let Some(val) = original {
            unsafe {
                std::env::set_var("OP_SERVICE_ACCOUNT_TOKEN", val);
            }
        }
    }

    #[test]
    #[serial]
    fn test_from_env_empty_var() {
        let original = std::env::var("OP_SERVICE_ACCOUNT_TOKEN").ok();
        // SAFETY: Test is serialized to prevent concurrent env var access
        unsafe {
            std::env::set_var("OP_SERVICE_ACCOUNT_TOKEN", "");
        }

        let result = OnePassword::from_env();
        assert!(matches!(result, Err(Error::MissingAuthToken)));

        // Restore
        // SAFETY: Test is serialized to prevent concurrent env var access
        unsafe {
            match original {
                Some(val) => std::env::set_var("OP_SERVICE_ACCOUNT_TOKEN", val),
                None => std::env::remove_var("OP_SERVICE_ACCOUNT_TOKEN"),
            }
        }
    }

    #[test]
    fn test_from_token_rejects_invalid_token() {
        // Missing ops_ prefix
        let result = OnePassword::from_token("test-token");
        assert!(matches!(result, Err(Error::InvalidToken)));
    }

    #[test]
    fn test_from_token_rejects_invalid_prefix() {
        // Wrong prefix
        let result = OnePassword::from_token("opp_test");
        assert!(matches!(result, Err(Error::InvalidToken)));
    }

    #[test]
    fn test_from_token_rejects_invalid_base64() {
        // Valid prefix but invalid base64
        let result = OnePassword::from_token("ops_not-valid-base64!!!");
        assert!(matches!(result, Err(Error::InvalidToken)));
    }

    #[test]
    fn test_from_token_rejects_invalid_json() {
        // Valid prefix and base64, but not JSON
        // "hello world" in URL-safe base64 without padding
        let result = OnePassword::from_token("ops_aGVsbG8gd29ybGQ");
        assert!(matches!(result, Err(Error::InvalidToken)));
    }

    #[test]
    fn test_from_token_rejects_missing_fields() {
        // Valid JSON but missing required fields
        // {"foo": "bar"} in URL-safe base64 without padding
        let result = OnePassword::from_token("ops_eyJmb28iOiAiYmFyIn0");
        assert!(matches!(result, Err(Error::InvalidToken)));
    }

    #[test]
    fn test_from_token_accepts_valid_format() {
        // Valid format with all required fields
        // {"signInAddress":"example.com","email":"test@test.com","deviceUuid":"123"}
        let valid_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            r#"{"signInAddress":"example.com","email":"test@test.com","deviceUuid":"123"}"#,
        );
        let token = format!("ops_{valid_payload}");
        let result = OnePassword::from_token(&token);
        assert!(result.is_ok());
    }

    #[test]
    fn test_builder_integration_chaining() {
        // Use a valid token format for testing builder functionality
        let valid_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            r#"{"signInAddress":"example.com","email":"test@test.com","deviceUuid":"123"}"#,
        );
        let token = format!("ops_{valid_payload}");

        let builder = OnePassword::from_token(&token)
            .expect("valid token should be accepted")
            .integration("my-app", "2.0.0");

        // Verify chaining works
        assert!(builder.integration_name.is_some());
        assert!(builder.integration_version.is_some());
    }
}

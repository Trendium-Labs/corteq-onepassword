//! Native library loading for the 1Password SDK.
//!
//! This module handles loading the `libop_uniffi_core` native library
//! at runtime using the `libloading` crate. The library uses UniFFI-generated
//! bindings with RustBuffer-based data passing.

use super::uniffi_types::{ForeignBytes, RustBuffer, RustCallStatus, CALL_SUCCESS};
use crate::error::{Error, Result};
use libloading::{Library, Symbol};
use std::path::{Path, PathBuf};
use std::sync::Arc;

// UniFFI symbol names for the 1Password SDK
const SYMBOL_INIT_CLIENT: &[u8] = b"uniffi_op_uniffi_core_fn_func_init_client\0";
const SYMBOL_INVOKE_SYNC: &[u8] = b"uniffi_op_uniffi_core_fn_func_invoke_sync\0";
const SYMBOL_RELEASE_CLIENT: &[u8] = b"uniffi_op_uniffi_core_fn_func_release_client\0";
const SYMBOL_RUSTBUFFER_ALLOC: &[u8] = b"ffi_op_uniffi_core_rustbuffer_alloc\0";
const SYMBOL_RUSTBUFFER_FREE: &[u8] = b"ffi_op_uniffi_core_rustbuffer_free\0";
const SYMBOL_RUSTBUFFER_FROM_BYTES: &[u8] = b"ffi_op_uniffi_core_rustbuffer_from_bytes\0";

/// Type alias for the init_client FFI function.
///
/// Takes a JSON config as a RustBuffer and returns a RustBuffer containing the client ID.
type InitClientFn = unsafe extern "C" fn(config: RustBuffer, call_status: *mut RustCallStatus) -> RustBuffer;

/// Type alias for the invoke_sync FFI function.
///
/// Takes method JSON as RustBuffer (client ID is in the JSON payload), returns result as RustBuffer.
type InvokeSyncFn = unsafe extern "C" fn(
    method: RustBuffer,
    call_status: *mut RustCallStatus,
) -> RustBuffer;

/// Type alias for the release_client FFI function.
///
/// Releases a client session. Takes a RustBuffer containing JSON-serialized client ID.
type ReleaseClientFn = unsafe extern "C" fn(client_id: RustBuffer, call_status: *mut RustCallStatus);

/// Type alias for the rustbuffer_alloc FFI function.
///
/// Allocates a new RustBuffer with the specified size.
type RustBufferAllocFn =
    unsafe extern "C" fn(size: i32, call_status: *mut RustCallStatus) -> RustBuffer;

/// Type alias for the rustbuffer_free FFI function.
///
/// Frees a RustBuffer.
type RustBufferFreeFn = unsafe extern "C" fn(buf: RustBuffer, call_status: *mut RustCallStatus);

/// Type alias for the rustbuffer_from_bytes FFI function.
///
/// Creates a RustBuffer from foreign bytes.
type RustBufferFromBytesFn =
    unsafe extern "C" fn(bytes: ForeignBytes, call_status: *mut RustCallStatus) -> RustBuffer;

/// Wrapper around the loaded native library.
///
/// This struct manages the lifecycle of the loaded library and provides
/// safe access to FFI functions.
pub(crate) struct NativeLibrary {
    /// The loaded library (kept alive for the lifetime of this struct).
    #[allow(dead_code)]
    library: Library,

    /// Pointer to init_client function.
    init_client: InitClientFn,

    /// Pointer to invoke_sync function.
    invoke_sync: InvokeSyncFn,

    /// Pointer to release_client function.
    release_client: ReleaseClientFn,

    /// Pointer to rustbuffer_alloc function.
    /// Currently unused but kept for potential future use.
    #[allow(dead_code)]
    rustbuffer_alloc: RustBufferAllocFn,

    /// Pointer to rustbuffer_free function.
    rustbuffer_free: RustBufferFreeFn,

    /// Pointer to rustbuffer_from_bytes function.
    rustbuffer_from_bytes: RustBufferFromBytesFn,
}

// SAFETY: The library handle and function pointers are thread-safe.
// The SDK internally handles synchronization for concurrent calls.
unsafe impl Send for NativeLibrary {}
unsafe impl Sync for NativeLibrary {}

impl NativeLibrary {
    /// Load the native library from the given path.
    ///
    /// # Safety
    ///
    /// This function loads a native library which is inherently unsafe.
    /// The library must be the official 1Password SDK library verified
    /// via SHA256 checksum during the build process.
    pub fn load(path: &Path) -> Result<Self> {
        // SAFETY: We trust the library path from the build script which
        // verified the SHA256 checksum.
        let library = unsafe { Library::new(path) }.map_err(|e| Error::LibraryLoadError {
            message: format!("failed to load library at {}: {}", path.display(), e),
        })?;

        // Load function symbols
        // SAFETY: These symbols are defined by the UniFFI-generated library
        let init_client: InitClientFn = unsafe {
            let sym: Symbol<InitClientFn> =
                library
                    .get(SYMBOL_INIT_CLIENT)
                    .map_err(|e| Error::LibraryLoadError {
                        message: format!("failed to load init_client: {e}"),
                    })?;
            *sym
        };

        let invoke_sync: InvokeSyncFn = unsafe {
            let sym: Symbol<InvokeSyncFn> =
                library
                    .get(SYMBOL_INVOKE_SYNC)
                    .map_err(|e| Error::LibraryLoadError {
                        message: format!("failed to load invoke_sync: {e}"),
                    })?;
            *sym
        };

        let release_client: ReleaseClientFn = unsafe {
            let sym: Symbol<ReleaseClientFn> =
                library
                    .get(SYMBOL_RELEASE_CLIENT)
                    .map_err(|e| Error::LibraryLoadError {
                        message: format!("failed to load release_client: {e}"),
                    })?;
            *sym
        };

        let rustbuffer_alloc: RustBufferAllocFn = unsafe {
            let sym: Symbol<RustBufferAllocFn> =
                library
                    .get(SYMBOL_RUSTBUFFER_ALLOC)
                    .map_err(|e| Error::LibraryLoadError {
                        message: format!("failed to load rustbuffer_alloc: {e}"),
                    })?;
            *sym
        };

        let rustbuffer_free: RustBufferFreeFn = unsafe {
            let sym: Symbol<RustBufferFreeFn> =
                library
                    .get(SYMBOL_RUSTBUFFER_FREE)
                    .map_err(|e| Error::LibraryLoadError {
                        message: format!("failed to load rustbuffer_free: {e}"),
                    })?;
            *sym
        };

        let rustbuffer_from_bytes: RustBufferFromBytesFn = unsafe {
            let sym: Symbol<RustBufferFromBytesFn> =
                library
                    .get(SYMBOL_RUSTBUFFER_FROM_BYTES)
                    .map_err(|e| Error::LibraryLoadError {
                        message: format!("failed to load rustbuffer_from_bytes: {e}"),
                    })?;
            *sym
        };

        Ok(Self {
            library,
            init_client,
            invoke_sync,
            release_client,
            rustbuffer_alloc,
            rustbuffer_free,
            rustbuffer_from_bytes,
        })
    }

    /// Convert a string to a RustBuffer.
    ///
    /// The returned buffer is owned by Rust and must be freed or passed
    /// to an FFI function that takes ownership.
    fn string_to_rustbuffer(&self, s: &str) -> Result<RustBuffer> {
        let bytes = s.as_bytes();
        let foreign_bytes = ForeignBytes {
            len: bytes.len() as i32,
            data: bytes.as_ptr(),
        };

        let mut call_status = RustCallStatus::new();

        // SAFETY: foreign_bytes points to valid data for the duration of this call
        let buffer = unsafe { (self.rustbuffer_from_bytes)(foreign_bytes, &mut call_status) };

        if !call_status.is_success() {
            let error_msg = self.extract_error_message(&call_status);
            // SAFETY: We checked that call failed, so error_buf is initialized
            let error_buf = unsafe { call_status.take_error_buf() };
            if !error_buf.is_empty() {
                self.free_rustbuffer(error_buf);
            }
            return Err(Error::SdkError {
                message: error_msg.unwrap_or_else(|| "failed to allocate buffer".to_string()),
            });
        }

        Ok(buffer)
    }

    /// Convert a RustBuffer to a String.
    ///
    /// This consumes the buffer (it will be freed after reading).
    fn rustbuffer_to_string(&self, buffer: RustBuffer) -> Option<String> {
        if buffer.is_empty() {
            return None;
        }

        // SAFETY: The buffer was returned by an FFI call and is valid
        let bytes = unsafe { buffer.as_slice() };
        let result = String::from_utf8_lossy(bytes).into_owned();

        // Free the buffer
        self.free_rustbuffer(buffer);

        Some(result)
    }

    /// Free a RustBuffer.
    fn free_rustbuffer(&self, buffer: RustBuffer) {
        if buffer.is_empty() {
            return;
        }

        let mut call_status = RustCallStatus::new();
        // SAFETY: The buffer was allocated by the SDK
        unsafe {
            (self.rustbuffer_free)(buffer, &mut call_status);
        }
        // We ignore errors from free - there's nothing we can do about them
    }

    /// Extract error message from a RustCallStatus.
    ///
    /// # Safety
    ///
    /// This should only be called when `status.code != CALL_SUCCESS`.
    fn extract_error_message(&self, status: &RustCallStatus) -> Option<String> {
        if status.code == CALL_SUCCESS {
            return None;
        }

        // SAFETY: We checked that code indicates an error, so error_buf is initialized
        let error_buf = unsafe { status.error_buf() };

        // The error_buf contains serialized error data
        // For now, we'll try to read it as UTF-8 text
        if error_buf.is_empty() {
            return Some(match status.code {
                1 => "SDK error (no details)".to_string(),
                2 => "SDK panicked".to_string(),
                _ => format!("Unknown error code: {}", status.code),
            });
        }

        // SAFETY: error_buf was set by the FFI call and we verified it's not empty
        let bytes = unsafe { error_buf.as_slice() };
        Some(String::from_utf8_lossy(bytes).into_owned())
    }

    /// Initialize a new client session.
    pub fn init_client(&self, config_json: &str) -> Result<u64> {
        let config_buffer = self.string_to_rustbuffer(config_json)?;

        let mut call_status = RustCallStatus::new();

        // SAFETY: config_buffer is a valid RustBuffer, call_status is valid
        // init_client returns a RustBuffer containing the serialized client_id
        let result_buffer = unsafe { (self.init_client)(config_buffer, &mut call_status) };

        if !call_status.is_success() {
            let error_msg = self.extract_error_message(&call_status);
            // SAFETY: We checked that call failed, so error_buf is initialized
            let error_buf = unsafe { call_status.take_error_buf() };
            if !error_buf.is_empty() {
                self.free_rustbuffer(error_buf);
            }
            return Err(Error::AuthenticationFailed {
                message: error_msg.unwrap_or_else(|| "unknown error".to_string()),
            });
        }

        // Parse client_id from the returned buffer
        let client_id_str = self
            .rustbuffer_to_string(result_buffer)
            .ok_or_else(|| Error::SdkError {
                message: "empty client_id returned from SDK".to_string(),
            })?;

        // Parse as u64 (SDK returns it as a JSON number)
        let client_id: u64 = serde_json::from_str(&client_id_str).map_err(|e| Error::SdkError {
            message: format!("failed to parse client_id '{}': {}", client_id_str, e),
        })?;

        Ok(client_id)
    }

    /// Invoke an SDK method synchronously.
    ///
    /// The client_id must be included in the JSON payload as `invocation.clientId`.
    pub fn invoke_sync(&self, method_json: &str) -> Result<String> {
        let method_buffer = self.string_to_rustbuffer(method_json)?;

        let mut call_status = RustCallStatus::new();

        // SAFETY: method_buffer is valid, call_status is valid
        let result_buffer = unsafe { (self.invoke_sync)(method_buffer, &mut call_status) };

        if !call_status.is_success() {
            let error_msg = self.extract_error_message(&call_status);
            // SAFETY: We checked that call failed, so error_buf is initialized
            let error_buf = unsafe { call_status.take_error_buf() };
            if !error_buf.is_empty() {
                self.free_rustbuffer(error_buf);
            }
            // NOTE: Don't free result_buffer on error - it's undefined/invalid in that case
            return Err(Error::SdkError {
                message: error_msg.unwrap_or_else(|| "invocation failed".to_string()),
            });
        }

        // Convert and free the result buffer
        let response = self.rustbuffer_to_string(result_buffer);
        response.ok_or_else(|| Error::SdkError {
            message: "empty response from SDK".to_string(),
        })
    }

    /// Release a client session.
    pub fn release_client(&self, client_id: u64) {
        // Serialize client_id to JSON (SDK expects RustBuffer with JSON-serialized ID)
        let client_id_json = serde_json::to_string(&client_id).unwrap_or_default();
        let client_id_buffer = match self.string_to_rustbuffer(&client_id_json) {
            Ok(buf) => buf,
            Err(_) => return, // Can't do much if allocation fails during cleanup
        };

        let mut call_status = RustCallStatus::new();

        // SAFETY: client_id_buffer is a valid RustBuffer
        unsafe {
            (self.release_client)(client_id_buffer, &mut call_status);
        }

        // Only access error_buf if the call failed
        // (error_buf is MaybeUninit on success and contains garbage)
        if !call_status.is_success() {
            // SAFETY: We checked that call failed, so error_buf is initialized
            let error_buf = unsafe { call_status.take_error_buf() };
            if !error_buf.is_empty() {
                self.free_rustbuffer(error_buf);
            }
        }
    }
}

/// Find the library path.
///
/// This looks for the library in the following locations:
/// 1. Path specified by `ONEPASSWORD_LIB_PATH` environment variable
/// 2. Path embedded by the build script via `OUT_DIR`
/// 3. System library paths
pub(crate) fn find_library_path() -> Result<PathBuf> {
    // Check environment variable override
    if let Ok(path) = std::env::var("ONEPASSWORD_LIB_PATH") {
        let path = PathBuf::from(path);
        if path.exists() {
            return Ok(path);
        }
        return Err(Error::LibraryLoadError {
            message: format!(
                "ONEPASSWORD_LIB_PATH points to non-existent file: {}",
                path.display()
            ),
        });
    }

    // Check the build output directory (embedded at compile time)
    let lib_name = library_filename();
    let out_dir_lib = PathBuf::from(env!("OUT_DIR")).join("lib").join(&lib_name);
    if out_dir_lib.exists() {
        return Ok(out_dir_lib);
    }

    // Try common system paths
    let system_paths = [PathBuf::from("/usr/local/lib"), PathBuf::from("/usr/lib")];

    for dir in &system_paths {
        let path = dir.join(&lib_name);
        if path.exists() {
            return Ok(path);
        }
    }

    Err(Error::LibraryLoadError {
        message: format!(
            "could not find {lib_name}. Set ONEPASSWORD_LIB_PATH or rebuild the crate."
        ),
    })
}

/// Get the library filename for the current platform.
fn library_filename() -> String {
    #[cfg(target_os = "linux")]
    {
        "libop_uniffi_core.so".to_string()
    }

    #[cfg(target_os = "macos")]
    {
        "libop_uniffi_core.dylib".to_string()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        compile_error!("Unsupported platform. Only Linux and macOS are supported.");
    }
}

/// Load the native library from the default location.
pub(crate) fn load_library() -> Result<Arc<NativeLibrary>> {
    let path = find_library_path()?;
    let library = NativeLibrary::load(&path)?;
    Ok(Arc::new(library))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_library_filename_format() {
        let name = library_filename();
        assert!(name.starts_with("libop_uniffi_core"));
        assert!(name.ends_with(".so") || name.ends_with(".dylib"));
    }
}

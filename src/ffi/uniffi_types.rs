//! UniFFI FFI types for interacting with the 1Password SDK.
//!
//! These types match the C ABI used by UniFFI-generated libraries.

// Allow unused items - they may be used for debugging or future features
#![allow(dead_code)]

use std::mem::MaybeUninit;

/// A buffer of bytes owned by Rust code.
///
/// This struct matches the `RustBuffer` type used by UniFFI for passing
/// data across the FFI boundary. The buffer is allocated by Rust and must
/// be freed using the appropriate free function.
///
/// Note: UniFFI 0.26.x uses i32 for capacity and len fields.
#[repr(C)]
#[derive(Debug)]
pub struct RustBuffer {
    /// The allocated capacity of the buffer.
    pub capacity: i32,
    /// The occupied length of the buffer.
    pub len: i32,
    /// Pointer to the buffer data.
    pub data: *mut u8,
}

impl RustBuffer {
    /// Create an empty RustBuffer (null pointer, zero length).
    pub fn empty() -> Self {
        Self {
            capacity: 0,
            len: 0,
            data: std::ptr::null_mut(),
        }
    }

    /// Check if the buffer is empty or null.
    pub fn is_empty(&self) -> bool {
        self.data.is_null() || self.len == 0
    }

    /// Convert the buffer contents to a byte slice.
    ///
    /// # Safety
    ///
    /// The caller must ensure the buffer is valid and properly initialized.
    pub unsafe fn as_slice(&self) -> &[u8] {
        // Bounds validation: reject invalid buffers to prevent out-of-bounds reads
        if self.is_empty() || self.len < 0 || self.len > self.capacity {
            &[]
        } else {
            // SAFETY: Caller guarantees the buffer is valid, and we've verified len <= capacity
            unsafe { std::slice::from_raw_parts(self.data, self.len as usize) }
        }
    }
}

// SAFETY: RustBuffer is just a pointer and lengths, which are safe to send
// between threads. The actual safety depends on proper usage.
unsafe impl Send for RustBuffer {}

/// A slice of bytes owned by foreign code.
///
/// This is used to pass data from foreign code into Rust without copying.
#[repr(C)]
#[derive(Debug)]
pub struct ForeignBytes {
    /// The length of the byte slice.
    pub len: i32,
    /// Pointer to the byte data.
    pub data: *const u8,
}

/// Status code returned by FFI calls.
///
/// This struct captures the success/failure state of FFI calls,
/// along with any error information.
///
/// Note: `error_buf` is `MaybeUninit` because UniFFI only initializes it on error.
/// On success, error_buf contains garbage data and should not be accessed.
#[repr(C)]
pub struct RustCallStatus {
    /// The status code:
    /// - 0 (CALL_SUCCESS): The call succeeded
    /// - 1 (CALL_ERROR): The call returned an error
    /// - 2 (CALL_PANIC): The call panicked
    pub code: i8,
    /// Error buffer containing serialized error data (if code != 0).
    /// This is MaybeUninit because it's only valid when code indicates an error.
    /// The caller is responsible for freeing this buffer when code != 0.
    pub error_buf: MaybeUninit<RustBuffer>,
}

impl RustCallStatus {
    /// Create a new RustCallStatus initialized for an FFI call.
    /// Only the code field is initialized; error_buf is left uninitialized
    /// as expected by UniFFI.
    pub fn new() -> Self {
        Self {
            code: CALL_SUCCESS,
            error_buf: MaybeUninit::uninit(),
        }
    }

    /// Check if the call was successful.
    pub fn is_success(&self) -> bool {
        self.code == CALL_SUCCESS
    }

    /// Check if the call returned an error.
    pub fn is_error(&self) -> bool {
        self.code == CALL_ERROR
    }

    /// Check if the call panicked.
    pub fn is_panic(&self) -> bool {
        self.code == CALL_PANIC
    }

    /// Get the error buffer, assuming the call failed.
    ///
    /// # Safety
    ///
    /// This should only be called when `code != CALL_SUCCESS`, otherwise
    /// the error_buf contains uninitialized garbage.
    pub unsafe fn error_buf(&self) -> &RustBuffer {
        debug_assert!(
            self.code != CALL_SUCCESS,
            "error_buf accessed on successful call - contains uninitialized data"
        );
        // SAFETY: Caller guarantees code indicates an error, so error_buf is initialized
        unsafe { self.error_buf.assume_init_ref() }
    }

    /// Take the error buffer, assuming the call failed.
    ///
    /// # Safety
    ///
    /// This should only be called when `code != CALL_SUCCESS`, otherwise
    /// the error_buf contains uninitialized garbage.
    pub unsafe fn take_error_buf(&mut self) -> RustBuffer {
        debug_assert!(
            self.code != CALL_SUCCESS,
            "take_error_buf called on successful call - contains uninitialized data"
        );
        // SAFETY: Caller guarantees code indicates an error, so error_buf is initialized
        let buf = unsafe { self.error_buf.assume_init_read() };
        self.error_buf = MaybeUninit::uninit();
        buf
    }
}

impl Default for RustCallStatus {
    fn default() -> Self {
        Self::new()
    }
}

/// Call succeeded.
pub const CALL_SUCCESS: i8 = 0;

/// Call returned an error.
pub const CALL_ERROR: i8 = 1;

/// Call panicked.
pub const CALL_PANIC: i8 = 2;

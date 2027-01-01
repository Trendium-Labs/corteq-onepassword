//! UniFFI FFI types for interacting with the 1Password SDK.
//!
//! These types match the C ABI used by UniFFI-generated libraries.

// Allow unused items - they may be used for debugging or future features
#![allow(dead_code)]

use std::mem::MaybeUninit;
use zeroize::Zeroize;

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

    /// Overwrite the whole allocation with zeros, spare capacity included.
    ///
    /// # Safety
    ///
    /// `data` must be null or valid for writes of `capacity` bytes, with no
    /// other references to those bytes.
    pub unsafe fn wipe(&mut self) {
        if self.data.is_null() || self.capacity <= 0 {
            return;
        }

        // SAFETY: Caller guarantees the allocation is writable. The bytes past
        // `len` may be uninitialized, hence `MaybeUninit`.
        let allocation = unsafe {
            std::slice::from_raw_parts_mut(
                self.data.cast::<MaybeUninit<u8>>(),
                self.capacity as usize,
            )
        };
        allocation.zeroize();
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

#[cfg(test)]
mod tests {
    use super::*;

    // ==========================================================================
    // RustBuffer tests
    // ==========================================================================

    #[test]
    fn test_rustbuffer_empty_is_empty() {
        let buf = RustBuffer::empty();
        assert!(buf.is_empty());
        assert!(buf.data.is_null());
        assert_eq!(buf.len, 0);
        assert_eq!(buf.capacity, 0);
    }

    #[test]
    fn test_rustbuffer_null_data_is_empty() {
        let buf = RustBuffer {
            capacity: 10,
            len: 5,
            data: std::ptr::null_mut(),
        };
        assert!(buf.is_empty());
    }

    #[test]
    fn test_rustbuffer_zero_len_is_empty() {
        let mut data = [1u8, 2, 3];
        let buf = RustBuffer {
            capacity: 3,
            len: 0,
            data: data.as_mut_ptr(),
        };
        assert!(buf.is_empty());
    }

    #[test]
    fn test_rustbuffer_with_data_not_empty() {
        let mut data = [1u8, 2, 3];
        let buf = RustBuffer {
            capacity: 3,
            len: 3,
            data: data.as_mut_ptr(),
        };
        assert!(!buf.is_empty());
    }

    #[test]
    fn test_rustbuffer_as_slice_empty() {
        let buf = RustBuffer::empty();
        // SAFETY: Test with empty buffer
        let slice = unsafe { buf.as_slice() };
        assert!(slice.is_empty());
    }

    #[test]
    fn test_rustbuffer_as_slice_valid() {
        let mut data = [1u8, 2, 3, 4, 5];
        let buf = RustBuffer {
            capacity: 5,
            len: 3,
            data: data.as_mut_ptr(),
        };
        // SAFETY: data is valid and len <= capacity
        let slice = unsafe { buf.as_slice() };
        assert_eq!(slice, &[1, 2, 3]);
    }

    #[test]
    fn test_rustbuffer_as_slice_negative_len() {
        let mut data = [1u8, 2, 3];
        let buf = RustBuffer {
            capacity: 3,
            len: -1,
            data: data.as_mut_ptr(),
        };
        // SAFETY: Invalid len should return empty slice
        let slice = unsafe { buf.as_slice() };
        assert!(slice.is_empty());
    }

    #[test]
    fn test_rustbuffer_as_slice_len_exceeds_capacity() {
        let mut data = [1u8, 2, 3];
        let buf = RustBuffer {
            capacity: 3,
            len: 10,
            data: data.as_mut_ptr(),
        };
        // SAFETY: len > capacity should return empty slice
        let slice = unsafe { buf.as_slice() };
        assert!(slice.is_empty());
    }

    #[test]
    fn test_rustbuffer_wipe_clears_whole_capacity() {
        let mut data = *b"secret and spare";
        let mut buf = RustBuffer {
            capacity: data.len() as i32,
            len: 6,
            data: data.as_mut_ptr(),
        };
        // SAFETY: data is valid for writes of capacity bytes
        unsafe { buf.wipe() };
        assert_eq!(data, [0u8; 16]);
    }

    #[test]
    fn test_rustbuffer_wipe_ignores_null() {
        let mut buf = RustBuffer::empty();
        // SAFETY: A null buffer is allowed
        unsafe { buf.wipe() };
        assert!(buf.data.is_null());
    }

    #[test]
    fn test_rustbuffer_debug_impl() {
        let buf = RustBuffer::empty();
        let debug_str = format!("{buf:?}");
        assert!(debug_str.contains("RustBuffer"));
    }

    // ==========================================================================
    // RustCallStatus tests
    // ==========================================================================

    #[test]
    fn test_call_status_new_is_success() {
        let status = RustCallStatus::new();
        assert!(status.is_success());
        assert!(!status.is_error());
        assert!(!status.is_panic());
        assert_eq!(status.code, CALL_SUCCESS);
    }

    #[test]
    fn test_call_status_default_is_success() {
        let status = RustCallStatus::default();
        assert!(status.is_success());
        assert_eq!(status.code, CALL_SUCCESS);
    }

    #[test]
    fn test_call_status_is_error() {
        let mut status = RustCallStatus::new();
        status.code = CALL_ERROR;
        assert!(!status.is_success());
        assert!(status.is_error());
        assert!(!status.is_panic());
    }

    #[test]
    fn test_call_status_is_panic() {
        let mut status = RustCallStatus::new();
        status.code = CALL_PANIC;
        assert!(!status.is_success());
        assert!(!status.is_error());
        assert!(status.is_panic());
    }

    #[test]
    fn test_call_status_error_buf_on_error() {
        let mut status = RustCallStatus::new();
        status.code = CALL_ERROR;
        // Initialize error_buf with an empty RustBuffer
        status.error_buf = MaybeUninit::new(RustBuffer::empty());

        // SAFETY: code indicates error, so error_buf is initialized
        let error_buf = unsafe { status.error_buf() };
        assert!(error_buf.is_empty());
    }

    #[test]
    fn test_call_status_take_error_buf() {
        let mut status = RustCallStatus::new();
        status.code = CALL_ERROR;
        // Initialize error_buf with an empty RustBuffer
        status.error_buf = MaybeUninit::new(RustBuffer::empty());

        // SAFETY: code indicates error, so error_buf is initialized
        let error_buf = unsafe { status.take_error_buf() };
        assert!(error_buf.is_empty());
    }

    // ==========================================================================
    // Constants tests
    // ==========================================================================

    #[test]
    fn test_status_constants() {
        assert_eq!(CALL_SUCCESS, 0);
        assert_eq!(CALL_ERROR, 1);
        assert_eq!(CALL_PANIC, 2);
    }

    // ==========================================================================
    // ForeignBytes tests
    // ==========================================================================

    #[test]
    fn test_foreign_bytes_debug_impl() {
        let data = [1u8, 2, 3];
        let fb = ForeignBytes {
            len: 3,
            data: data.as_ptr(),
        };
        let debug_str = format!("{fb:?}");
        assert!(debug_str.contains("ForeignBytes"));
    }
}

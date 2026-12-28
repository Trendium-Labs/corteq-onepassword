//! FFI bindings for the 1Password SDK.
//!
//! This module provides the low-level integration with the native
//! `libop_uniffi_core` library via FFI.

pub(crate) mod bindings;
pub(crate) mod loader;
pub(crate) mod protocol;
pub(crate) mod sdk_error;
pub(crate) mod uniffi_types;

// Re-export commonly used items
pub(crate) use bindings::SdkClient;
pub(crate) use loader::load_library;

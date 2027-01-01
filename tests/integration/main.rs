//! Integration tests for corteq-onepassword.
//!
//! These tests require a valid 1Password service account token.
//!
//! # Setup
//!
//! 1. Create a service account in 1Password
//! 2. Grant access to the "Development" vault (or modify test references)
//! 3. Create a test item with known fields
//! 4. Set environment variables:
//!    - `OP_SERVICE_ACCOUNT_TOKEN` - Service account token
//!    - `TEST_SECRET_REF` - Secret reference (e.g., "op://Development/test-item/password")
//!    - `TEST_SECRET_VALUE` - Expected secret value (for verification)
//!
//! # Running
//!
//! ```bash
//! cargo test --test main -- --ignored
//! ```
//!
//! Or to run all tests including integration:
//! ```bash
//! cargo test --all-features -- --include-ignored
//! ```

mod client_tests;
mod item_tests;
mod secret_tests;

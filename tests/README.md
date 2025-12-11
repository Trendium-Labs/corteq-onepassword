# Testing Guide

## Overview

This crate includes two types of tests:

- **Unit tests** - Run without external dependencies, test parsing and error handling
- **Integration tests** - Require a valid 1Password service account token to test actual secret resolution

## Prerequisites

### For Unit Tests

No setup required. Unit tests run automatically with:

```bash
cargo test
```

### For Integration Tests

1. **Create a 1Password Service Account**

   - Go to your 1Password account settings
   - Create a new service account
   - Note: Personal account tokens are NOT supported

2. **Set Up a Test Vault**

   - Create or use an existing vault (e.g., "Development")
   - Grant the service account access to this vault

3. **Create a Test Item**
   - Create an item in the vault with a known field value
   - Example: Create a "test-secret" item with a "password" field

## Environment Variables

| Variable                   | Required | Description                                        |
| -------------------------- | -------- | -------------------------------------------------- |
| `OP_SERVICE_ACCOUNT_TOKEN` | Yes\*    | Service account token (starts with `ops_`)         |
| `TEST_SECRET_REF`          | Yes\*    | Secret reference in format `op://vault/item/field` |
| `TEST_SECRET_VALUE`        | No       | Expected value for verification                    |

\*Required for integration tests only

### Example Setup

```bash
export OP_SERVICE_ACCOUNT_TOKEN="ops_eyJzaWduSW5BZGRyZXNzIjoid29ya2luZ3RhbGVudGJ2LjFwYXNzd29yZC5jb20iLCJ1c2VyQXV0aCI6eyJtZXRob2QiOiJTUlBnLTQwOTYiLCJhbGciOiJQQkVTMmctSFMyNTYiLCJpdGVyYXRpb25zIjo2NTAwMDAsInNhbHQiOiJ2Wnc2NkpSeWtIaTF6SWlIYjMtVjZ3In0sImVtYWlsIjoibTRxZ2ZkeWpoa2NqNEAxcGFzc3dvcmRzZXJ2aWNlYWNjb3VudHMuY29tIiwic3JwWCI6IjUyYzUwNDAyMmQwZDQ3YjZiMzIzMTY2ZDI4OGVkMzY1Y2UyMDMwNjdiYzMxYTI2NGQzNmY4MDQxMDI2ZDhkZDIiLCJtdWsiOnsiYWxnIjoiQTI1NkdDTSIsImV4dCI6dHJ1ZSwiayI6IlpOUUNudGRMX0NsNXNKdzJoaGtKLVJoTU5FTDlyYVhGcTJtNHhpN3BZYnMiLCJrZXlfb3BzIjpbImVuY3J5cHQiLCJkZWNyeXB0Il0sImt0eSI6Im9jdCIsImtpZCI6Im1wIn0sInNlY3JldEtleSI6IkEzLVlUSFc0Qy1TQVYyVjUtRTlCOTgtSjNYUDgtWTUzOEEtS1NXRzkiLCJ0aHJvdHRsZVNlY3JldCI6eyJzZWVkIjoiNjE5MWNhYTYwMmQ4YTQ4ZjFmNzgyYzAxYWFlOTdlZmJjNWU3NTVmZDljNDYwYThjOWE2NmEyMTc2NzJmY2Y4MyIsInV1aWQiOiJUWDRJWjVJUzVGQUhGQ0hRU0dGWFhCRjQzNCJ9LCJkZXZpY2VVdWlkIjoieXYzM2NjaWVob2V5dHZ3Z2RnbnNiemdzbHUifQ"
export TEST_SECRET_REF="op://IT/GitHub/password"
export TEST_SECRET_VALUE="oY2ao7pnPrU9oJYP99vv"  # Optional
```

## Running Tests

### Unit Tests Only

```bash
cargo test
```

### All Tests (Including Integration)

```bash
cargo test -- --include-ignored
```

### Integration Tests Only

```bash
cargo test --test integration -- --ignored
```

### With All Features

```bash
cargo test --all-features
```

### With All Features and Integration Tests

```bash
cargo test --all-features -- --include-ignored
```

### Verbose Output

```bash
cargo test -- --nocapture
```

## Test Categories

### `integration/client_tests.rs`

Tests client initialization and connection:

| Test                                           | Requires Token | Description                                      |
| ---------------------------------------------- | -------------- | ------------------------------------------------ |
| `test_from_env_returns_error_when_no_token`    | No             | Verifies error when token missing                |
| `test_from_env_returns_error_when_empty_token` | No             | Verifies error for empty token                   |
| `test_from_token_creates_builder`              | No             | Tests builder creation                           |
| `test_connect_with_valid_token`                | Yes            | Tests successful connection                      |
| `test_connect_with_invalid_token`              | Yes            | Tests auth failure handling                      |
| `test_client_is_send_sync`                     | Yes            | Verifies thread safety                           |
| `test_connect_blocking`                        | Yes            | Tests blocking API (requires `blocking` feature) |

### `integration/secret_tests.rs`

Tests secret reference parsing and resolution:

| Test                                      | Requires Token | Description                            |
| ----------------------------------------- | -------------- | -------------------------------------- |
| `test_parse_simple_reference`             | No             | Parses `op://vault/item/field`         |
| `test_parse_reference_with_section`       | No             | Parses `op://vault/item/section/field` |
| `test_parse_reference_with_special_chars` | No             | Handles special characters             |
| `test_parse_invalid_reference_*`          | No             | Validates error cases                  |
| `test_resolve_single_secret`              | Yes            | Resolves a single secret               |
| `test_resolve_batch_secrets`              | Yes            | Resolves multiple secrets              |
| `test_resolve_named_secrets`              | Yes            | Tests named secret mapping             |
| `test_concurrent_secret_resolution`       | Yes            | Tests thread-safe access               |

## Troubleshooting

### "Skipping: OP_SERVICE_ACCOUNT_TOKEN not set"

Integration tests are skipped when no token is available. This is expected behavior for unit test runs.

### "Authentication failed" errors

- Verify your token is valid and not expired
- Ensure the token starts with `ops_`
- Check that the service account has access to the vault

### "Secret not found" errors

- Verify the secret reference format: `op://vault/item/field`
- Check that the vault, item, and field names are correct
- Ensure the service account has read access to the item

### "Library not found" errors

The native 1Password SDK library is downloaded during build. If you see library errors:

```bash
# Clean and rebuild
cargo clean
cargo build
```

Or set a custom library path:

```bash
export ONEPASSWORD_LIB_PATH="/path/to/libop_uniffi_core.so"
```

## CI/CD Integration

For automated testing in CI pipelines:

```yaml
# Example GitHub Actions
env:
  OP_SERVICE_ACCOUNT_TOKEN: ${{ secrets.OP_SERVICE_ACCOUNT_TOKEN }}
  TEST_SECRET_REF: "op://CI/test-secret/password"

steps:
  - name: Run tests
    run: cargo test --all-features -- --include-ignored
```

**Security Note**: Never commit tokens to source control. Use CI secrets management.

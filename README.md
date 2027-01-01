# corteq-onepassword

This is a 1Password SDK wrapper for Rust applications. This does NOT use the 1Password CLI!
Providing a safe interface to 1Password secrets using FFI bindings for the official 1Password SDK Core library.

## Features

- **Secure by default** - Secrets wrapped in `SecretString` with automatic memory zeroization
- **Simple API** - Retrieve secrets with a single function call
- **Thread-safe** - Client is `Send + Sync` for use in async applications
- **Builder pattern** - Flexible configuration with sensible defaults
- **Type-safe** - Compile-time guarantees for secret handling

## Quick Start

```rust
use corteq_onepassword::{OnePassword, ExposeSecret};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create a read-only client from OP_SERVICE_ACCOUNT_TOKEN environment variable
    let reader = OnePassword::from_env()?
        .integration("my-app", "1.0.0") // Name of your app for audit purposes on 1password side
        .read()
        .await?;

    // Resolve a secret
    let api_key = reader.secret("op://vault/item/api-key").await?;

    // Use the secret (expose only when needed)
    println!("API key length: {}", api_key.expose_secret().len());

    Ok(())
}
```

Refer to the [Implementation Guide](docs/IMPLEMENTATION_GUIDE.md) for detailed instructions.

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
corteq-onepassword = "0.4"
```

## The native library

The crate loads 1Password's SDK Core library at runtime. The crates.io package does
**not** include it (crates.io has a 10MB size limit), and by default `cargo build`
does **not** download it. Supply it in one of two ways.

### Runtime library path (default)

Put the library on the machine that runs your application and point to it:

```bash
export ONEPASSWORD_LIB_PATH="/path/to/libop_uniffi_core.so"  # .dylib on macOS
```

The file must keep that name. The crate loads it as it is, without a checksum check,
so get it from a source you trust and make sure only you can write to it.

To get it from 1Password's package on PyPI, with a checksum check:

```bash
# Or: manylinux_2_32_aarch64, macosx_10_9_x86_64, macosx_11_0_arm64
platform=manylinux_2_32_x86_64
read -r url sha256 < <(curl -fsSL https://pypi.org/pypi/onepassword-sdk/0.5.0/json |
  jq -r --arg p "$platform" '.urls[] | select(.filename | endswith("cp312-" + $p + ".whl")) | "\(.url) \(.digests.sha256)"')
curl -fsSL -o sdk.whl "$url" &&
  echo "$sha256  sdk.whl" | sha256sum -c - &&  # macOS: shasum -a 256 -c -
  unzip -j sdk.whl '*libop_uniffi_core.*' -d onepassword-lib
```

### Download at build time (opt-in)

```toml
[dependencies]
corteq-onepassword = { version = "0.4", features = ["download-sdk"] }
```

The build script then fetches the library from PyPI and checks its SHA256 checksum.
It needs network access to `pypi.org` and `files.pythonhosted.org`. The library stays
in your `target` directory, and the compiled binary looks for it at that path, so a
binary you copy elsewhere still needs `ONEPASSWORD_LIB_PATH`.

### Upgrading from 0.3

0.3 downloaded the library during every build that did not have it. To keep that
behavior, enable `download-sdk`.

## Authentication

This crate uses 1Password service account tokens. Personal account tokens are not supported.

### Environment Variable (Recommended)

```bash
export OP_SERVICE_ACCOUNT_TOKEN="ops_..."
```

```rust
let reader = OnePassword::from_env()?.read().await?;
```

or use `dotenvy`

```rust
    dotenvy::dotenv().ok();
```

### Explicit Token (Not recommended for production use!)

```rust
let reader = OnePassword::from_token("ops_...")?.read().await?;
```

## Secret References

Secrets are referenced using the `op://vault/item/field` format:

- `op://Production/Database/password` - Simple reference
- `op://Production/Database/admin/password` - Section-scoped reference

See https://developer.1password.com/docs/cli/secret-reference-syntax/

## API

### Single Secret

```rust
let api_key = reader.secret("op://prod/stripe/api-key").await?;
```

### Batch Resolution

```rust
let secrets = reader.secrets(&[
    "op://prod/db/host",
    "op://prod/db/user",
    "op://prod/db/pass",
]).await?;

let host = secrets[0].expose_secret();
let user = secrets[1].expose_secret();
let pass = secrets[2].expose_secret();
```

### Named Resolution

```rust
let secrets = reader.secrets_named(&[
    ("host", "op://prod/db/host"),
    ("user", "op://prod/db/user"),
    ("pass", "op://prod/db/pass"),
]).await?;

let host = secrets.get("host").unwrap().expose_secret();
```

## Writing Items

`read()` returns a read-only client. Use `write()` to get a client that can also create
and update items:

```rust
use corteq_onepassword::{CreateItemBuilder, FieldType, ItemCategory};

let writer = OnePassword::from_env()?.write().await?;

let item = writer
    .create_item(
        CreateItemBuilder::new("vault-id", "API key", ItemCategory::ApiCredential)
            .field("credential", "s3cret", FieldType::Concealed),
    )
    .await?;
```

## Sharing the Client

The client is thread-safe and can be shared via `Arc`:

```rust
use std::sync::Arc;

let reader = Arc::new(OnePassword::from_env()?.read().await?);

let reader1 = Arc::clone(&reader);
let reader2 = Arc::clone(&reader);

tokio::join!(
    async move { reader1.secret("op://vault/item/field1").await },
    async move { reader2.secret("op://vault/item/field2").await },
);
```

## Feature Flags

- `download-sdk` - Download the native library from PyPI at build time
- `blocking` - Enable synchronous API via `read_blocking()` and `write_blocking()`
- `tracing` - Enable tracing spans for observability

```toml
[dependencies]
corteq-onepassword = { version = "0.4", features = ["blocking"] }
```

## Platform Support

| Platform | Architecture | Status                   |
| -------- | ------------ | ------------------------ |
| Linux    | x86_64       | ✅ Supported             |
| Linux    | aarch64      | ✅ Supported             |
| macOS    | x86_64       | ✅ Supported (macOS 14+) |
| macOS    | aarch64      | ✅ Supported (macOS 14+) |
| Windows  | -            | ❌ Not supported         |
| Alpine   | -            | ❌ Not supported (musl)  |

The macOS libraries of 1Password SDK 0.5.0 declare macOS 14.0 as their minimum
version (SDK 0.3.2: macOS 11.3).

## Library Lookup

At runtime the crate looks for the native library in this order:

1. **`ONEPASSWORD_LIB_PATH`** - Path set by environment variable
2. **Bundled libraries** - `src/libs/{platform}/` in a checkout with Git LFS
3. **Build output directory** - Filled by the `download-sdk` feature
4. **`/usr/local/lib`, `/usr/lib`** - Only with `ONEPASSWORD_ALLOW_SYSTEM_LIB=1`

### Bundled Libraries (Git LFS)

This repository includes pre-downloaded libraries for all supported platforms in `src/libs/`:

```
src/libs/
├── linux-x86_64/libop_uniffi_core.so      (~30MB)
├── linux-aarch64/libop_uniffi_core.so     (~27MB)
├── macos-x86_64/libop_uniffi_core.dylib   (~28MB)
└── macos-aarch64/libop_uniffi_core.dylib  (~26MB)
```

These files are tracked with **Git LFS** due to their size. After cloning:

```bash
git lfs pull  # Download the actual library files
```

**Why bundle libraries?**

- **crates.io size limit**: crates.io enforces a 10MB limit per crate, so we can't include libraries there
- **Offline builds**: No network access required when using bundled libraries
- **Build reproducibility**: Known library versions with verified checksums

### Refreshing Bundled Libraries

To update the bundled libraries (e.g., for a new SDK version):

```bash
./scripts/download-libs.sh
```

This script fetches all 4 platform libraries from PyPI with SHA256 verification.

## Security

- Tokens wrapped in `SecretString` and zeroized on drop
- Secrets never appear in logs or error messages
- Debug implementations redact sensitive data
- No network access at build time unless you enable `download-sdk`, which checks the
  download against PyPI's SHA256 checksum

## Error Handling

All errors are typed and implement `std::error::Error`:

```rust
use corteq_onepassword::Error;

match reader.secret("op://vault/item/field").await {
    Ok(secret) => { /* use secret */ },
    Err(Error::SecretNotFound { reference }) => {
        eprintln!("Secret not found: {}", reference);
    },
    Err(Error::AccessDenied { vault }) => {
        eprintln!("Access denied to vault: {}", vault);
    },
    Err(e) => {
        eprintln!("Error: {}", e);
    }
}
```

`Error` is `#[non_exhaustive]`, so keep a wildcard arm.

### A dead token is not an outage

Failures reported by 1Password are classified by cause. A revoked token and an
unreachable 1Password need opposite reactions, and they never share a variant:

| Cause                                                 | Variant                | `is_auth_error()` | `is_retriable()` |
| ----------------------------------------------------- | ---------------------- | :---------------: | :--------------: |
| Token revoked, deleted, expired or otherwise rejected | `AuthenticationFailed` |        yes        |        no        |
| Token cannot be parsed                                | `InvalidToken`         |        yes        |        no        |
| No permission for the vault                           | `AccessDenied`         |        yes        |        no        |
| 1Password could not be reached (DNS, TLS, timeout)    | `NetworkError`         |        no         |       yes        |
| 1Password answered with a server error (HTTP 5xx)     | `ServiceUnavailable`   |        no         |       yes        |
| 1Password throttled the request (HTTP 429)            | `RateLimited`          |        no         |       yes        |

```rust
match reader.secret("op://vault/item/field").await {
    Ok(secret) => { /* use secret */ },
    // The token will not start working again: rotate it, do not retry.
    Err(e) if e.is_auth_error() => alert_and_stop(e),
    // Temporary: retry with backoff. Back off longer for `RateLimited`.
    Err(e) if e.is_retriable() => retry_later(e),
    Err(e) => fail(e),
}
```

The same classification applies to `read()` and `write()`.

A vault the service account cannot see looks like a vault that does not exist,
so a missing vault permission can surface as `SecretNotFound` instead of
`AccessDenied`.

## Async Behavior

The 1Password SDK does its network I/O synchronously and waits up to 30 seconds
for an answer. `read()`, `write()`, `secret()`, `secrets()` and `secrets_named()` run
those calls on a blocking thread (Tokio's blocking pool), so awaiting them
never stalls your async executor, including a single-threaded one.

Dropping one of these futures does not interrupt an SDK call that is already
in flight: it finishes on its thread and the result is discarded. Calls on one
client run one at a time.

## Troubleshooting

### "Could not find libop_uniffi_core.so"

This error occurs when the native library cannot be located at runtime.

**Solutions:**

1. **Set the path** - Point `ONEPASSWORD_LIB_PATH` at the library, see
   [The native library](#the-native-library)
2. **Or download it at build time** - Enable the `download-sdk` feature

### Build Script Download Failed

This only applies with `download-sdk`.

1. Check if PyPI is accessible: `curl -I https://pypi.org/pypi/onepassword-sdk/json`
2. If the build cannot reach it, set `ONEPASSWORD_SKIP_DOWNLOAD=1` and provide the
   library at runtime via `ONEPASSWORD_LIB_PATH`

## License

[MIT](LICENSE).

The 1Password SDK Core library that this crate loads is made by 1Password and is not
covered by this license. 1Password publishes it in the
[`onepassword-sdk`](https://pypi.org/project/onepassword-sdk/) package, which is
also MIT licensed.

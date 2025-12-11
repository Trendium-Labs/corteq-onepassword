# corteq-onepassword

Secure 1Password SDK wrapper for Rust applications. Provides a safe, ergonomic interface to 1Password secrets using FFI bindings to the official 1Password SDK Core library.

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
    // Create client from OP_SERVICE_ACCOUNT_TOKEN environment variable
    let client = OnePassword::from_env()?
        .integration("my-app", "1.0.0")
        .connect()
        .await?;

    // Resolve a secret
    let api_key = client.secret("op://vault/item/api-key").await?;

    // Use the secret (expose only when needed)
    println!("API key length: {}", api_key.expose_secret().len());

    Ok(())
}
```

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
corteq-onepassword = "0.1"
```

## Authentication

This crate uses 1Password service account tokens. Personal account tokens are not supported.

### Environment Variable (Recommended)

```bash
export OP_SERVICE_ACCOUNT_TOKEN="ops_..."
```

```rust
let client = OnePassword::from_env()?.connect().await?;
```

### Explicit Token

```rust
let client = OnePassword::from_token("ops_...")
    .connect()
    .await?;
```

## Secret References

Secrets are referenced using the `op://vault/item/field` format:

- `op://Production/Database/password` - Simple reference
- `op://Production/Database/admin/password` - Section-scoped reference

## API

### Single Secret

```rust
let api_key = client.secret("op://prod/stripe/api-key").await?;
```

### Batch Resolution

```rust
let secrets = client.secrets(&[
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
let secrets = client.secrets_named(&[
    ("host", "op://prod/db/host"),
    ("user", "op://prod/db/user"),
    ("pass", "op://prod/db/pass"),
]).await?;

let host = secrets.get("host").unwrap().expose_secret();
```

## Sharing the Client

The client is thread-safe and can be shared via `Arc`:

```rust
use std::sync::Arc;

let client = Arc::new(OnePassword::from_env()?.connect().await?);

let client1 = Arc::clone(&client);
let client2 = Arc::clone(&client);

tokio::join!(
    async move { client1.secret("op://vault/item/field1").await },
    async move { client2.secret("op://vault/item/field2").await },
);
```

## Feature Flags

- `blocking` - Enable synchronous API via `connect_blocking()`
- `tracing` - Enable tracing spans for observability

```toml
[dependencies]
corteq-onepassword = { version = "0.1", features = ["blocking"] }
```

## Platform Support

| Platform | Architecture | Status |
|----------|--------------|--------|
| Linux    | x86_64       | ✅ Supported |
| Linux    | aarch64      | ✅ Supported |
| macOS    | x86_64       | ✅ Supported |
| macOS    | aarch64      | ✅ Supported |
| Windows  | -            | ❌ Not supported |
| Alpine   | -            | ❌ Not supported (musl) |

## Security

- Tokens wrapped in `SecretString` and zeroized on drop
- Secrets never appear in logs or error messages
- Debug implementations redact sensitive data
- Native library verified via SHA256 checksum at build time

## Error Handling

All errors are typed and implement `std::error::Error`:

```rust
use corteq_onepassword::Error;

match client.secret("op://vault/item/field").await {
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

## License

MIT OR Apache-2.0

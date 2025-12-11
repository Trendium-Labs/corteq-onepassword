FROM mcr.microsoft.com/devcontainers/rust:1-1-bookworm

# Include lld linker to improve build times either by using environment variable
# RUSTFLAGS="-C link-arg=-fuse-ld=lld" or with Cargo's configuration file (i.e see .cargo/config.toml).
RUN apt-get update && export DEBIAN_FRONTEND=noninteractive \
    && apt-get -y install clang lld postgresql-client \
    libssl-dev pkg-config \
    && apt-get autoremove -y && apt-get clean -y \
    && rm -rf /var/lib/apt/lists/*

# Fix cargo registry permissions for the vscode user
RUN chown -R vscode:vscode /usr/local/cargo
USER vscode

# Set environment variables to use system OpenSSL
ENV OPENSSL_NO_VENDOR=1
ENV PKG_CONFIG_ALLOW_CROSS=1

RUN cargo install fnm
RUN cargo install sqlx-cli --no-default-features --features postgres
RUN cargo install grcov
RUN cargo install cargo-watch

#!/bin/bash

# License Server Development Environment Setup Script
# This script runs once when the devcontainer is first created

set -e

echo "🚀 Setting up Server development environment..."

# Wait for PostgreSQL to be ready
echo "⏳ Waiting for PostgreSQL to be ready..."
while ! pg_isready -h localhost -U postgres; do
    sleep 1
done
echo "✅ PostgreSQL is ready!"

# Install SQLx CLI if not already present
if ! command -v sqlx &> /dev/null; then
    echo "📦 Installing SQLx CLI..."
    cargo install sqlx-cli --no-default-features --features postgres
else
    echo "✅ SQLx CLI already installed"
fi

# Install grcov
if ! command -v grcov &> /dev/null; then
    echo "📦 Installing grcov..."
    cargo install grcov
else
    echo "✅ grcov already installed"
fi

# Run database migrations
echo "🏗️  Running database migrations..."
sqlx migrate run

echo "✅ Development environment setup complete!"

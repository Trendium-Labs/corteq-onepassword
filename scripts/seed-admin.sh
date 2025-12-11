#!/bin/bash
# Admin Account Seeder Script
# Creates a super admin account with randomly generated credentials

set -e

echo "🌱 Running Admin Account Seeder"
echo "================================"
echo ""

# Check if we're in the right directory
if [ ! -f "Cargo.toml" ]; then
    echo "❌ Error: Must be run from project root directory"
    exit 1
fi

# Check if DATABASE_URL is set
if [ -z "$DATABASE_URL" ]; then
    echo "❌ Error: DATABASE_URL environment variable not set"
    echo "   Please set it in your .env file or environment"
    exit 1
fi

# Build and run the seeder
echo "🔨 Building seeder..."
cargo build --bin seed-admin --release

echo ""
echo "🚀 Running seeder..."
echo ""

cargo run --bin seed-admin --release

echo ""
echo "✅ Seeder completed"

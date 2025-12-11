#!/bin/bash
set -e

echo "Setting up database for RRP Base..."

# Load environment variables
if [ -f .env ]; then
    export $(cat .env | grep -v '^#' | xargs)
else
    echo "Error: .env file not found. Please copy .env.example to .env"
    exit 1
fi

# Extract database name from DATABASE_URL
DB_NAME=$(echo $DATABASE_URL | sed 's/.*\/\([^?]*\).*/\1/')

echo "Database name: $DB_NAME"

# Create database if it doesn't exist
echo "Creating database if not exists..."
psql -U postgres -h db -tc "SELECT 1 FROM pg_database WHERE datname = '$DB_NAME'" | grep -q 1 || psql -U postgres -h db -c "CREATE DATABASE $DB_NAME"

# Run migrations
echo "Running migrations..."
sqlx migrate run

echo "Database setup complete!"

# Create a test tenant
echo ""
echo "Creating test tenant..."
psql $DATABASE_URL -c "
INSERT INTO tenants (subdomain, name, tier)
VALUES ('test', 'Test Tenant', 'standard')
ON CONFLICT (subdomain) DO NOTHING;
" && echo "Test tenant 'test' created (or already exists)"

echo ""
echo "Setup complete! You can now run the server with:"
echo "  cargo run --bin server"

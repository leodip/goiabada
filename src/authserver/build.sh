#!/bin/bash

echo "Building Goiabada Auth Server..."

# Build Tailwind CSS
bash "$(dirname "$0")/build-css.sh" || exit 1

# Clean previous build
echo "Cleaning previous build..."
rm -f ./tmp/goiabada-authserver

# Build Go binary
echo "Building Go binary..."
go build -buildvcs=false -o ./tmp/goiabada-authserver ./cmd/goiabada-authserver
if [ $? -ne 0 ]; then
    echo "Failed to build Go binary"
    exit 1
fi

echo "Build completed successfully!"
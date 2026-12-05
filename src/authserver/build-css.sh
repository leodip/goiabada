#!/bin/bash
set -euo pipefail

echo "Building Tailwind CSS..."
if ! tailwindcss -i ./web/tailwindcss/input.css -o ./web/static/main.css; then
    echo "Failed to build Tailwind CSS"
    exit 1
fi

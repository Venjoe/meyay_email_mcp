#!/usr/bin/env bash
set -euo pipefail

# Generates a 32-byte random key encoded as base64 for CREDENTIALS_MASTER_KEY (AES-256-GCM).
if command -v openssl >/dev/null 2>&1; then
  openssl rand -base64 32
else
  node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"
fi

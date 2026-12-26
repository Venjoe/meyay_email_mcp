#!/usr/bin/env node
/** Prints a random 32-byte key in base64 for CREDENTIALS_MASTER_KEY (AES-256-GCM). */
import crypto from 'node:crypto';

console.log(crypto.randomBytes(32).toString('base64'));

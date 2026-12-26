#!/usr/bin/env node
import crypto from 'node:crypto';

/**
 * Generates a high-entropy Bearer token for an MCP client and its SHA-256 hash.
 * Put ONLY tokenSha256 in config/clients.json; give the raw token to the target agent/bot.
 */
const label = process.argv[2] ?? 'client';
const rawToken = `emcp_${crypto.randomBytes(32).toString('base64url')}`;
const tokenSha256 = crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');

console.log(JSON.stringify({
  clientHint: label,
  bearerToken: rawToken,
  tokenSha256,
  note: 'Store bearerToken in the agent secret store ONLY. Save tokenSha256 in config/clients.json.',
}, null, 2));

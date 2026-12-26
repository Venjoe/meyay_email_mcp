import fs from 'node:fs';
import { parseEnv } from 'node:util';

/**
 * Reads settings from ENV_FILE_PATH, or from .env in the working directory if there is one. Variables
 * that are already set win. In the container Docker Compose has passed them in, and a mounted .env is
 * only written to. scripts/load-env.mjs is a copy for scripts that must run without a build.
 */
export function loadEnvFile(): void {
  if (process.env.DOCKER_CONTAINER === 'true') return;
  const configured = process.env.ENV_FILE_PATH?.trim();
  const file = configured || './.env';
  // Without a configured file the defaults could mean another database, so that must not pass unnoticed
  if (!configured && !fs.existsSync(file)) return;
  const bytes = fs.readFileSync(file);
  // Windows PowerShell saves UTF-16
  const text = bytes[0] === 0xff && bytes[1] === 0xfe ? bytes.toString('utf16le') : bytes.toString('utf8');
  for (const [name, value] of Object.entries(parseEnv(text.replace(/^\ufeff/, '')))) {
    process.env[name] ??= value;
  }
}

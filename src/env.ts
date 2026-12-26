import fs from 'node:fs';
import { parseEnv } from 'node:util';
import { enterHome, isFile } from './home.js';

/** Also reads UTF-16, in which Windows PowerShell saves files, and drops a byte order mark. */
export function readEnvText(file: string): string {
  const bytes = fs.readFileSync(file);
  const text = bytes[0] === 0xff && bytes[1] === 0xfe ? bytes.toString('utf16le') : bytes.toString('utf8');
  return text.replace(/^\ufeff/, '');
}

/**
 * Enters the home folder and reads settings from ENV_FILE_PATH, or from .env there if there is one. Variables
 * that are already set win. In the container Docker Compose has passed them in, and a mounted .env is
 * only written to. scripts/load-env.mjs does the same for scripts that must run without a build.
 */
export function loadEnvFile(): void {
  if (process.env.DOCKER_CONTAINER === 'true') return;
  enterHome();
  const configured = process.env.ENV_FILE_PATH?.trim();
  const file = configured || './.env';
  // Without a configured file the defaults could mean another database, so that must not pass unnoticed
  if (!configured && !isFile(file)) return;
  for (const [name, value] of Object.entries(parseEnv(readEnvText(file)))) process.env[name] ??= value;
  // Changes are saved to ENV_FILE_PATH, so it must not name another file than the one just read.
  // One that does not exist is harmless, such as /app/.env outside the container
  const named = process.env.ENV_FILE_PATH?.trim();
  if (named && named !== file && fs.existsSync(named) && fs.realpathSync.native(named) !== fs.realpathSync.native(file)) {
    throw new Error(`${file} sets ENV_FILE_PATH to ${named}, which would not be read. Set ENV_FILE_PATH in the environment instead.`);
  }
}

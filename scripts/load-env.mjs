/** Reads .env like src/env.ts, for scripts that must run without a build. */
import fs from 'node:fs';
import { parseEnv } from 'node:util';

if (process.env.DOCKER_CONTAINER !== 'true') {
  const configured = process.env.ENV_FILE_PATH?.trim();
  const file = configured || './.env';
  if (configured || fs.existsSync(file)) {
    const bytes = fs.readFileSync(file);
    const text = bytes[0] === 0xff && bytes[1] === 0xfe ? bytes.toString('utf16le') : bytes.toString('utf8');
    for (const [name, value] of Object.entries(parseEnv(text.replace(/^\ufeff/, '')))) {
      process.env[name] ??= value;
    }
  }
}

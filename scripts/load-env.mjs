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
    const named = process.env.ENV_FILE_PATH?.trim();
    if (named && named !== file && fs.existsSync(named) && fs.realpathSync.native(named) !== fs.realpathSync.native(file)) {
      console.error(`Error: ${file} sets ENV_FILE_PATH to ${named}, which would not be read. Set ENV_FILE_PATH in the environment instead.`);
      process.exit(1);
    }
  }
}

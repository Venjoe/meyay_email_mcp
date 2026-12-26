/** Enters the home folder and reads .env like src/home.ts and src/env.ts, for scripts that must run without a build. */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseEnv } from 'node:util';

const PATH_SETTINGS = ['ENV_FILE_PATH', 'ACCOUNTS_CONFIG_PATH', 'CLIENTS_CONFIG_PATH', 'SQLITE_DB_PATH', 'CREDENTIALS_FILE_PATH'];
const OWN_SETTING = /^\s*(export\s+)?(CREDENTIALS_MASTER_KEY|ACCOUNTS_CONFIG_PATH|CLIENTS_CONFIG_PATH|SQLITE_DB_PATH|CREDENTIALS_FILE_PATH|HOTMAIL_CLIENT_ID)\s*=/im;

const dependsOnFolder = (value) =>
  !path.isAbsolute(value) || (process.platform === 'win32' && path.parse(value).root.length === 1);

const isFile = (file) => fs.statSync(file, { throwIfNoEntry: false })?.isDirectory() === false;

function readEnvText(file) {
  const bytes = fs.readFileSync(file);
  const text = bytes[0] === 0xff && bytes[1] === 0xfe ? bytes.toString('utf16le') : bytes.toString('utf8');
  return text.replace(/^\ufeff/, '');
}

function resolveHome() {
  const chosen = process.env.EMAIL_MCP_HOME?.trim();
  if (chosen) return path.resolve(chosen);
  if (
    process.env.ENV_FILE_PATH?.trim() ||
    PATH_SETTINGS.some((name) => process.env[name]?.trim() && dependsOnFolder(process.env[name].trim())) ||
    fs.existsSync('config/accounts.json') ||
    fs.existsSync('data/email-mcp.db') ||
    // Reading a pipe here would leave nothing to load
    fs.statSync('.env', { throwIfNoEntry: false })?.isFIFO() ||
    (isFile('.env') && OWN_SETTING.test(readEnvText('.env')))
  ) {
    return process.cwd();
  }
  const user = os.homedir();
  const parent = {
    win32: process.env.LOCALAPPDATA || path.join(user, 'AppData', 'Local'),
    darwin: path.join(user, 'Library', 'Application Support'),
  }[process.platform] ?? (process.env.XDG_DATA_HOME || path.join(user, '.local', 'share'));
  const home = path.join(parent, 'email-mcp-server');
  // Without any deployment, for example on another computer, the scripts work in the current folder
  return fs.existsSync(home) ? home : process.cwd();
}

if (process.env.DOCKER_CONTAINER !== 'true') {
  process.chdir(resolveHome());
  const configured = process.env.ENV_FILE_PATH?.trim();
  const file = configured || './.env';
  if (configured || isFile(file)) {
    for (const [name, value] of Object.entries(parseEnv(readEnvText(file)))) process.env[name] ??= value;
    const named = process.env.ENV_FILE_PATH?.trim();
    if (named && named !== file && fs.existsSync(named) && fs.realpathSync.native(named) !== fs.realpathSync.native(file)) {
      console.error(`Error: ${file} sets ENV_FILE_PATH to ${named}, which would not be read. Set ENV_FILE_PATH in the environment instead.`);
      process.exit(1);
    }
  }
}

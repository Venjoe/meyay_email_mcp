import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { readEnvText } from './env.js';

const FOLDER = 'email-mcp-server';
const PATH_SETTINGS = ['ENV_FILE_PATH', 'ACCOUNTS_CONFIG_PATH', 'SQLITE_DB_PATH', 'CREDENTIALS_FILE_PATH'];
/** Settings that tell a .env file of this server from one of another project. */
const OWN_SETTING = /^\s*(export\s+)?(CREDENTIALS_MASTER_KEY|ACCOUNTS_CONFIG_PATH|SQLITE_DB_PATH|CREDENTIALS_FILE_PATH)\s*=/im;

function isDeployment(dir: string): boolean {
  if (['config/accounts.json', 'data/email-mcp.db'].some((file) => fs.existsSync(path.join(dir, file)))) return true;
  const envFile = path.join(dir, '.env');
  return fs.existsSync(envFile) && OWN_SETTING.test(readEnvText(envFile));
}

/** The standard place for an application's data on this system. */
function defaultHome(): string {
  const user = os.homedir();
  if (process.platform === 'win32') return path.join(process.env.LOCALAPPDATA || path.join(user, 'AppData', 'Local'), FOLDER);
  if (process.platform === 'darwin') return path.join(user, 'Library', 'Application Support', FOLDER);
  return path.join(process.env.XDG_DATA_HOME || path.join(user, '.local', 'share'), FOLDER);
}

/**
 * The folder with .env, config/, data/ and certs/: EMAIL_MCP_HOME, or the working directory if it holds
 * a deployment or the environment says where the files are, or else the user's folder for application data.
 * scripts/load-env.mjs follows the same rules.
 */
export function resolveHome(): string {
  const chosen = process.env.EMAIL_MCP_HOME?.trim();
  if (chosen) return path.resolve(chosen);
  if (PATH_SETTINGS.some((name) => process.env[name]?.trim()) || isDeployment(process.cwd())) return process.cwd();
  return defaultHome();
}

/** Makes the home folder the working directory, to which all relative paths in the settings refer. */
export function enterHome(): void {
  const home = resolveHome();
  if (!fs.existsSync(home)) {
    throw new Error(
      `No settings found: ${home} does not exist. Create it with the CLI command \`init\`, ` +
        'start from the folder of an existing deployment, or set EMAIL_MCP_HOME.'
    );
  }
  process.chdir(home);
}

/** Creates what is missing in the home folder and returns the folder and the new files. */
export function initHome(): { home: string; created: string[] } {
  const home = resolveHome();
  const envFile = path.join(home, '.env');
  if (!fs.existsSync(envFile) && fs.existsSync(path.join(home, 'data/credentials.enc'))) {
    throw new Error(
      `${home} has stored credentials but no .env. Restore .env with the CREDENTIALS_MASTER_KEY that encrypted them, ` +
        'or remove data/credentials.enc to sign in to all mailboxes again.'
    );
  }
  for (const dir of ['config', 'data', 'certs']) fs.mkdirSync(path.join(home, dir), { recursive: true, mode: 0o700 });
  const files = {
    '.env':
      '# See .env.example for all settings. Relative paths start at this folder.\n' +
      'BIND_IP=127.0.0.1\nPORT=3840\n' +
      '# Encrypts the stored mail credentials. Keep a copy in a password manager.\n' +
      `CREDENTIALS_MASTER_KEY=${crypto.randomBytes(32).toString('base64')}\n`,
    'config/accounts.json': '{\n  "accounts": []\n}\n',
  };
  const created = Object.entries(files).filter(([name, content]) => {
    if (fs.existsSync(path.join(home, name))) return false;
    fs.writeFileSync(path.join(home, name), content, { mode: 0o600, flag: 'wx' });
    return true;
  });
  return { home, created: created.map(([name]) => name) };
}

/** Everyone, all users of the computer, everybody who signed in, and guests, as Windows abbreviates them. */
const OTHERS_MAY = /\(A;[^;)]*;[^;)]*;[^;)]*;[^;)]*;(WD|BU|AU|BG|IU)\)/;

/** Windows ignores file modes. icacls writes the permissions in a form that does not depend on the language. */
function windowsOthersMay(file: string): boolean {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-acl-'));
  try {
    const list = path.join(dir, 'acl');
    const { status } = spawnSync('icacls', [file, '/save', list, '/q'], { stdio: 'ignore', windowsHide: true });
    return status === 0 && OTHERS_MAY.test(fs.readFileSync(list, 'utf16le'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Private files and folders in `home` that other users of the computer can open. */
export function findExposedFiles(home: string): string[] {
  const isExposed = (file: string) =>
    process.platform === 'win32' ? windowsOthersMay(file) : (fs.statSync(file).mode & 0o044) !== 0;
  return ['.env', 'data', 'certs'].filter((name) => {
    const file = path.join(home, name);
    return fs.existsSync(file) && isExposed(file);
  });
}

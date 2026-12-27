import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseEnv } from 'node:util';
import { readEnvText } from './env.js';

const FOLDER = 'meyay-email-mcp';
export const PATH_SETTINGS = ['ENV_FILE_PATH', 'ACCOUNTS_CONFIG_PATH', 'CLIENTS_CONFIG_PATH', 'SQLITE_DB_PATH', 'CREDENTIALS_FILE_PATH'];
/** Settings that tell a .env file of this server from one of another project. */
const OWN_SETTING = /^\s*(export\s+)?(CREDENTIALS_MASTER_KEY|ACCOUNTS_CONFIG_PATH|CLIENTS_CONFIG_PATH|SQLITE_DB_PATH|CREDENTIALS_FILE_PATH|HOTMAIL_CLIENT_ID)\s*=/im;

/** Some projects have a folder named .env. A named pipe, as password managers provide it, does count. */
export function isFile(file: string): boolean {
  return fs.statSync(file, { throwIfNoEntry: false })?.isDirectory() === false;
}

function isDeployment(dir: string): boolean {
  if (['config/accounts.json', 'data/email-mcp.db'].some((file) => fs.existsSync(path.join(dir, file)))) return true;
  const envFile = path.join(dir, '.env');
  // What is read from a pipe is gone, so the content is left for the one who loads the settings
  if (fs.statSync(envFile, { throwIfNoEntry: false })?.isFIFO()) return true;
  return isFile(envFile) && OWN_SETTING.test(readEnvText(envFile));
}

/** The standard place for an application's data on this system. */
export function defaultHome(): string {
  const user = os.homedir();
  if (process.platform === 'win32') return path.join(process.env.LOCALAPPDATA || path.join(user, 'AppData', 'Local'), FOLDER);
  if (process.platform === 'darwin') return path.join(user, 'Library', 'Application Support', FOLDER);
  return path.join(process.env.XDG_DATA_HOME || path.join(user, '.local', 'share'), FOLDER);
}

/** Whether a path leads to another place from another folder. On Windows \folder is on the current drive. */
function dependsOnFolder(value: string): boolean {
  return !path.isAbsolute(value) || (process.platform === 'win32' && path.parse(value).root.length === 1);
}

/**
 * The folder with .env, config/, data/ and certs/: EMAIL_MCP_HOME, or the working directory if it holds
 * a deployment or the environment has ENV_FILE_PATH or a path relative to it, or else the user's folder for application data.
 * scripts/load-env.mjs follows the same rules.
 */
export function resolveHome(): string {
  const chosen = process.env.EMAIL_MCP_HOME?.trim();
  if (chosen) return path.resolve(chosen);
  const paths = PATH_SETTINGS.map((name) => process.env[name]?.trim() ?? '').filter((value) => value);
  // The file that ENV_FILE_PATH names can have relative paths, which have always started at the working directory
  if (process.env.ENV_FILE_PATH?.trim() || paths.some(dependsOnFolder) || isDeployment(process.cwd())) return process.cwd();
  const home = defaultHome();
  // The environment alone can describe a whole deployment
  return paths.length > 0 && !fs.existsSync(home) ? process.cwd() : home;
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
  // The new files would not be the ones that the server reads
  const redirected = PATH_SETTINGS.filter((name) => process.env[name]?.trim());
  if (redirected.length > 0) {
    throw new Error(`init creates the standard files only. Unset ${redirected.join(', ')}, or create the files yourself.`);
  }
  const home = resolveHome();
  const envFile = path.join(home, '.env');
  const hasEnv = fs.existsSync(envFile);
  if (hasEnv && !isFile(envFile)) throw new Error(`${envFile} is a folder. Choose another place with EMAIL_MCP_HOME.`);
  if (!hasEnv && fs.existsSync(path.join(home, 'data/credentials.enc'))) {
    throw new Error(
      `${home} has stored credentials but no .env. Restore .env with the CREDENTIALS_MASTER_KEY that encrypted them, ` +
        'or remove data/credentials.enc to sign in to all mailboxes again.'
    );
  }
  // Even an empty value wins over .env
  if (!hasEnv && process.env.CREDENTIALS_MASTER_KEY !== undefined) {
    throw new Error('CREDENTIALS_MASTER_KEY is set in the environment and would win over the new key in .env. Unset it first.');
  }
  for (const dir of ['config', 'data', 'certs']) fs.mkdirSync(path.join(home, dir), { recursive: true, mode: 0o700 });
  // A pipe gives its content only once, to the server
  const readable = hasEnv && fs.statSync(envFile).isFile();
  const accounts = readable ? parseEnv(readEnvText(envFile)).ACCOUNTS_CONFIG_PATH?.trim() : undefined;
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
    // An existing .env can name another accounts file
    if (name === 'config/accounts.json' && accounts && path.resolve(home, accounts) !== path.join(home, name)) return false;
    fs.writeFileSync(path.join(home, name), content, { mode: 0o600, flag: 'wx' });
    return true;
  });
  return { home, created: created.map(([name]) => name) };
}

/** Everyone, all users of the computer or domain, everybody who signed in, and guests, as Windows abbreviates them. */
const OTHERS_ALLOWED = /\(A;[^;)]*;([^;)]*);[^;)]*;[^;)]*;(?:WD|BU|DU|AU|BG|DG|IU)\)/g;

/** Rights are a number or a list of two-letter codes: file or generic, all or read, and CC for reading data. */
function includesRead(rights: string): boolean {
  if (rights.startsWith('0x')) return (BigInt(rights) & 0x90000001n) !== 0n;
  return (rights.match(/../g) ?? []).some((code) => ['FA', 'FR', 'GA', 'GR', 'CC'].includes(code));
}

/** Windows ignores file modes. icacls writes the permissions in a form that does not depend on the language. */
function windowsOthersMayRead(file: string): boolean {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'emcp-acl-'));
  try {
    const list = path.join(dir, 'acl');
    // By its full path: Windows looks for programs in the working directory first, where others may be able to write
    const icacls = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'icacls.exe');
    const { status } = spawnSync(icacls, [file, '/save', list, '/q'], { stdio: 'ignore', windowsHide: true });
    return status === 0 && [...fs.readFileSync(list, 'utf16le').matchAll(OTHERS_ALLOWED)].some(([, rights]) => includesRead(rights!));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Someone else needs the read permission, and the execute permission of all folders on the way. */
function posixOthersMayRead(file: string): boolean {
  const { root } = path.parse(file);
  const folders: number[] = [];
  for (let dir = path.dirname(file); dir !== root; dir = path.dirname(dir)) folders.push(fs.statSync(dir).mode);
  const { mode } = fs.statSync(file);
  return (mode & 0o044) !== 0 && folders.every((folder) => (folder & 0o011) !== 0);
}

/**
 * Private files and folders in `home`, and `others` that the settings name, which other users of the computer
 * can open. Failing to find out is not an error: this only serves a warning.
 */
export function findExposedFiles(home: string, others: string[] = []): string[] {
  const names = ['.env', 'data', 'certs', ...others.map((file) => path.relative(home, path.resolve(home, file)))];
  return [...new Set(names)].filter((name) => {
    try {
      const file = fs.realpathSync.native(path.resolve(home, name));
      return process.platform === 'win32' ? windowsOthersMayRead(file) : posixOthersMayRead(file);
    } catch {
      return false;
    }
  });
}

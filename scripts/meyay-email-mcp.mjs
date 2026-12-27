#!/usr/bin/env node
/** The command of the npm package: starts the server, stores mailbox sign-ins, or runs the admin CLI. */
const SCRIPTS = ['gmail-oauth', 'hotmail-oauth', 'imap-password', 'm365-account'];
const command = process.argv[2];

if (command === 'start') {
  await import('../dist/index.js');
} else if (SCRIPTS.includes(command)) {
  // Each script expects its own arguments first
  process.argv.splice(2, 1);
  await import(`./${command}.mjs`);
} else {
  await import('../dist/cli/admin.js');
}

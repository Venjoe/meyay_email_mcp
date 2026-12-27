#!/usr/bin/env node
/** The command of the npm package: starts the server, serves one client over stdio, or runs the admin CLI. */
const command = process.argv[2];

if (command === 'start') {
  await import('../dist/index.js');
} else if (command === 'stdio') {
  process.argv.splice(2, 1);
  await import('../dist/stdio.js');
} else if (command === 'm365-account') {
  process.argv.splice(2, 1);
  await import('./m365-account.mjs');
} else {
  await import('../dist/cli/admin.js');
}

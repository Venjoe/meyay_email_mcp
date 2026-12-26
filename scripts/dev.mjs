#!/usr/bin/env node
/** Recompiles and restarts the server when a source file changes. */
import { spawn, spawnSync } from 'node:child_process';

const tsc = ['node_modules/typescript/bin/tsc', '-p', 'tsconfig.json'];
const first = spawnSync(process.execPath, tsc, { stdio: 'inherit' });
if (first.status !== 0) process.exit(first.status ?? 1);

const children = [[...tsc, '--watch', '--preserveWatchOutput'], ['--watch', 'dist/index.js']].map((args) =>
  spawn(process.execPath, args, { stdio: 'inherit' })
);
let stopping = false;
const stop = () => {
  stopping = true;
  for (const child of children) {
    // Windows would end only the watcher and leave the server it started running
    if (process.platform === 'win32') spawnSync('taskkill', ['/T', '/F', '/PID', String(child.pid)], { stdio: 'ignore' });
    else child.kill();
  }
};
for (const child of children) {
  child.on('exit', (code) => {
    // Neither ends by itself, so this is a failure even with code 0
    if (stopping) return;
    process.exitCode = code || 1;
    stop();
  });
}
process.on('SIGINT', stop);
process.on('SIGTERM', stop);

#!/usr/bin/env node
/** Recompiles and restarts the server when a source file changes. */
import { spawn, spawnSync } from 'node:child_process';

const tsc = ['node_modules/typescript/bin/tsc', '-p', 'tsconfig.json'];
const first = spawnSync(process.execPath, tsc, { stdio: 'inherit' });
if (first.status !== 0) process.exit(first.status ?? 1);

const children = [[...tsc, '--watch', '--preserveWatchOutput'], ['--watch', 'dist/index.js']].map((args) =>
  spawn(process.execPath, args, { stdio: 'inherit' })
);
const stop = () => children.forEach((child) => child.kill());
for (const child of children) child.on('exit', stop);
process.on('SIGINT', stop);
process.on('SIGTERM', stop);

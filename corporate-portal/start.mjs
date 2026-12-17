import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const environment = join(root, '.env');
if (existsSync(environment)) process.loadEnvFile(environment);
const apiPort = process.env.PORTAL_API_PORT || '8005';
const uiPort = process.env.PORTAL_UI_PORT || '5175';

const processes = [
  spawn('node', ['src/server.js'], {
    cwd: join(root, 'backend'),
    stdio: 'inherit',
    env: { ...process.env, PORTAL_API_PORT: apiPort },
  }),
  spawn('node', ['node_modules/vite/bin/vite.js', '--port', uiPort, '--host', '127.0.0.1', '--strictPort'], {
    cwd: join(root, 'frontend'),
    stdio: 'inherit',
    env: { ...process.env, PORTAL_API_PORT: apiPort, PORTAL_UI_PORT: uiPort },
  }),
];

function shutdown(signal) {
  for (const proc of processes) {
    if (!proc.killed) proc.kill(signal);
  }
  process.exit(0);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
for (const proc of processes) {
  proc.on('exit', (code) => {
    if (code && code !== 0) shutdown('SIGTERM');
  });
}

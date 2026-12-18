import { spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const environment = join(root, '.env');
const shared = join(root, '..', '.env');
// Load only the integration key from Flask's configuration.
if (!process.env.CONTAINMENT_SHARED_SECRET && existsSync(shared)) {
  const key = parseEnv(readFileSync(shared, 'utf8')).CONTAINMENT_SHARED_SECRET;
  if (key?.length >= 32) process.env.CONTAINMENT_SHARED_SECRET = key;
}
if (existsSync(environment)) process.loadEnvFile(environment);
const { CONTAINMENT_SHARED_SECRET, PORTAL_ACCOUNT_PASSWORDS, PORTAL_APPROVED_SHARE_REFS,
  PORTAL_SESSION_SECRET, PORTAL_VAULT_KEY, ...uiEnv } = process.env;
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
    env: { ...uiEnv, PORTAL_API_PORT: apiPort, PORTAL_UI_PORT: uiPort },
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

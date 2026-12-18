import { createHash, randomBytes, scrypt, scryptSync, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

export const ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$/;
export const TOKEN = /^[a-f0-9]{64}$/;
const privilegeKeys = new Set([
  'role', 'isadmin', 'admin', 'permissions', 'scopes', 'department', 'employeeid',
  'clearance', 'clearancelevel', 'approved', 'bypass', 'authorizedrepositories',
]);
const identityHeaders = [
  'x-user-role', 'x-admin', 'x-employee-id', 'x-original-url', 'x-rewrite-url', 'x-forwarded-user',
];
const deriveKey = promisify(scrypt);

export function requestContext(req) {
  const ipAddress = (req.socket.remoteAddress || '127.0.0.1').replace(/^::ffff:/i, '');
  return {
    ipAddress, userAgent: (req.get('User-Agent') || '').slice(0, 512),
    location: 'Portal network', deviceManaged: false,
  };
}

export const isLoopback = (ip) => ip === '127.0.0.1' || ip === '::1';
export const tokenKey = (token) => createHash('sha256').update(token).digest('hex');

export function equalsSecret(left, right) {
  return timingSafeEqual(Buffer.from(tokenKey(left), 'hex'), Buffer.from(tokenKey(right), 'hex'));
}

export function passwordRecord(password) {
  const salt = randomBytes(16);
  return { salt, hash: scryptSync(password, salt, 64) };
}

export async function matchesPassword(password, { salt, hash }) {
  return timingSafeEqual(await deriveKey(password, salt, 64), hash);
}

export function tamperedFields(req) {
  const fields = identityHeaders.filter((header) => req.headers[header] !== undefined);
  const pending = [req.body, req.query];
  for (const value of pending) {
    if (!value || typeof value !== 'object') continue;
    for (const [key, child] of Object.entries(value)) {
      const parts = key.toLowerCase().split(/[.\[\]]+/);
      if (parts.some((part) => privilegeKeys.has(part.replace(/[-_]/g, '')))) fields.push(key.slice(0, 80));
      if (child && typeof child === 'object') pending.push(child);
    }
  }
  return [...new Set(fields)].slice(0, 16);
}

export function onlyFields(input, fields) {
  return input == null || (typeof input === 'object' && !Array.isArray(input) &&
    Object.keys(input).every((key) => fields.includes(key)));
}

export function rateLimiter(limit, periodMs) {
  const counters = new Map();
  const upkeep = setInterval(() => {
    for (const [key, value] of counters) if (value.until <= Date.now()) counters.delete(key);
  }, periodMs);
  upkeep.unref();
  return (key) => {
    const current = Date.now();
    let entry = counters.get(key);
    if (!entry || entry.until <= current) {
      entry = { count: 0, until: current + periodMs };
      counters.set(key, entry);
    }
    entry.count += 1;
    return { limited: entry.count > limit, first: entry.count === limit + 1,
      retry: Math.ceil((entry.until - current) / 1000) };
  };
}

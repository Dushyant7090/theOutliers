import { randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import cors from 'cors';
import express from 'express';
import { ANNOUNCEMENTS, DOCUMENTS, EMPLOYEES, MODULES, OVERVIEW_KPIS } from './data.js';
import { containmentSecret, emitTelemetry, forwardingStatus, getRecentTelemetry, toFtoCompatibleCsv } from './telemetry.js';

import {
  ID, TOKEN, equalsSecret, isLoopback, matchesPassword, onlyFields, passwordRecord,
  rateLimiter, requestContext, tamperedFields, tokenKey,
} from './security.js';

const app = express();
const PORT = Number(process.env.PORTAL_API_PORT || 8005);

app.disable('x-powered-by');
app.use((_req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
  });
  next();
});
const origins = new Set(['http://127.0.0.1:5175', 'http://localhost:5175']);
app.use((req, res, next) => {
  if (req.get('Origin') && !origins.has(req.get('Origin'))) return res.sendStatus(403);
  next();
});
app.use(cors({ origin: (origin, callback) => callback(null, origins.has(origin)) }));
app.use(express.json({ limit: '32kb' }));

// Fixture employee records define permissions. Credentials are provisioned separately.
const configured = JSON.parse(process.env.PORTAL_ACCOUNT_PASSWORDS || '{}');
const users = new Map(EMPLOYEES.map((emp) => {
  const password = configured[emp.employee_id];
  return [emp.email.toLowerCase(), { ...structuredClone(emp),
    password: typeof password === 'string' && password.length >= 12 ? passwordRecord(password) : null }];
}));
const invalidPassword = passwordRecord(randomBytes(32).toString('hex'));
const sessions = new Map();
const accountTokens = new Map();
const revokedTokens = new Map();
const lockedAccounts = new Map();
const loginFailures = new Map();
const loginLockFile = resolve(process.env.PORTAL_LOGIN_LOCK_FILE || './logs/login-locks.json');
const LOGIN_LOCK_ACTOR = 'Northstar Sign-In Policy';
const LOGIN_FAILURE_LIMIT = 3;
const usersById = new Map(Array.from(users.values(), (user) => [user.employee_id, user]));
try {
  for (const lock of JSON.parse(readFileSync(loginLockFile, 'utf8'))) {
    if (usersById.has(lock.employee_id)) lockedAccounts.set(lock.employee_id, lock);
  }
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}

function persistLoginLocks(exclude) {
  const locks = [...lockedAccounts.values()].filter((lock) =>
    lock.locked_by === LOGIN_LOCK_ACTOR && lock.employee_id !== exclude);
  mkdirSync(dirname(loginLockFile), { recursive: true });
  const temporary = loginLockFile + '.tmp';
  writeFileSync(temporary, JSON.stringify(locks), { mode: 0o600 });
  renameSync(temporary, loginLockFile);
}
const approvedShareRefs = new Set((process.env.PORTAL_APPROVED_SHARE_REFS || '').split(',').map((value) => value.trim()).filter(Boolean));

function sanitizeUser(user) {
  const { password, ...safe } = user;
  return safe;
}

function publicSession({ session_id, context }) {
  return { session_id, context: { ipAddress: context.ipAddress, location: context.location } };
}

const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const limitLogin = rateLimiter(15, 60_000);
const limitUnknownEmail = rateLimiter(LOGIN_FAILURE_LIMIT - 1, 5 * 60_000);
const limitApi = rateLimiter(150, 30_000);
const limitUnattributed = rateLimiter(12, 60_000);

function sameContext(session, req) {
  const current = requestContext(req);
  return session.context.ipAddress === current.ipAddress && session.userAgentHash === tokenKey(req.get('User-Agent') || '');
}

function auditDenial(req, vector, options = {}) {
  const context = requestContext(req);
  const session = options.session || req.portalSession;
  const user = options.user || req.portalUser;
  if (!user && limitUnattributed(context.ipAddress + ':' + vector).limited) return;
  emitTelemetry({
    user, session: { ...session, context }, event_type: options.eventType || 'privilege_escalation_attempt',
    action: req.method.toLowerCase(), resource: options.resource || req.path.slice(0, 300),
    resource_department: options.department || 'Shared', classification: options.classification || 'RESTRICTED',
    status: 'blocked', metadata: {
      vector, method: req.method, path: req.path.slice(0, 300), user_role: user?.role || null,
      ...options.metadata,
    },
  });
}

function bearer(req) {
  const value = req.get('Authorization');
  const match = /^Bearer ([a-f0-9]{64})$/.exec(value || '');
  return match && TOKEN.test(match[1]) ? tokenKey(match[1]) : null;
}

function requireAuth(req, res, next) {
  const key = bearer(req);
  const revoked = revokedTokens.get(key);
  if (revoked) {
    if (revoked.suspected && !lockedAccounts.has(revoked.employee_id)) {
      return res.status(401).json({ error: 'Session context changed. Sign in again.' });
    }
    if (!revoked.reported && req.path !== '/auth/session') {
      revoked.reported = true;
      auditDenial(req, 'token_manipulation_or_replay', {
        user: sameContext(revoked.session, req) ? usersById.get(revoked.employee_id) : null,
        session: revoked.session, eventType: 'unauthorized_access_attempt',
        metadata: { replayed_revoked_session: true },
      });
    }
    return respondLocked(res, lockedAccounts.get(revoked.employee_id) || revoked, lockedAccounts.has(revoked.employee_id));
  }
  const session = sessions.get(key);
  if (!session || session.expires <= Date.now()) {
    if (session) removeSession(key, session.employee_id);
    else if (req.get('Authorization')) auditDenial(req, 'token_manipulation_or_replay');
    return res.status(401).json({ error: 'Corporate session missing or expired.' });
  }
  const user = usersById.get(session.employee_id);
  if (!sameContext(session, req)) {
    auditDenial(req, 'session_hijack_suspected', {
      user, session, eventType: 'session_hijack_suspected',
      metadata: { ip_changed: session.context.ipAddress !== requestContext(req).ipAddress,
        user_agent_changed: session.userAgentHash !== tokenKey(req.get('User-Agent') || '') },
    });
    const lock = { employee_id: session.employee_id, reason: 'Session network or browser changed.' };
    revokedTokens.set(key, { ...lock, session, reported: true, suspected: true });
    removeSession(key, session.employee_id);
    return res.status(401).json({ error: 'Session context changed. Sign in again.' });
  }
  const locked = lockedAccounts.get(user.employee_id);
  if (locked) return respondLocked(res, locked);
  req.portalToken = key;
  req.portalSession = session;
  req.portalUser = user;
  next();
}

function inspectRequest(req, res, next) {
  const tampered = req.portalUser.is_admin ? [] : tamperedFields(req);
  if (tampered.length) {
    auditDenial(req, 'mass_assignment_or_header_tampering', { metadata: { tampered_fields: tampered } });
    return res.status(403).json({ error: 'Unexpected identity or privilege fields.' });
  }
  const invalidSegment = req.path.split('/').filter(Boolean).find((part) => {
    try { return !ID.test(decodeURIComponent(part)); }
    catch { return true; }
  });
  const invalidQuery = Object.entries(req.query).find(([key, value]) =>
    /^(?:id|.*[_-]id|.*Id)$/.test(key) && (typeof value !== 'string' || !ID.test(value)));
  if (invalidSegment || invalidQuery) {
    auditDenial(req, 'path_traversal_attempt', {
      eventType: 'unauthorized_access_attempt', metadata: { raw_input: String(invalidSegment || invalidQuery[1]).slice(0, 160) },
    });
    return res.status(403).json({ error: 'Invalid resource identifier.' });
  }
  next();
}

function requireAdmin(req, res, next) {
  if (req.portalUser.is_admin) return next();
  auditDenial(req, 'forced_browsing_admin_endpoint', { department: 'IT' });
  return res.status(403).json({ error: 'Administrator role required.' });
}

function checkLimit(req, res, next, limit, key) {
  const result = limit(key);
  if (!result.limited) return next();
  if (result.first) auditDenial(req, 'brute_force_or_enumeration', { eventType: 'brute_force_or_enumeration' });
  return res.set('Retry-After', String(result.retry)).status(429).json({ error: 'Too many requests. Try again shortly.' });
}

function respondLocked(res, lock, stillLocked = true) {
  return res.status(423).json({
    error: 'ACCOUNT_LOCKED',
    message: 'Access revoked. Your session was terminated by Security Operations (FTO).',
    employee_id: lock.employee_id, alert_id: lock.alert_id, reason: lock.reason,
    terminated_at: lock.locked_at, locked: stillLocked,
  });
}

function removeSession(token, employeeId) {
  sessions.delete(token);
  const tokens = accountTokens.get(employeeId);
  tokens?.delete(token);
  if (tokens?.size === 0) accountTokens.delete(employeeId);
}

function requireContainmentSecret(req, res, next) {
  const supplied = req.get('X-FTO-Containment-Secret') || '';
  const trusted = isLoopback(requestContext(req).ipAddress) && !req.get('Origin') && !req.get('Sec-Fetch-Site');
  if (trusted && containmentSecret && equalsSecret(supplied, containmentSecret)) return next();
  const key = bearer(req);
  const session = sessions.get(key) || revokedTokens.get(key)?.session;
  const attributable = session && session.expires > Date.now() && sameContext(session, req);
  auditDenial(req, req.path.toLowerCase() === '/unlock' ? 'containment_self_unlock_attempt' : 'containment_bypass_attempt', {
    user: attributable ? usersById.get(session.employee_id) : null, session: attributable ? session : null,
  });
  return res.status(403).json({ error: 'Containment service authentication required.' });
}

function hasModuleAccess(user, mod) {
  if (mod.id === 'overview') return true;
  if (user.is_admin) return true;
  if (mod.adminOnly) return false;
  if (mod.department !== user.department) return false;
  if (mod.acceptedRepositories) {
    return mod.acceptedRepositories.some((repo) => user.authorized_repositories.includes(repo));
  }
  return user.authorized_repositories.includes(mod.repository);
}

function hasDocumentAccess(user, doc) {
  if (user.is_admin) return true;
  const mod = MODULES[doc.module];
  if (mod?.adminOnly && !user.is_admin) return false;
  return user.department === doc.department && user.authorized_repositories.includes(doc.repository);
}

// Public liveness endpoint.
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'northstar-corporate-portal', port: PORT });
});

app.use('/api/internal/containment', requireContainmentSecret);
app.get('/api/internal/containment/status', (_req, res) => {
  res.json({
    telemetry: forwardingStatus(),
    active_sessions: Array.from(sessions.values()).filter((session) => session.expires > Date.now())
      .map(({ session_id, employee_id }) => ({ session_id, employee_id })),
    locked_accounts: [...lockedAccounts.values()],
  });
});

app.post('/api/internal/containment/lock', (req, res) => {
  const { employee_id, session_id, reason, alert_id, locked_by, revoke_all_sessions } = req.body || {};
  const user = usersById.get(employee_id);
  if (!user) return res.status(404).json({ error: 'Unknown employee.' });
  if (!onlyFields(req.body, ['employee_id', 'session_id', 'reason', 'alert_id', 'locked_by', 'revoke_all_sessions']) ||
      revoke_all_sessions !== true || ![reason, alert_id, locked_by].every(
    (value) => typeof value === 'string' && value.trim() && value.length <= 500
  ) || (session_id != null && typeof session_id !== 'string')) {
    return res.status(400).json({ error: 'A reason, alert, operator and full session revocation are required.' });
  }
  return res.json({ locked: true, ...lockAccount(user, { session_id, reason, alert_id, locked_by }) });
});

function lockAccount(user, { session_id, reason, alert_id, locked_by }) {
  const { employee_id } = user;
  const existing = lockedAccounts.get(employee_id);
  if (existing) return existing;
  const lock = { employee_id, employee_name: user.display_name, department: user.department,
    locked_at: new Date().toISOString(), reason, alert_id, locked_by, session_id: session_id || null };
  const tokens = [...(accountTokens.get(employee_id) || [])].filter((key) => {
    if (sessions.get(key).expires > Date.now()) return true;
    removeSession(key, employee_id);
    return false;
  });
  const terminated = tokens.map((token) => sessions.get(token));
  lock.terminated_sessions_count = terminated.length;
  lock.terminated_session_ids = terminated.map((session) => session.session_id);
  lockedAccounts.set(employee_id, lock);
  for (const token of tokens) {
    revokedTokens.set(token, { ...lock, session: sessions.get(token) });
    removeSession(token, employee_id);
  }
  if (locked_by === LOGIN_LOCK_ACTOR) persistLoginLocks();
  emitTelemetry({
    user,
    event_type: 'session_terminated_account_locked', action: 'lock', resource: '/security/containment',
    resource_department: user.department, status: 'contained',
    metadata: { ...lock, session_id: session_id || null },
  });
  return lock;
}

app.post('/api/internal/containment/unlock', (req, res) => {
  if (!onlyFields(req.body, ['employee_id'])) return res.status(400).json({ error: 'Invalid unlock fields.' });
  const user = usersById.get(req.body?.employee_id);
  if (!user) return res.status(404).json({ error: 'Unknown employee.' });
  const lock = lockedAccounts.get(user.employee_id);
  if (lock?.locked_by === LOGIN_LOCK_ACTOR) persistLoginLocks(user.employee_id);
  loginFailures.delete(user.employee_id);
  if (lockedAccounts.delete(user.employee_id)) {
    emitTelemetry({
      user, event_type: 'account_unlocked', action: 'unlock', resource: '/security/containment',
      resource_department: user.department, status: 'restored',
      metadata: { alert_id: lock.alert_id, session_id: lock.session_id },
    });
  }
  return res.json({ unlocked: true, employee_id: user.employee_id });
});

app.post('/api/auth/login', (req, res, next) =>
  checkLimit(req, res, next, limitLogin, requestContext(req).ipAddress), async (req, res, next) => {
  if (!onlyFields(req.body, ['email', 'password']) ||
      typeof req.body?.email !== 'string' || typeof req.body?.password !== 'string' ||
      req.body.email.length > 254 || req.body.password.length > 512) {
    return res.status(400).json({ error: 'Enter a corporate email and password.' });
  }
  const email = req.body.email.trim().toLowerCase();
  const password = req.body.password;
  const user = users.get(email);
  const tempSession = {
    session_id: `sess_${randomUUID().slice(0, 12)}`,
    email,
    employee_id: user?.employee_id,
    context: requestContext(req),
    userAgentHash: tokenKey(req.get('User-Agent') || ''),
    expires: Date.now() + SESSION_TTL_MS,
  };

  function blockedLogin(lock) {
    emitTelemetry({
      user, session: tempSession, event_type: 'blocked_login_locked_account', action: 'login',
      resource: '/sso/login', resource_department: user.department, status: 'blocked',
      metadata: { reason: lock.reason, alert_id: lock.alert_id,
        ...(lock.locked_by === LOGIN_LOCK_ACTOR ? { vector: 'brute_force_account_locked' } : {}) },
    });
    return respondLocked(res, lock);
  }
  const startingLock = user && lockedAccounts.get(user.employee_id);
  if (startingLock) return blockedLogin(startingLock);

  emitTelemetry({
    user: user || null,
    session: tempSession,
    event_type: 'auth_login_attempt',
    action: 'login',
    resource: '/sso/login',
    resource_department: user?.department || 'IT',
    classification: 'INTERNAL',
    status: 'success',
    metadata: { attempted_email: email },
  });

  let correct;
  try {
    correct = await matchesPassword(password, user?.password || invalidPassword);
  } catch (error) {
    return next(error);
  }
  const lock = user && lockedAccounts.get(user.employee_id);
  if (lock) return blockedLogin(lock);
  if (!correct || !user?.password) {
    emitTelemetry({
      user: user || null,
      session: tempSession,
      event_type: 'auth_login_failed',
      action: 'login',
      resource: '/sso/login',
      resource_department: user?.department || 'IT',
      classification: 'INTERNAL',
      status: 'failed',
      metadata: {
        attempted_email: email,
        reason: user ? 'invalid_password' : 'unknown_employee',
      },
    });
    if (!user) {
      const limit = limitUnknownEmail(email);
      if (limit.first) {
        emitTelemetry({
          session: tempSession, event_type: 'brute_force_unknown_email', action: 'login',
          resource: '/sso/login', status: 'blocked',
          metadata: { vector: 'brute_force_unknown_email', attempted_email: email, attempt_count: LOGIN_FAILURE_LIMIT },
        });
      }
      if (limit.limited) {
        return res.set('Retry-After', String(limit.retry)).status(429).json({ error: 'Too many sign-in attempts.' });
      }
    }
    if (user?.password) {
      const attempts = (loginFailures.get(user.employee_id) || 0) + 1;
      loginFailures.set(user.employee_id, attempts);
      if (attempts >= LOGIN_FAILURE_LIMIT) {
        const lock = lockAccount(user, {
          session_id: tempSession.session_id, alert_id: randomUUID(), locked_by: LOGIN_LOCK_ACTOR,
          reason: 'Three consecutive failed sign-ins. Security Operations must unlock the account.',
        });
        emitTelemetry({
          user, session: tempSession, event_type: 'brute_force_account_locked', action: 'login',
          resource: '/sso/login', resource_department: user.department, status: 'blocked',
          metadata: { vector: 'brute_force_account_locked', attempt_count: attempts, alert_id: lock.alert_id },
        });
        return respondLocked(res, lock);
      }
    }
    return res.status(401).json({ error: 'Invalid corporate email or password.' });
  }
  loginFailures.delete(user.employee_id);

  const token = randomBytes(32).toString('hex');
  const key = tokenKey(token);
  sessions.set(key, tempSession);
  if (!accountTokens.has(user.employee_id)) accountTokens.set(user.employee_id, new Set());
  accountTokens.get(user.employee_id).add(key);

  emitTelemetry({
    user,
    session: tempSession,
    event_type: 'auth_login_success',
    action: 'login',
    resource: '/sso/login',
    resource_department: user.department,
    classification: 'INTERNAL',
    status: 'success',
    metadata: { auth_method: 'corporate_sso', clearance_level: user.clearance_level },
  });

  res.json({
    token,
    session: publicSession(tempSession),
    user: sanitizeUser(user),
  });
});

// Every route registered below requires a live portal session, including future protected APIs.
app.use('/api', (req, res, next) => {
  const session = sessions.get(bearer(req));
  if (!session || session.expires <= Date.now() || !sameContext(session, req)) {
    return checkLimit(req, res, next, limitApi, 'anonymous:' + requestContext(req).ipAddress);
  }
  next();
});
app.use('/api', requireAuth, (req, res, next) =>
  checkLimit(req, res, next, limitApi, req.portalUser.employee_id), inspectRequest);
app.use(['/api/admin', '/api/iam', '/api/users', '/api/telemetry'], requireAdmin);
app.get('/api/auth/session', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({
    active: true,
    employee_id: req.portalUser.employee_id,
    session_id: req.portalSession.session_id,
    user: sanitizeUser(req.portalUser),
    session: publicSession(req.portalSession),
  });
});

app.post('/api/auth/logout', (req, res) => {
  if (!onlyFields(req.body, [])) return res.status(400).json({ error: 'Invalid sign-out fields.' });
  emitTelemetry({
    user: req.portalUser,
    session: req.portalSession,
    event_type: 'auth_logout',
    action: 'logout',
    resource: '/sso/logout',
    resource_department: req.portalUser.department,
    classification: 'INTERNAL',
    status: 'success',
  });
  removeSession(req.portalToken, req.portalUser.employee_id);
  res.json({ ok: true });
});

app.get('/api/me', (req, res) => {
  res.json({ user: sanitizeUser(req.portalUser), session: publicSession(req.portalSession) });
});

// Overview & directory endpoints
app.get('/api/overview', (req, res) => {
  emitTelemetry({
    user: req.portalUser,
    session: req.portalSession,
    event_type: 'page_view',
    action: 'read',
    resource: '/overview',
    resource_department: 'Shared',
    classification: 'INTERNAL',
    status: 'success',
  });
  const accessibleDocs = DOCUMENTS.filter((d) => hasDocumentAccess(req.portalUser, d)).map(({ content, ...meta }) => meta);
  res.json({
    kpis: OVERVIEW_KPIS,
    announcements: ANNOUNCEMENTS,
    recentDocuments: accessibleDocs.slice(0, 5),
    modules: Object.values(MODULES).filter((mod) => hasModuleAccess(req.portalUser, mod)),
  });
});

// Module access with strict RBAC + 403 unauthorized / privilege escalation telemetry
app.get('/api/modules/:moduleId', (req, res) => {
  const mod = Object.hasOwn(MODULES, req.params.moduleId) && MODULES[req.params.moduleId];
  if (!mod) {
    return res.status(404).json({ error: 'Workspace module not found.' });
  }

  if (!hasModuleAccess(req.portalUser, mod)) {
    const isEscalation = mod.adminOnly;
    emitTelemetry({
      user: req.portalUser,
      session: req.portalSession,
      event_type: isEscalation ? 'privilege_escalation_attempt' : 'unauthorized_access_attempt',
      action: isEscalation ? 'escalate' : 'read',
      resource: `/${mod.id}`,
      resource_department: mod.department,
      classification: mod.classification,
      status: 'blocked',
      metadata: {
        vector: isEscalation ? 'forced_browsing_admin_endpoint' : 'idor_object_access',
        method: req.method, path: req.path, user_role: req.portalUser.role,
        requested_resource_id: mod.id, target_department: mod.department, user_department: req.portalUser.department,
        required_repository: mod.repository,
        user_repositories: req.portalUser.authorized_repositories,
        admin_only: mod.adminOnly,
      },
    });
    return res.status(403).json({
      error: isEscalation
        ? 'Administrator privileges required to access the Admin & IAM Console.'
        : `Access restricted: ${mod.department} vault requires ${mod.repository} repository clearance.`,
      module: mod,
      code: isEscalation ? 'ADMIN_REQUIRED' : 'CROSS_DEPARTMENT_DENIED',
    });
  }

  emitTelemetry({
    user: req.portalUser,
    session: req.portalSession,
    event_type: 'page_view',
    action: 'read',
    resource: `/${mod.id}`,
    resource_department: mod.department,
    classification: mod.classification,
    status: 'success',
  });

  const docs = DOCUMENTS.filter((d) => d.module === mod.id && hasDocumentAccess(req.portalUser, d)).map(({ content, ...meta }) => meta);
  const directory = mod.id === 'hr'
    ? Array.from(users.values()).map(sanitizeUser)
    : undefined;
  res.json({ module: mod, documents: docs, directory });
});

// Measure the downloadable file, excluding JSON framing, previews and aborted responses.
function recordFileResponse(req, res, content, details) {
  if (req.method === 'HEAD') return;
  res.once('finish', () => {
    if (res.statusCode !== 200) return;
    emitTelemetry({
      ...details, user: req.portalUser, session: req.portalSession,
      status: 'success', bytes_transferred: Buffer.byteLength(content, 'utf8'),
    });
  });
}

// Document preview, download, bulk export, and external share
app.get('/api/documents/:docId', (req, res) => {
  const doc = DOCUMENTS.find((d) => d.id === req.params.docId);
  if (!doc) return res.status(404).json({ error: 'Document not found.' });

  if (!hasDocumentAccess(req.portalUser, doc)) {
    auditDenial(req, 'idor_object_access', {
      eventType: 'unauthorized_access_attempt', resource: doc.resource,
      department: doc.department, classification: doc.classification,
      metadata: { requested_resource_id: doc.id, target_department: doc.department,
        user_department: req.portalUser.department },
    });
    return res.status(403).json({ error: 'Access restricted to authorized department members.' });
  }

  emitTelemetry({
    user: req.portalUser,
    session: req.portalSession,
    event_type: 'document_viewed',
    action: 'read',
    resource: doc.resource,
    resource_department: doc.department,
    classification: doc.classification,
    status: 'success',
    bytes_transferred: Buffer.byteLength(doc.content, 'utf8'),
    metadata: { file_id: doc.file_id, title: doc.title },
  });
  res.json({ document: doc });
});

app.get('/api/documents/:docId/download', (req, res) => {
  const doc = DOCUMENTS.find((d) => d.id === req.params.docId);
  if (!doc) return res.status(404).json({ error: 'Document not found.' });

  if (!hasDocumentAccess(req.portalUser, doc)) {
    auditDenial(req, 'idor_object_access', {
      eventType: 'unauthorized_access_attempt', resource: doc.resource,
      department: doc.department, classification: doc.classification,
      metadata: { requested_resource_id: doc.id, target_department: doc.department,
        user_department: req.portalUser.department },
    });
    return res.status(403).json({ error: 'Access restricted to authorized department members.' });
  }

  recordFileResponse(req, res, doc.content, {
    event_type: 'document_downloaded',
    action: 'download',
    resource: doc.resource,
    resource_department: doc.department,
    classification: doc.classification,
    metadata: { file_id: doc.file_id, filename: doc.filename },
  });

  res.setHeader('Content-Type', `${doc.mime}; charset=utf-8`);
  res.setHeader('Content-Disposition', `attachment; filename="${doc.filename}"`);
  res.send(doc.content);
});

app.post('/api/modules/:moduleId/bulk-export', (req, res) => {
  if (!onlyFields(req.body, [])) return res.status(400).json({ error: 'Invalid export fields.' });
  const mod = Object.hasOwn(MODULES, req.params.moduleId) && MODULES[req.params.moduleId];
  if (!mod) return res.status(404).json({ error: 'Module not found.' });

  if (!hasModuleAccess(req.portalUser, mod)) {
    emitTelemetry({
      user: req.portalUser,
      session: req.portalSession,
      event_type: 'unauthorized_access_attempt',
      action: 'export',
      resource: `/${mod.id}/bulk-export.csv`,
      metadata: { vector: 'idor_object_access', requested_resource_id: mod.id,
        target_department: mod.department, user_department: req.portalUser.department },
      resource_department: mod.department,
      classification: mod.classification,
      status: 'blocked',
    });
    return res.status(403).json({ error: 'Bulk export denied: unauthorized department.' });
  }

  const docs = DOCUMENTS.filter((d) => d.module === mod.id && hasDocumentAccess(req.portalUser, d));
  const bundle = docs.map((d) => `=== ${d.filename} (${d.classification}) ===\n${d.content}`).join('\n\n');

  const filename = `${mod.id}-bulk-export.txt`;
  recordFileResponse(req, res, bundle, {
    event_type: 'bulk_export',
    action: 'export',
    resource: `/${mod.id}/${filename}`,
    resource_department: mod.department,
    classification: mod.classification,
    metadata: { filename, file_count: docs.length, file_ids: docs.map((d) => d.file_id), filenames: docs.map((d) => d.filename) },
  });

  res.json({
    filename,
    bytes_transferred: Buffer.byteLength(bundle, 'utf8'),
    file_count: docs.length,
    content: bundle,
  });
});

app.post('/api/documents/:docId/share', (req, res) => {
  const doc = DOCUMENTS.find((d) => d.id === req.params.docId);
  if (!doc) return res.status(404).json({ error: 'Document not found.' });
  if (!hasDocumentAccess(req.portalUser, doc)) {
    auditDenial(req, 'idor_object_access', {
      eventType: 'unauthorized_access_attempt', resource: doc.resource,
      department: doc.department, classification: doc.classification,
      metadata: { requested_resource_id: doc.id, target_department: doc.department,
        user_department: req.portalUser.department },
    });
    return res.status(403).json({ error: 'Access restricted to authorized department members.' });
  }

  if (!onlyFields(req.body, ['destination', 'justification', 'approval_ref']) ||
      Object.values(req.body || {}).some((value) => typeof value !== 'string' || value.length > 1024)) {
    return res.status(400).json({ error: 'Invalid share fields.' });
  }
  const destination = (req.body?.destination || '').trim().toLowerCase();
  const justification = String(req.body?.justification || '').trim();
  const approvalRef = String(req.body?.approval_ref || '').trim();
  if (!/^[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+$/.test(destination)) {
    return res.status(400).json({ error: 'Enter a valid external recipient email address.' });
  }

  const domain = destination.split('@')[1] || '';
  const isInternal = domain === 'fto.example' || domain.endsWith('.fto.example');
  const approved = approvedShareRefs.has(approvalRef);
  const blocked = !isInternal && !approved;

  emitTelemetry({
    user: req.portalUser,
    session: req.portalSession,
    event_type: 'external_transfer_attempt',
    action: 'export',
    resource: doc.resource,
    resource_department: doc.department,
    classification: doc.classification,
    status: blocked ? 'blocked' : 'success',
    bytes_transferred: 0,
    external_destination: isInternal ? null : destination,
    metadata: {
      file_id: doc.file_id, filename: doc.filename, requested_bytes: doc.bytes_transferred,
      destination_domain: domain,
      destination_type: isInternal ? 'internal' : 'external',
      approval_ref: approved,
      justification,
      policy_decision: blocked ? 'Blocked: no recognized approval for external transfer' : 'Permitted',
    },
  });

  if (blocked) {
    return res.status(403).json({
      error: `External transfer of ${doc.classification} asset to ${destination} blocked by DLP policy (missing approval reference).`,
    });
  }
  res.json({ ok: true, message: `Sharing request approved for ${destination}.` });
});

app.get('/api/admin/users', (req, res) => {
  emitTelemetry({ user: req.portalUser, session: req.portalSession, event_type: 'page_view',
    action: 'read', resource: '/admin/iam/users', resource_department: 'IT', classification: 'RESTRICTED' });
  res.json({ users: Array.from(users.values()).map(sanitizeUser) });
});

app.patch('/api/admin/users/:employeeId', (req, res) => {
  const target = usersById.get(req.params.employeeId);
  if (!target) return res.status(404).json({ error: 'Employee not found.' });
  const fields = req.body;
  const allowed = ['is_admin', 'clearance_level', 'authorized_repositories'];
  const repositories = new Set([...Object.values(MODULES).map((mod) => mod.repository), 'operations']);
  if (!fields || !onlyFields(fields, allowed) || Object.keys(fields).length === 0 ||
      ('is_admin' in fields && typeof fields.is_admin !== 'boolean') ||
      ('clearance_level' in fields && !['public', 'internal', 'confidential'].includes(fields.clearance_level)) ||
      ('authorized_repositories' in fields && (!Array.isArray(fields.authorized_repositories) ||
        fields.authorized_repositories.some((repo) => !repositories.has(repo))))) {
    return res.status(400).json({ error: 'Invalid permission fields.' });
  }
  for (const key of allowed) if (Object.hasOwn(fields, key)) target[key] = fields[key];
  emitTelemetry({
    user: req.portalUser,
    session: req.portalSession,
    event_type: 'page_view',
    action: 'write',
    resource: `/admin/iam/users/${target.employee_id}`,
    resource_department: 'IT',
    classification: 'RESTRICTED',
    status: 'success',
    metadata: { updated_employee: target.employee_id, is_admin: target.is_admin, clearance_level: target.clearance_level },
  });
  res.json({ user: sanitizeUser(target) });
});

app.get('/api/telemetry/events', (req, res) => {
  const requested = Number(req.query.limit || 80);
  if (!Number.isInteger(requested) || requested < 1) return res.status(400).json({ error: 'Invalid event limit.' });
  const limit = Math.min(200, requested);
  const all = getRecentTelemetry(limit);
  res.json({ events: all });
});

app.get('/api/telemetry/export', (req, res) => {
  const csv = toFtoCompatibleCsv();
  recordFileResponse(req, res, csv, { event_type: 'telemetry_exported',
    metadata: { filename: 'corporate-portal-telemetry.csv' },
    action: 'export', resource: '/admin/telemetry/export.csv', resource_department: 'IT', classification: 'RESTRICTED' });
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="corporate-portal-telemetry.csv"');
  res.send(csv);
});

app.use('/api', (_req, res) => res.status(404).json({ error: 'API endpoint not found.' }));
app.use((error, _req, res, next) => {
  if (res.headersSent) return next(error);
  if (error.status === 400 || error.status === 413) return res.status(error.status).json({ error: 'Invalid request body.' });
  res.status(500).json({ error: 'Portal request failed.' });
});

setInterval(() => {
  const now = Date.now();
  for (const [key, session] of sessions) if (session.expires <= now) removeSession(key, session.employee_id);
  for (const [key, revoked] of revokedTokens) if (revoked.session.expires <= now) revokedTokens.delete(key);
}, 60_000).unref();

app.listen(PORT, '127.0.0.1', () => {
  console.log(`Northstar Corporate Portal API running at http://127.0.0.1:${PORT}`);
});

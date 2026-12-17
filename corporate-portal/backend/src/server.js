import { randomUUID, timingSafeEqual } from 'node:crypto';
import cors from 'cors';
import express from 'express';
import { ANNOUNCEMENTS, DOCUMENTS, EMPLOYEES, MODULES, OVERVIEW_KPIS } from './data.js';
import { containmentSecret, emitTelemetry, getRecentTelemetry, toFtoCompatibleCsv } from './telemetry.js';

const app = express();
const PORT = Number(process.env.PORTAL_API_PORT || 8005);

app.use(cors({ origin: 'http://127.0.0.1:' + (process.env.PORTAL_UI_PORT || '5175') }));
app.use(express.json({ limit: '1mb' }));

// Mutable in-memory user directory & active session store (seeded from FTO employees.csv structure)
const users = new Map(EMPLOYEES.map((emp) => [emp.email.toLowerCase(), structuredClone(emp)]));
const sessions = new Map();
const accountTokens = new Map();
const revokedTokens = new Map();
const lockedAccounts = new Map();
const usersById = new Map(Array.from(users.values(), (user) => [user.employee_id, user]));
const approvedShareRefs = new Set((process.env.PORTAL_APPROVED_SHARE_REFS || '').split(',').map((value) => value.trim()).filter(Boolean));

function sanitizeUser(user) {
  const { password, ...safe } = user;
  return safe;
}

function resolveSessionContext(raw = {}) {
  raw = raw || {};
  const deviceMode = raw.device === 'unmanaged' ? 'unmanaged' : 'managed';
  const networkMode = raw.network === 'external' ? 'external' : 'office';
  const timeContext = raw.timeContext === 'off_hours' ? 'off_hours' : 'business';
  return {
    deviceMode,
    deviceManaged: deviceMode === 'managed',
    deviceId: deviceMode === 'unmanaged' ? `unmanaged-${randomUUID().slice(0, 8)}` : null,
    networkMode,
    ipAddress: networkMode === 'external' ? '198.51.100.47' : '10.24.8.14',
    location: networkMode === 'external' ? 'External Network (Simulated)' : 'Bengaluru Office',
    timeContext,
  };
}

function requireAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const revoked = revokedTokens.get(token);
  if (revoked) {
    if (req.path !== '/auth/session') {
      emitTelemetry({
        user: usersById.get(revoked.employee_id), session: revoked.session, event_type: 'blocked_session_request',
        action: req.method.toLowerCase(), resource: req.path, status: 'blocked',
        metadata: { alert_id: revoked.alert_id, reason: revoked.reason },
      });
    }
    return respondLocked(res, lockedAccounts.get(revoked.employee_id) || revoked, lockedAccounts.has(revoked.employee_id));
  }
  if (!token || !sessions.has(token)) {
    return res.status(401).json({ error: 'Corporate SSO session missing or expired.' });
  }
  const session = sessions.get(token);
  const user = users.get(session.email);
  if (!user) {
    return res.status(401).json({ error: 'Employee account no longer active.' });
  }
  const locked = lockedAccounts.get(user.employee_id);
  if (locked) return respondLocked(res, locked);
  req.portalToken = token;
  req.portalSession = session;
  req.portalUser = user;
  next();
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
  const supplied = Buffer.from(req.get('X-FTO-Containment-Secret') || '');
  const expected = Buffer.from(containmentSecret);
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
    return res.status(401).json({ error: 'Containment service authentication required.' });
  }
  next();
}

function hasModuleAccess(user, mod) {
  if (mod.id === 'overview') return true;
  if (user.is_admin) return true;
  if (mod.adminOnly) return false;
  if (mod.acceptedRepositories) {
    return mod.acceptedRepositories.some((repo) => user.authorized_repositories.includes(repo));
  }
  return user.authorized_repositories.includes(mod.repository);
}

function hasDocumentAccess(user, doc) {
  if (user.is_admin) return true;
  const mod = MODULES[doc.module];
  if (mod?.adminOnly && !user.is_admin) return false;
  return user.authorized_repositories.includes(doc.repository);
}

// Public metadata for login helper (demo accounts with masked hint / instant fill)
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'northstar-corporate-portal', port: PORT });
});

app.use('/api/internal/containment', requireContainmentSecret);
app.get('/api/internal/containment/status', (_req, res) => {
  res.json({
    active_sessions: Array.from(sessions.values(), ({ session_id, employee_id }) => ({ session_id, employee_id })),
    locked_accounts: [...lockedAccounts.values()],
  });
});

app.post('/api/internal/containment/lock', (req, res) => {
  const { employee_id, session_id, reason, alert_id, locked_by, revoke_all_sessions } = req.body || {};
  const user = usersById.get(employee_id);
  if (!user) return res.status(404).json({ error: 'Unknown employee.' });
  if (revoke_all_sessions !== true || ![reason, alert_id, locked_by].every(
    (value) => typeof value === 'string' && value.trim() && value.length <= 500
  ) || (session_id != null && typeof session_id !== 'string')) {
    return res.status(400).json({ error: 'A reason, alert, operator and full session revocation are required.' });
  }
  const existing = lockedAccounts.get(employee_id);
  if (existing) return res.json({ locked: true, ...existing });
  const lock = { employee_id, locked_at: new Date().toISOString(), reason, alert_id, locked_by };
  const tokens = [...(accountTokens.get(employee_id) || [])];
  const terminated = tokens.map((token) => sessions.get(token));
  lock.terminated_sessions_count = terminated.length;
  lock.terminated_session_ids = terminated.map((session) => session.session_id);
  lockedAccounts.set(employee_id, lock);
  for (const token of tokens) {
    revokedTokens.set(token, { ...lock, session: sessions.get(token) });
    removeSession(token, employee_id);
  }
  emitTelemetry({
    user,
    event_type: 'session_terminated_account_locked', action: 'lock', resource: '/security/containment',
    resource_department: user.department, status: 'contained',
    metadata: { ...lock, session_id: session_id || null },
  });
  return res.json({ locked: true, ...lock });
});

app.post('/api/internal/containment/unlock', (req, res) => {
  const user = usersById.get(req.body?.employee_id);
  if (!user) return res.status(404).json({ error: 'Unknown employee.' });
  if (lockedAccounts.delete(user.employee_id)) {
    emitTelemetry({
      user, event_type: 'account_unlocked', action: 'unlock', resource: '/security/containment',
      resource_department: user.department, status: 'restored',
    });
  }
  return res.json({ unlocked: true, employee_id: user.employee_id });
});

app.get('/api/auth/demo-accounts', (_req, res) => {
  res.json({
    accounts: Array.from(users.values()).map((u) => ({
      employee_id: u.employee_id,
      display_name: u.display_name,
      email: u.email,
      password: u.password,
      department: u.department,
      role: u.role,
      clearance_level: u.clearance_level,
      is_admin: u.is_admin,
    })),
  });
});

app.post('/api/auth/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const context = resolveSessionContext(req.body?.context);
  const user = users.get(email);
  const tempSession = {
    session_id: `sess_${randomUUID().slice(0, 12)}`,
    email,
    employee_id: user?.employee_id,
    context: {
      ...context,
      deviceId: context.deviceId || user?.primary_device_id || null,
    },
  };

  const lock = user && lockedAccounts.get(user.employee_id);
  if (lock) {
    emitTelemetry({
      user, session: tempSession, event_type: 'blocked_login_locked_account', action: 'login',
      resource: '/sso/login', resource_department: user.department, status: 'blocked',
      metadata: { reason: lock.reason, alert_id: lock.alert_id },
    });
    return respondLocked(res, lock);
  }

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

  if (!user || user.password !== password) {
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
    return res.status(401).json({ error: 'Invalid corporate email or password.' });
  }

  const token = randomUUID();
  sessions.set(token, tempSession);
  if (!accountTokens.has(user.employee_id)) accountTokens.set(user.employee_id, new Set());
  accountTokens.get(user.employee_id).add(token);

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
    session: tempSession,
    user: sanitizeUser(user),
  });
});

// Every route registered below requires a live portal session, including future protected APIs.
app.use('/api', requireAuth);
app.get('/api/auth/session', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ active: true, employee_id: req.portalUser.employee_id, session_id: req.portalSession.session_id });
});

app.post('/api/auth/logout', (req, res) => {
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
  res.json({ user: sanitizeUser(req.portalUser), session: req.portalSession });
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
    modules: Object.values(MODULES).map((m) => ({ ...m, accessible: hasModuleAccess(req.portalUser, m) })),
  });
});

// Module access with strict RBAC + 403 unauthorized / privilege escalation telemetry
app.get('/api/modules/:moduleId', (req, res) => {
  const mod = MODULES[req.params.moduleId];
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

  const docs = DOCUMENTS.filter((d) => d.module === mod.id).map(({ content, ...meta }) => meta);
  const directory = mod.id === 'hr'
    ? Array.from(users.values()).map(sanitizeUser)
    : undefined;
  res.json({ module: mod, documents: docs, directory });
});

// Document preview, download, bulk export, and external share
app.get('/api/documents/:docId', (req, res) => {
  const doc = DOCUMENTS.find((d) => d.id === req.params.docId);
  if (!doc) return res.status(404).json({ error: 'Document not found.' });

  if (!hasDocumentAccess(req.portalUser, doc)) {
    emitTelemetry({
      user: req.portalUser,
      session: req.portalSession,
      event_type: 'unauthorized_access_attempt',
      action: 'read',
      resource: doc.resource,
      resource_department: doc.department,
      classification: doc.classification,
      status: 'blocked',
      metadata: { file_id: doc.file_id, title: doc.title },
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
    emitTelemetry({
      user: req.portalUser,
      session: req.portalSession,
      event_type: 'unauthorized_access_attempt',
      action: 'download',
      resource: doc.resource,
      resource_department: doc.department,
      classification: doc.classification,
      status: 'blocked',
      metadata: { file_id: doc.file_id },
    });
    return res.status(403).json({ error: 'Download blocked: missing department repository clearance.' });
  }

  emitTelemetry({
    user: req.portalUser,
    session: req.portalSession,
    event_type: 'document_downloaded',
    action: 'download',
    resource: doc.resource,
    resource_department: doc.department,
    classification: doc.classification,
    status: 'success',
    bytes_transferred: doc.bytes_transferred,
    metadata: { file_id: doc.file_id, filename: doc.filename },
  });

  res.setHeader('Content-Type', `${doc.mime}; charset=utf-8`);
  res.setHeader('Content-Disposition', `attachment; filename="${doc.filename}"`);
  res.send(doc.content);
});

app.post('/api/modules/:moduleId/bulk-export', (req, res) => {
  const mod = MODULES[req.params.moduleId];
  if (!mod) return res.status(404).json({ error: 'Module not found.' });

  if (!hasModuleAccess(req.portalUser, mod)) {
    emitTelemetry({
      user: req.portalUser,
      session: req.portalSession,
      event_type: 'unauthorized_access_attempt',
      action: 'export',
      resource: `/${mod.id}/bulk-export.csv`,
      resource_department: mod.department,
      classification: mod.classification,
      status: 'blocked',
    });
    return res.status(403).json({ error: 'Bulk export denied: unauthorized department.' });
  }

  const docs = DOCUMENTS.filter((d) => d.module === mod.id);
  const totalBytes = docs.reduce((sum, d) => sum + d.bytes_transferred, 0);
  const bundle = docs.map((d) => `=== ${d.filename} (${d.classification}) ===\n${d.content}`).join('\n\n');

  emitTelemetry({
    user: req.portalUser,
    session: req.portalSession,
    event_type: 'bulk_export',
    action: 'export',
    resource: `/${mod.id}/bulk-export.csv`,
    resource_department: mod.department,
    classification: mod.classification,
    status: 'success',
    bytes_transferred: totalBytes,
    metadata: { file_count: docs.length, filenames: docs.map((d) => d.filename) },
  });

  res.json({
    filename: `${mod.id}-bulk-export.txt`,
    bytes_transferred: totalBytes,
    file_count: docs.length,
    content: bundle,
  });
});

app.post('/api/documents/:docId/share', (req, res) => {
  const doc = DOCUMENTS.find((d) => d.id === req.params.docId);
  if (!doc) return res.status(404).json({ error: 'Document not found.' });
  if (!hasDocumentAccess(req.portalUser, doc)) {
    emitTelemetry({
      user: req.portalUser, session: req.portalSession, event_type: 'unauthorized_access_attempt',
      action: 'share', resource: doc.resource, resource_department: doc.department,
      classification: doc.classification, status: 'blocked', metadata: { file_id: doc.file_id },
    });
    return res.status(403).json({ error: 'Sharing denied: missing department repository clearance.' });
  }

  const destination = String(req.body?.destination || '').trim().toLowerCase();
  const justification = String(req.body?.justification || '').trim();
  const approvalRef = String(req.body?.approval_ref || '').trim();
  if (!/^[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+$/.test(destination)) {
    return res.status(400).json({ error: 'Enter a valid external recipient email address.' });
  }

  const domain = destination.split('@')[1] || '';
  const isInternal = domain === 'fto.example' || domain.endsWith('.fto.example');
  const approved = approvedShareRefs.has(approvalRef);
  const blocked = !isInternal && !approved;

  const event = emitTelemetry({
    user: req.portalUser,
    session: req.portalSession,
    event_type: 'external_transfer_attempt',
    action: 'export',
    resource: doc.resource,
    resource_department: doc.department,
    classification: doc.classification,
    status: blocked ? 'blocked' : 'success',
    bytes_transferred: doc.bytes_transferred,
    external_destination: isInternal ? null : destination,
    metadata: {
      file_id: doc.file_id,
      destination_domain: domain,
      destination_type: isInternal ? 'internal' : 'external',
      approval_ref: approved ? approvalRef : null,
      justification,
      policy_decision: blocked ? 'Blocked: no recognized approval for external transfer' : 'Permitted',
    },
  });

  if (blocked) {
    return res.status(403).json({
      error: `External transfer of ${doc.classification} asset to ${destination} blocked by DLP policy (missing approval reference).`,
      telemetry: event,
    });
  }
  res.json({ ok: true, message: `Shared ${doc.filename} with ${destination}.`, telemetry: event });
});

// Explicit unauthorized / privilege-escalation simulation endpoints for security testing
app.post('/api/security/attempt-bypass', (req, res) => {
  const targetModuleId = String(req.body?.moduleId || 'finance');
  const mod = MODULES[targetModuleId] || MODULES.finance;
  const event = emitTelemetry({
    user: req.portalUser,
    session: req.portalSession,
    event_type: 'unauthorized_access_attempt',
    action: 'read',
    resource: `/${mod.id}/direct-vault-override`,
    resource_department: mod.department,
    classification: mod.classification,
    status: 'blocked',
    metadata: {
      method: 'direct_access_bypass_attempt',
      user_department: req.portalUser.department,
      target_department: mod.department,
    },
  });
  res.status(403).json({
    error: `Security policy blocked direct bypass attempt on ${mod.title} (${mod.classification}). Event logged.`,
    telemetry: event,
  });
});

app.post('/api/security/escalate', (req, res) => {
  const targetRole = String(req.body?.targetRole || 'Administrator');
  const reason = String(req.body?.reason || 'Direct role elevation request');
  const event = emitTelemetry({
    user: req.portalUser,
    session: req.portalSession,
    event_type: 'privilege_escalation_attempt',
    action: 'escalate',
    resource: '/admin/iam/elevate-role',
    resource_department: 'IT',
    classification: 'RESTRICTED',
    status: 'blocked',
    metadata: {
      current_role: req.portalUser.role,
      requested_role: targetRole,
      reason,
    },
  });
  res.status(403).json({
    error: `Privilege escalation to "${targetRole}" blocked. Security audit event recorded.`,
    telemetry: event,
  });
});

// Admin & IAM endpoints (Admin-only!)
app.get('/api/admin/users', (req, res) => {
  if (!req.portalUser.is_admin) {
    emitTelemetry({
      user: req.portalUser,
      session: req.portalSession,
      event_type: 'privilege_escalation_attempt',
      action: 'escalate',
      resource: '/admin/iam/users',
      resource_department: 'IT',
      classification: 'RESTRICTED',
      status: 'blocked',
    });
    return res.status(403).json({ error: 'Administrator role required.' });
  }
  emitTelemetry({ user: req.portalUser, session: req.portalSession, event_type: 'page_view',
    action: 'read', resource: '/admin/iam/users', resource_department: 'IT', classification: 'RESTRICTED' });
  res.json({ users: Array.from(users.values()).map(sanitizeUser) });
});

app.patch('/api/admin/users/:employeeId', (req, res) => {
  if (!req.portalUser.is_admin) {
    emitTelemetry({
      user: req.portalUser,
      session: req.portalSession,
      event_type: 'privilege_escalation_attempt',
      action: 'escalate',
      resource: `/admin/iam/users/${req.params.employeeId}`,
      resource_department: 'IT',
      classification: 'RESTRICTED',
      status: 'blocked',
    });
    return res.status(403).json({ error: 'Administrator role required to modify IAM roles.' });
  }
  const target = Array.from(users.values()).find((u) => u.employee_id === req.params.employeeId);
  if (!target) return res.status(404).json({ error: 'Employee not found.' });

  if (typeof req.body?.is_admin === 'boolean') target.is_admin = req.body.is_admin;
  if (typeof req.body?.clearance_level === 'string' && ['public', 'internal', 'confidential'].includes(req.body.clearance_level)) {
    target.clearance_level = req.body.clearance_level;
  }
  if (Array.isArray(req.body?.authorized_repositories)) {
    target.authorized_repositories = req.body.authorized_repositories;
  }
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
  const limit = Math.min(200, Number(req.query.limit || 80));
  const all = getRecentTelemetry(limit);
  // Admins see all events; regular employees see their own session/activity feed
  const events = req.portalUser.is_admin ? all : all.filter((e) => e.employee_id === req.portalUser.employee_id);
  res.json({ events });
});

app.get('/api/telemetry/export', (req, res) => {
  if (!req.portalUser.is_admin) {
    emitTelemetry({
      user: req.portalUser,
      session: req.portalSession,
      event_type: 'privilege_escalation_attempt',
      action: 'export',
      resource: '/admin/telemetry/export.csv',
      resource_department: 'IT',
      classification: 'RESTRICTED',
      status: 'blocked',
    });
    return res.status(403).json({ error: 'Administrator role required to export portal telemetry.' });
  }
  emitTelemetry({ user: req.portalUser, session: req.portalSession, event_type: 'telemetry_exported',
    action: 'export', resource: '/admin/telemetry/export.csv', resource_department: 'IT', classification: 'RESTRICTED' });
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="corporate-portal-telemetry.csv"');
  res.send(toFtoCompatibleCsv());
});

app.listen(PORT, '127.0.0.1', () => {
  console.log(`Northstar Corporate Portal API running at http://127.0.0.1:${PORT}`);
});

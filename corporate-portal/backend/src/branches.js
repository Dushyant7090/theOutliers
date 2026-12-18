import { createHash, createHmac, createPublicKey, randomBytes, verify } from 'node:crypto';
import { containmentSecret, emitTelemetry } from './telemetry.js';
import { equalsSecret, onlyFields } from './security.js';

function canonical(obj) {
  return JSON.stringify(obj, Object.keys(obj).sort());
}

async function registry(path = '', body) {
  const method = body ? 'POST' : 'GET';
  const route = '/api/branches' + path;
  const content = body && JSON.stringify(body);
  const timestamp = String(Date.now());
  const nonce = randomBytes(16).toString('hex');
  const hash = createHash('sha256').update(content || '').digest('hex');
  const signature = createHmac('sha256', containmentSecret)
    .update([method, route, timestamp, nonce, hash].join('\n')).digest('hex');
  const response = await fetch('http://127.0.0.1:5000' + route, {
    method, body: content, signal: AbortSignal.timeout(3000), redirect: 'error',
    headers: { 'Content-Type': 'application/json', 'X-FTO-Time': timestamp, 'X-FTO-Nonce': nonce,
      'X-FTO-Signature': signature },
  });
  if (response.status === 403) return null;
  if (!response.ok) throw new Error('Trust registry unavailable');
  return response.json();
}

const revoked = new Set();
const notices = new Map();
export function trustWebhook(req, res) {
  const { signature, ...notice } = req.body || {};
  const expected = createHmac('sha256', containmentSecret).update(canonical(notice)).digest('hex');
  if (typeof signature !== 'string' || !equalsSecret(signature, expected) ||
      !Number.isSafeInteger(notice.timestamp) || Math.abs(Date.now() - notice.timestamp) > 60000 ||
      notice.timestamp <= (notices.get(notice.branch_id) || 0)) return res.sendStatus(403);
  notices.set(notice.branch_id, notice.timestamp);
  if (notice.status === 'revoked') revoked.add(notice.branch_id);
  else revoked.delete(notice.branch_id);
  return res.json({ applied: true });
}

const fields = ['sender_branch', 'recipient_branch', 'kind', 'timestamp', 'nonce', 'iv_b64',
  'auth_tag_b64', 'sender_cert_fingerprint', 'ciphertext_b64', 'encrypted_size_bytes',
  'file_sha256', 'ephemeral_key', 'signature'];

function validEnvelope(envelope, certificate, kind) {
  if (!envelope || !onlyFields(envelope, fields) || fields.some((field) =>
    typeof envelope[field] !== (field === 'encrypted_size_bytes' ? 'number' : 'string'))) return false;
  if (envelope.sender_branch !== certificate.branch_id || envelope.sender_cert_fingerprint !== certificate.fingerprint ||
      envelope.kind !== kind || !/^[a-f0-9]{32}$/.test(envelope.nonce) ||
      !/^[a-f0-9]{64}$/.test(envelope.file_sha256) || !Number.isFinite(Date.parse(envelope.timestamp)) ||
      Math.abs(Date.now() - Date.parse(envelope.timestamp)) > 60000) return false;
  for (const [key, length] of Object.entries({ iv_b64: 12, auth_tag_b64: 16, ephemeral_key: 32,
    ciphertext_b64: envelope.encrypted_size_bytes - 16, signature: 64 })) {
    const bytes = Buffer.from(envelope[key], 'base64');
    if (!bytes.length || bytes.length !== length || bytes.toString('base64') !== envelope[key]) return false;
  }
  const { signature, ...signed } = envelope;
  const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519',
    x: Buffer.from(certificate.signing_key, 'base64').toString('base64url') } });
  return verify(null, Buffer.from(canonical(signed)), key, Buffer.from(signature, 'base64'));
}

export function installBranches(app, db, active) {
  db.exec('CREATE TABLE IF NOT EXISTS envelopes(nonce TEXT PRIMARY KEY, sender TEXT, recipient TEXT, payload TEXT)');
  const evidence = (req, type, metadata, status = 'blocked') => emitTelemetry({
    user: req.portalUser, session: req.portalSession, event_type: type, action: 'communicate',
    resource: '/branches', status, metadata,
  });
  function deny(req, res, tamper = false) {
    evidence(req, tamper ? 'branch_message_tampered' : 'rogue_branch_blocked',
      { branch_id: req.portalUser.branch_id, tags: ['T1557', 'T1071'] });
    return res.status(403).json({ error: 'Untrusted Branch' });
  }

  function route(handler) {
    return (req, res, next) => handler(req, res).catch(() => {
      if (!res.headersSent) res.status(503).json({ error: 'Branch verification unavailable.' });
    });
  }

  app.get('/api/branches', route(async (req, res) => {
    const directory = await registry();
    if (!directory || !active(req)) return deny(req, res);
    res.json(directory);
  }));

  app.post('/api/branches/connect', route(async (req, res) => {
    const { certificate, client_key } = req.body || {};
    const own = req.portalUser.branch_id;
    if (certificate?.branch_id !== own || revoked.has(own) || !onlyFields(req.body, ['certificate','client_key']) ||
        typeof client_key !== 'string' ||
        Buffer.from(client_key, 'base64').length !== 32) return deny(req, res);
    const provision = await registry('/verify', { certificate, client_key });
    if (!provision || revoked.has(own) || !active(req)) return deny(req, res);
    res.json(provision);
  }));

  for (const kind of ['message', 'file']) {
    app.post('/api/branches/' + kind + 's', route(async (req, res) => {
      const { certificate, envelope } = req.body || {};
      const sender = req.portalUser.branch_id;
      const recipient = envelope?.recipient_branch;
      if (certificate?.branch_id !== sender || typeof recipient !== 'string' || sender === recipient ||
          !onlyFields(req.body, ['certificate', 'envelope']) ||
          !await registry('/verify', { certificate, recipient_branch: recipient }) ||
          revoked.has(sender) || revoked.has(recipient) || !active(req)) return deny(req, res);
      if (!validEnvelope(envelope, certificate, kind)) return deny(req, res, true);
      const inserted = db.prepare('INSERT OR IGNORE INTO envelopes VALUES(?,?,?,?)')
        .run(envelope.nonce, sender, recipient, JSON.stringify(envelope));
      if (!inserted.changes) return deny(req, res);
      evidence(req, 'branch_' + kind + '_sent', { sender_branch: sender, recipient_branch: recipient,
        nonce: envelope.nonce, encrypted_size_bytes: envelope.encrypted_size_bytes,
        fingerprint: certificate.fingerprint }, 'success');
      res.status(201).json({ nonce: envelope.nonce });
    }));
  }
  app.get('/api/branches/inbox', route(async (req, res) => {
    const own = req.portalUser.branch_id;
    const directory = await registry();
    const allowed = new Set(directory.branches.filter((cert) => cert.verified && !revoked.has(cert.branch_id))
      .map((cert) => cert.branch_id));
    if (!active(req) || !allowed.has(own)) return res.status(403).json({ error: 'Untrusted Branch' });
    const rows = db.prepare('SELECT * FROM envelopes WHERE recipient=? OR sender=? ORDER BY rowid DESC LIMIT 50')
      .all(own, own);
    res.json({ ...directory, envelopes: rows.filter((row) => allowed.has(row.sender) && allowed.has(row.recipient))
      .map((row) => JSON.parse(row.payload)) });
  }));
  app.post('/api/branches/tamper', (req, res) => {
    const nonce = req.body?.nonce;
    if (typeof nonce !== 'string' || !db.prepare('SELECT 1 FROM envelopes WHERE nonce=? AND recipient=?')
      .get(nonce, req.portalUser.branch_id)) return res.sendStatus(404);
    evidence(req, 'branch_message_tampered', { nonce });
    res.json({ recorded: true });
  });
}

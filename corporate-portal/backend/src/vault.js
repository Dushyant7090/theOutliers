import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { DOCUMENTS, EMPLOYEES, MODULES } from './data.js';
import { emitTelemetry } from './telemetry.js';
import { onlyFields } from './security.js';

const directory = resolve(process.env.PORTAL_VAULT_DIR || './logs/vault');
mkdirSync(directory, { recursive: true, mode: 0o700 });
export const db = new DatabaseSync(join(directory, 'vault.sqlite3'));
db.exec('CREATE TABLE IF NOT EXISTS documents (id TEXT PRIMARY KEY, metadata TEXT, iv BLOB, auth_tag BLOB, ciphertext BLOB, acl TEXT)');
db.exec('CREATE TABLE IF NOT EXISTS restrictions (employee TEXT PRIMARY KEY, alert TEXT)');
const keyFile = join(directory, 'vault.key');
if (!process.env.PORTAL_VAULT_KEY && !existsSync(keyFile)) {
  if (db.prepare('SELECT 1 FROM documents').get()) throw new Error('Restore the original vault key.');
  writeFileSync(keyFile, randomBytes(32), { flag: 'wx', mode: 0o600 });
}
const key = process.env.PORTAL_VAULT_KEY ? Buffer.from(process.env.PORTAL_VAULT_KEY, 'base64') : readFileSync(keyFile);
if (key.length !== 32) throw new Error('Expected a 32-byte vault key.');
const hash = (value) => createHash('sha256').update(value).digest('hex');
const empty = { allow_users: [], deny_users: [], read_only_users: [], allow_departments: [] };
const groups = new Set(EMPLOYEES.map((u) => u.department));

function store({ content, ...metadata }, uploaded_by) {
  const meta = { ...metadata, uploaded_by, created_at: new Date().toISOString(),
    sha256: hash(content), bytes_transferred: Buffer.byteLength(content) };
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(JSON.stringify(meta)));
  const sealed = Buffer.concat([cipher.update(content, 'utf8'), cipher.final()]);
  db.prepare('INSERT INTO documents VALUES (?,?,?,?,?,?)')
    .run(meta.id, JSON.stringify(meta), iv, cipher.getAuthTag(), sealed, JSON.stringify(empty));
  return { ...meta, acl: empty };
}

for (const doc of DOCUMENTS) {
  if (!db.prepare('SELECT 1 FROM documents WHERE id=?').get(doc.id)) store(doc, 'Northstar');
  delete doc.content;
}

export const documents = db.prepare('SELECT metadata,acl FROM documents ORDER BY rowid').all()
  .map((row) => ({ ...JSON.parse(row.metadata), acl: JSON.parse(row.acl) }));

export function hasDocumentAccess(user, doc, action = 'preview') {
  const { acl } = doc;
  const id = user.employee_id;
  if (acl.deny_users.includes(id)) return false;
  if (acl.read_only_users.includes(id)) return action === 'preview';
  return user.is_admin || acl.allow_users.includes(id) || acl.allow_departments.includes(user.department) ||
    (user.department === doc.department && user.authorized_repositories.includes(doc.repository));
}

export function decrypt(user, doc, action) {
  if (!hasDocumentAccess(user, doc, action)) throw new Error('Vault policy denied access.');
  const row = db.prepare('SELECT * FROM documents WHERE id=?').get(doc.id);
  const decipher = createDecipheriv('aes-256-gcm', key, row.iv);
  decipher.setAAD(Buffer.from(row.metadata));
  decipher.setAuthTag(row.auth_tag);
  const bytes = Buffer.concat([decipher.update(row.ciphertext), decipher.final()]);
  if (hash(bytes) !== doc.sha256) throw new Error('Vault integrity check failed.');
  return bytes.toString('utf8');
}

export function publicDoc(user, doc) {
  const { acl, is_honeytoken, canary_id, ...meta } = doc;
  return { ...meta, view_only: !hasDocumentAccess(user, doc, 'download') || restricted(user.employee_id) };
}

export function restricted(id) {
  return Boolean(db.prepare('SELECT 1 FROM restrictions WHERE employee=?').get(id));
}

function log(req, doc, event_type, action, status, metadata = {}) {
  emitTelemetry({ user: req.portalUser, session: req.portalSession, resource: doc.resource,
    resource_department: doc.department, classification: doc.classification,
    event_type, action, status, metadata: { file_id: doc.file_id, ...metadata } });
}

export function blocked(req, res, doc, action) {
  if (action !== 'preview' && restricted(req.portalUser.employee_id)) {
    if (hasDocumentAccess(req.portalUser, doc)) canary(req, doc, action);
    log(req, doc, 'vault_restriction_enforced', action, 'blocked');
    res.status(403).json({ error: 'Restricted — Containment Policy' });
    return true;
  }
  if (!hasDocumentAccess(req.portalUser, doc, action)) {
    const explicit = doc.acl.deny_users.includes(req.portalUser.employee_id) ||
      doc.acl.read_only_users.includes(req.portalUser.employee_id);
    log(req, doc, 'vault_access_denied_acl', action, 'blocked', explicit ? {} : { vector: 'idor_object_access' });
    res.status(403).json({ error: 'Document access denied by vault policy.' });
    return true;
  }
  return false;
}

export function canary(req, doc, action) {
  if (doc.is_honeytoken) log(req, doc, 'honeytoken_triggered', action, 'observed',
    { canary_id: doc.canary_id, defense: 'D3-DF' });
}

export function mark(content, doc) {
  if (doc.classification === 'INTERNAL' || !/\.(txt|csv|md)$/i.test(doc.filename)) return { content };
  const watermark_id = randomBytes(12).toString('hex');
  const bits = BigInt('0x' + watermark_id).toString(2).padStart(96, '0');
  const mark = '\u2063' + bits.replaceAll('0', '\u200b').replaceAll('1', '\u200c') + '\u2063';
  const fingerprints = [];
  const csv = /\.csv$/i.test(doc.filename);
  let quoted = false;
  let row = 0;
  const lines = content.split(/(\r\n|\n|\r)/);
  for (let i = 0; i < lines.length; i += 2) {
    const line = lines[i];
    if (csv && (line.match(/"/g) || []).length % 2) quoted = !quoted;
    if (quoted || (row++ === 0 && csv) || !line.trim()) continue;
    if (fingerprints.length < 64) fingerprints.push(hash(line.trim()));
    // Keep closing quotes and the original line ending intact.
    if (fingerprints.length <= 8) lines[i] = csv && line.endsWith('"') ? line.slice(0, -1) + mark + '"' : line + mark;
  }
  if (!fingerprints.length) return { content };
  return { content: lines.join(''), evidence: { watermark_id, row_fingerprints: fingerprints,
    doc_id: doc.id, doc_title: doc.title, sha256: doc.sha256 } };
}

export function installVault(app) {
  app.get('/api/vault/documents', (req, res) => {
    res.json({ documents: documents.filter((d) => hasDocumentAccess(req.portalUser, d)).map((d) => publicDoc(req.portalUser, d)) });
  });
  app.post('/api/vault/documents', (req, res) => {
    const user = req.portalUser;
    const { title, department, classification, filename, content } = req.body || {};
    if (!user.is_admin && (!user.department_owner || user.department !== department)) return res.sendStatus(403);
    if (restricted(user.employee_id)) return res.status(403).json({ error: 'Restricted — Containment Policy' });
    const mod = Object.values(MODULES).find((m) => m.department === department);
    if (!mod || !groups.has(department) || !onlyFields(req.body, ['title','department','classification','filename','content']) ||
        typeof title !== 'string' || !title.trim() || title.length > 140 ||
        typeof filename !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_. &()-]{0,120}\.(csv|txt)$/i.test(filename) ||
        !['INTERNAL','CONFIDENTIAL','RESTRICTED'].includes(classification) ||
        typeof content !== 'string' || !content.trim() || content.includes('\0') || Buffer.byteLength(content) > 1048576)
      return res.status(400).json({ error: 'Provide a title and a CSV or text file up to 1 MiB.' });
    const doc = store({ id: randomUUID(), file_id: randomUUID(), module: mod.id, repository: mod.repository,
      resource: '/' + mod.id + '/' + filename, owner: user.display_name, title, department, classification, content,
      filename, mime: /\.csv$/i.test(filename) ? 'text/csv' : 'text/plain', updated_at: new Date().toISOString().slice(0,10),
      summary: title }, user.employee_id);
    documents.push(doc);
    log(req, doc, 'vault_document_stored', 'upload', 'success', { sha256: doc.sha256 });
    res.status(201).json({ document: publicDoc(user, doc) });
  });
  app.get('/api/admin/vault/acl', (req, res) => res.json({
    documents: documents.map(({ id, title, department, acl }) => ({ id, title, department, acl })),
    departments: [...groups],
  }));
  app.post('/api/admin/vault/acl', (req, res) => {
    const { doc_id, ...changes } = req.body || {};
    const doc = documents.find((d) => d.id === doc_id);
    if (!doc) return res.sendStatus(404);
    if (!onlyFields(changes, Object.keys(empty)) || !Object.keys(changes).length ||
        Object.entries(changes).some(([field, values]) => !Array.isArray(values) || values.length > 100 ||
          values.some((value) => field === 'allow_departments' ? !groups.has(value) :
            !EMPLOYEES.some((u) => u.employee_id === value)))) return res.sendStatus(400);
    const before = doc.acl;
    const acl = { ...before, ...changes };
    db.prepare('UPDATE documents SET acl=? WHERE id=?').run(JSON.stringify(acl), doc_id);
    doc.acl = acl;
    log(req, doc, 'vault_acl_updated', 'update', 'success', { before, acl });
    res.json({ acl });
  });
}

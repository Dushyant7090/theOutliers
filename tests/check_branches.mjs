import assert from 'node:assert/strict';
import { connect, trusted, seal, openEnvelope, base, unbase } from '../corporate-portal/frontend/src/envelope.js';
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';

const portal = 'http://127.0.0.1:5175/api/';
const fto = 'http://127.0.0.1:5000/api/live/';
const passwords = JSON.parse(process.env.PORTAL_ACCOUNT_PASSWORDS);

async function request(route, token, data, status = 200) {
  const res = await fetch(route, { method: data ? 'POST' : 'GET',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: data && JSON.stringify(data) });
  assert.equal(res.status, status, route + ' returned ' + res.status);
  return res.json();
}
async function login(id) {
  const user = await request(portal + 'auth/login', null, {
    email: 'employee' + id + '@fto.example', password: passwords['EMP-' + id],
  });
  const requestBranch = (path, body, status) => request(portal + 'branches' + path, user.token, body, status);
  const certs = await trusted(await requestBranch(''));
  assert.equal(certs.length, 4);
  const certificate = certs.find((c) => c.branch_id === user.user.branch_id);
  const identity = await connect(certificate, (body) => requestBranch('/connect', body));
  return { requestBranch, identity, certificate };
}
const sales = await login('0002');
const engineer = await login('0005');
assert.equal(sales.certificate.branch_id, 'scranton');
assert.equal(engineer.certificate.branch_id, 'stamford');
const store = new DatabaseSync(join(process.env.PORTAL_VAULT_DIR, 'vault.sqlite3'), { readOnly: true });
let last;
for (const [name, content] of [['', 'Private branch chat 597281946'], ['secret.txt', 'Confidential file content 636041']]) {
  const bytes = new TextEncoder().encode(content);
  const envelope = await seal(sales.identity, engineer.certificate, bytes, name);
  const route = name ? '/files' : '/messages';
  const body = { certificate: sales.certificate, envelope };
  await sales.requestBranch(route, body, 201);
  const row = store.prepare('SELECT payload FROM envelopes WHERE nonce=?').get(envelope.nonce);
  assert(!row.payload.includes(content) && !row.payload.includes(base(bytes)));
  if (name) assert(!row.payload.includes(name));
  const inbox = await engineer.requestBranch('/inbox');
  const received = inbox.envelopes.find((e) => e.nonce === envelope.nonce);
  const sender = (await trusted(inbox)).find((c) => c.branch_id === 'scranton');
  const opened = await openEnvelope(engineer.identity, sender, received);
  assert.deepEqual(opened.bytes, bytes);
  assert.equal(opened.filename, name);
  await assert.rejects(openEnvelope(sales.identity, sender, received));
  const damaged = unbase(envelope.auth_tag_b64);
  damaged[0] ^= 1;
  const changed = { ...envelope, auth_tag_b64: base(damaged) };
  await assert.rejects(openEnvelope(engineer.identity, sender, changed));
  // Re-sign a corrupt tag with the authorized test identity to exercise GCM itself.
  delete changed.signature;
  const signed = new TextEncoder().encode(JSON.stringify(changed, Object.keys(changed).sort()));
  changed.signature = base(await crypto.subtle.sign('Ed25519', sales.identity.signing, signed));
  await assert.rejects(openEnvelope(engineer.identity, sender, changed), { name: 'OperationError' });
  await engineer.requestBranch('/tamper', { nonce: envelope.nonce });
  last = body;
}
store.close();
await sales.requestBranch('/files', last, 403);
const forged = { ...sales.certificate, branch_name: 'Rogue' };
for (const path of ['/connect','/messages','/files']) {
  const body = path === '/connect' ? { client_key: engineer.certificate.public_key } : { envelope: last.envelope };
  const denied = await sales.requestBranch(path, { ...body, certificate: forged }, 403);
  assert.equal(denied.error, 'Untrusted Branch');
  await sales.requestBranch(path, body, 403);
  await request(portal + 'branches' + path, null, {}, 403);
}
await request(fto + 'branches/stamford/revoke', null, {});
const fresh = await seal(sales.identity, engineer.certificate, new Uint8Array([1,2,3]));
await sales.requestBranch('/messages', { certificate: sales.certificate, envelope: fresh }, 403);
await engineer.requestBranch('/inbox', undefined, 403);
await request(fto + 'branches/stamford/reinstate', null, {});
await engineer.requestBranch('/inbox');
console.log('PASS CP3 encrypted messages/files, authenticated decryption, ciphertext storage, forgery, replay, tamper, revocation and reinstatement.');

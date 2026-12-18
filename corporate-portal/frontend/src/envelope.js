// Shared by the browser workspace and the end-to-end verification client.
const { subtle } = crypto;
const utf8 = (text) => new TextEncoder().encode(text);
const text = (data) => new TextDecoder('utf-8', { fatal: true }).decode(data);
const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const hex = (data) => Array.from(new Uint8Array(data), (b) => b.toString(16).padStart(2, '0')).join('');
const canonical = (obj) => utf8(JSON.stringify(obj, Object.keys(obj).sort()));
const raw = (key) => subtle.exportKey('raw', key);
export const unbase = (value) => Uint8Array.from(atob(value), (c) => c.charCodeAt(0));

export function base(data) {
  const bytes = new Uint8Array(data);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(binary);
}

async function signatureOK(key, data, signature) {
  const publicKey = await subtle.importKey('raw', unbase(key), 'Ed25519', false, ['verify']);
  return subtle.verify('Ed25519', publicKey, unbase(signature), canonical(data));
}

export async function trusted(directory) {
  const verified = [];
  for (const { verified: active, messages, files, ca_signature, ...cert } of directory.branches) {
    if (!active || cert.status !== 'active' || Date.parse(cert.expires_at) <= Date.now()) continue;
    const combined = new Uint8Array([...unbase(cert.public_key), ...unbase(cert.signing_key)]);
    if (hex(await subtle.digest('SHA-256', combined)) !== cert.fingerprint ||
        !await signatureOK(directory.root_key, cert, ca_signature)) throw new Error('Certificate verification failed.');
    verified.push({ ...cert, ca_signature });
  }
  return verified;
}

async function derive(privateKey, peer, salt, info) {
  const publicKey = await subtle.importKey('raw', unbase(peer), 'X25519', false, []);
  const bits = await subtle.deriveBits({ name: 'X25519', public: publicKey }, privateKey, 256);
  const secret = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, secret,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function connect(certificate, request) {
  const pair = await subtle.generateKey('X25519', false, ['deriveBits']);
  const packet = await request({ certificate, client_key: base(await raw(pair.publicKey)) });
  const iv = unbase(packet.iv);
  const key = await derive(pair.privateKey, packet.public_key, iv, utf8('fto-provision-v1'));
  const keys = JSON.parse(text(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: utf8(certificate.branch_id) },
    key, unbase(packet.wrapped))));
  return { certificate,
    exchange: await subtle.importKey('pkcs8', unbase(keys.exchange), 'X25519', false, ['deriveBits']),
    signing: await subtle.importKey('pkcs8', unbase(keys.signing), 'Ed25519', false, ['sign']) };
}

function aad({ sender_branch, recipient_branch, timestamp, nonce, kind, sender_cert_fingerprint, file_sha256 }) {
  return canonical({ sender_branch, recipient_branch, timestamp, nonce, kind, sender_cert_fingerprint, file_sha256 });
}

export async function seal(identity, recipient, bytes, filename = '') {
  const pair = await subtle.generateKey('X25519', false, ['deriveBits']);
  const iv = random(12);
  const env = { sender_branch: identity.certificate.branch_id, recipient_branch: recipient.branch_id,
    sender_cert_fingerprint: identity.certificate.fingerprint, kind: filename ? 'file' : 'message',
    timestamp: new Date().toISOString(), nonce: hex(random(16)), file_sha256: hex(await subtle.digest('SHA-256', bytes)),
    ephemeral_key: base(await raw(pair.publicKey)), iv_b64: base(iv) };
  const additionalData = aad(env);
  const key = await derive(pair.privateKey, recipient.public_key, iv, additionalData);
  const payload = utf8(JSON.stringify({ filename, data: base(bytes) }));
  const sealed = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, key, payload));
  env.ciphertext_b64 = base(sealed.slice(0, -16));
  env.auth_tag_b64 = base(sealed.slice(-16));
  env.encrypted_size_bytes = sealed.length;
  env.signature = base(await subtle.sign('Ed25519', identity.signing, canonical(env)));
  return env;
}

export async function openEnvelope(identity, sender, envelope) {
  const { signature, ...signed } = envelope;
  if (identity.certificate.branch_id !== signed.recipient_branch || sender.branch_id !== signed.sender_branch ||
      sender.fingerprint !== signed.sender_cert_fingerprint || !await signatureOK(sender.signing_key, signed, signature))
    throw new Error('Envelope signature rejected.');
  const additionalData = aad(signed);
  const iv = unbase(signed.iv_b64);
  const key = await derive(identity.exchange, signed.ephemeral_key, iv, additionalData);
  const ciphertext = unbase(signed.ciphertext_b64);
  const sealed = new Uint8Array(ciphertext.length + 16);
  sealed.set(ciphertext);
  sealed.set(unbase(signed.auth_tag_b64), ciphertext.length);
  const decoded = JSON.parse(text(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData }, key, sealed)));
  const bytes = unbase(decoded.data);
  if (hex(await subtle.digest('SHA-256', bytes)) !== signed.file_sha256) throw new Error('File integrity failed.');
  return { filename: decoded.filename, bytes };
}

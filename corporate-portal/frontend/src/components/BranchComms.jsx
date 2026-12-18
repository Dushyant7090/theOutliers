import { useEffect, useRef, useState } from 'react';
import { LockKeyhole, Send } from 'lucide-react';
import { portalFetch } from '../api';
import { trusted, connect, seal, openEnvelope } from '../envelope';

function download(file) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([file.bytes]));
  link.download = file.filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

export default function BranchComms({ auth }) {
  const { token, user } = auth;
  const [branches, setBranches] = useState([]);
  const [target, setTarget] = useState('');
  const [items, setItems] = useState([]);
  const [error, setError] = useState('');
  const [failure, setFailure] = useState('');
  const [sending, setSending] = useState(false);
  const identity = useRef(null);
  const own = user.branch_id;
  const recipient = branches.find((b) => b.branch_id === target);
  const self = branches.find((b) => b.branch_id === own);

  useEffect(() => {
    let disposed = false;
    let timer;
    const cache = new Map();
    const reported = new Set();
    const request = (path, body) => portalFetch('/api/branches/' + path, { token, body, method: body ? 'POST' : 'GET' });
    async function refresh() {
      try {
        const inbox = await request('inbox');
        const pinned = localStorage.getItem('northstar-ca');
        if (pinned && pinned !== inbox.root_key) throw new Error('The trusted root key changed. Contact your administrator.');
        const list = await trusted(inbox);
        const current = list.find((b) => b.branch_id === own);
        if (!current) throw new Error('Branch certificate unavailable.');
        if (!pinned) localStorage.setItem('northstar-ca', inbox.root_key);
        if (identity.current?.certificate.ca_signature !== current.ca_signature) {
          identity.current = await connect(current, (body) => request('connect', body));
        }
        const decoded = [];
        for (const envelope of inbox.envelopes) {
          const sender = list.find((b) => b.branch_id === envelope.sender_branch);
          if (!sender) continue;
          const entry = { envelope };
          if (envelope.recipient_branch === own) {
            const serialized = JSON.stringify(envelope);
            try {
              const cached = cache.get(envelope.nonce);
              entry.file = cached?.serialized === serialized ? cached.file : await openEnvelope(identity.current, sender, envelope);
              cache.set(envelope.nonce, { serialized, file: entry.file });
            } catch {
              entry.failed = true;
              if (!reported.has(envelope.nonce)) {
                await request('tamper', { nonce: envelope.nonce });
                reported.add(envelope.nonce);
              }
            }
          }
          decoded.push(entry);
        }
        if (disposed) return;
        setBranches(list);
        setItems(decoded);
        setTarget((previous) => list.some((b) => b.branch_id === previous) ? previous :
          list.find((b) => b.branch_id !== own)?.branch_id || '');
        setError('');
      } catch (err) {
        if (disposed) return;
        cache.clear();
        identity.current = null;
        setItems([]);
        setBranches([]);
        setError(err.message);
      } finally {
        if (!disposed) timer = setTimeout(refresh, 2500);
      }
    }
    refresh();
    return () => { disposed = true; clearTimeout(timer); identity.current = null; };
  }, [own, token]);

  async function send(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const file = form.elements.upload.files[0];
    const message = form.elements.message.value.trim();
    setFailure('');
    if (file && message) return setFailure('Send text and files separately.');
    if (!file && !message) return;
    if (file?.size > 1048576) return setFailure('Choose a file up to 1 MiB.');
    setSending(true);
    try {
      const bytes = file ? new Uint8Array(await file.arrayBuffer()) : new TextEncoder().encode(message);
      const envelope = await seal(identity.current, recipient, bytes, file?.name);
      await portalFetch('/api/branches/' + envelope.kind + 's', {
        token, method: 'POST', body: { certificate: identity.current.certificate, envelope },
      });
      form.reset();
    } catch (err) { setFailure(err.message); }
    finally { setSending(false); }
  }
  return <section className="north-panel">
    <div className="north-row"><h2><LockKeyhole size={16} /> {self?.branch_name || 'Branch Comms'}</h2>
      <select aria-label="Destination branch" value={target} onChange={(e) => setTarget(e.target.value)}>
        {branches.filter((b) => b !== self).map((b) => <option key={b.branch_id} value={b.branch_id}>{b.branch_name}</option>)}
      </select>
    </div>
    {error && <p role="alert">{error}</p>}
    <div className="north-chat">
      {items.filter(({ envelope: e }) => [e.recipient_branch, e.sender_branch].includes(target))
        .map(({ envelope, file, failed }) => <article key={envelope.nonce}>
          <small>{envelope.sender_branch === own ? 'Sent' : 'Received'} · {new Date(envelope.timestamp).toLocaleString()} · {envelope.encrypted_size_bytes} B</small>
          {failed ? <p role="alert">Integrity check failed. FTO notified.</p> :
            !file ? <p>Encrypted {envelope.kind} sent to {recipient?.branch_name}</p> :
            envelope.kind === 'file' ? <button onClick={() => download(file)}>Download {file.filename}</button>
              : <p>{new TextDecoder().decode(file.bytes)}</p>}
          <details><summary>Inspect Encrypted Envelope</summary><pre>{JSON.stringify(envelope, null, 2)}</pre></details>
        </article>)}
      {!error && !items.some(({ envelope: e }) => [e.sender_branch, e.recipient_branch].includes(target)) &&
        <p className="text-slate-500">{recipient ? 'No messages with this branch yet.' : 'Waiting for a verified branch.'}</p>}
    </div>
    <form onSubmit={send} className="north-form">
      <textarea name="message" rows="3" placeholder="Write a secure message" maxLength={32000} />
      <div className="north-row"><input type="file" name="upload" aria-label="Encrypted file" />
        <button disabled={!recipient || sending}><Send size={14} /> {sending ? 'Encrypting…' : 'Encrypt & send'}</button></div>
      {failure && <p role="alert">{failure}</p>}
    </form>
  </section>;
}

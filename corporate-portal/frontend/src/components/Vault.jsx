import { useEffect, useState } from 'react';
import { portalFetch } from '../api';

export function Vault({ auth, preview, download, share, restricted }) {
  const { token, user } = auth;
  const [docs, setDocs] = useState([]);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  async function refresh() {
    try { setDocs((await portalFetch('/api/vault/documents', { token })).documents); }
    catch (err) { setMessage(err.message); }
  }
  useEffect(() => { refresh(); }, [token, restricted]);
  async function submit(event) {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    try {
      const { file, ...fields } = Object.fromEntries(new FormData(form));
      if (file.size > 1048576) throw new Error('Choose a file up to 1 MiB.');
      const content = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
      await portalFetch('/api/vault/documents', { method: 'POST', token, body: { ...fields, filename: file.name, content } });
      form.reset();
      setMessage('Document encrypted and stored.');
      await refresh();
    } catch (err) { setMessage(err.message); }
    finally { setBusy(false); }
  }
  return <section className="north-panel">
    <div className="north-row"><h2>Corporate Vault</h2><button onClick={refresh}>Refresh access</button></div>
    {!restricted && (user.is_admin || user.department_owner) && <form onSubmit={submit} className="north-row">
      <input required name="title" placeholder="Document title" maxLength={140} />
      <select name="department" aria-label="Department" defaultValue={user.department}>
        {(user.is_admin ? ['IT','Sales','Finance','Engineering','HR'] : [user.department]).map((d) => <option key={d}>{d}</option>)}
      </select>
      <select name="classification" aria-label="Classification" defaultValue="CONFIDENTIAL">
        {['INTERNAL','CONFIDENTIAL','RESTRICTED'].map((c) => <option key={c}>{c}</option>)}
      </select>
      <input type="file" name="file" aria-label="Upload text or CSV" required accept=".txt,.csv" />
      <button disabled={busy}>Encrypt & store</button>
    </form>}
    {message && <p role="status">{message}</p>}
    {docs.map((doc) => <article className="north-row" key={doc.id}>
      <div className="mr-auto"><strong>{doc.title}</strong><small>{doc.filename} · {doc.department} · {doc.classification}</small></div>
      <button onClick={() => preview(doc)}>Preview</button>
      {doc.view_only || restricted ? <small>View-only</small> : <>
        <button onClick={() => download(doc)}>Download</button><button onClick={() => share(doc)}>Share</button></>}
    </article>)}
  </section>;
}

export function AccessControl({ token, users }) {
  const [directory, setDirectory] = useState(null);
  const [selected, setSelected] = useState('');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const path = '/api/admin/vault/acl';
  useEffect(() => {
    portalFetch(path, { token }).then(setDirectory).catch((err) => setError(err.message));
  }, [token]);
  const doc = directory?.documents.find((d) => d.id === selected) || directory?.documents[0];
  async function update(changes) {
    setSaving(true);
    setError('');
    try {
      const { acl } = await portalFetch(path, { token, method: 'POST', body: { doc_id: doc.id, ...changes } });
      setDirectory({ ...directory, documents: directory.documents.map((d) => d.id === doc.id ? { ...doc, acl } : d) });
    } catch (err) { setError(err.message); }
    finally { setSaving(false); }
  }
  const permissions = ['deny_users','read_only_users','allow_users'];
  function changeUser(id, permission) {
    const changes = {};
    for (const field of permissions) changes[field] = doc.acl[field].filter((value) => value !== id);
    if (permission) changes[permission].push(id);
    update(changes);
  }
  const groups = doc?.acl.allow_departments;
  return <section className="north-panel">
    <h2>Vault Access Control</h2>
    {error && <p role="alert">{error}</p>}
    {doc && <>
      <select aria-label="Protected document" disabled={saving} value={doc.id} onChange={(e) => setSelected(e.target.value)}>
        {directory.documents.map((d) => <option key={d.id} value={d.id}>{d.department} · {d.title}</option>)}
      </select>
      <div className="north-row"><strong>Additional departments</strong>
        {directory.departments.map((d) => <label key={d}><input type="checkbox" disabled={saving} checked={groups.includes(d)}
          onChange={(e) => update({ allow_departments: e.target.checked ? [...groups,d] : groups.filter((v) => v !== d) })} /> {d}</label>)}
      </div>
      {users.map(({employee_id: id, display_name}) => <article key={id} className="north-row">
        <span>{display_name} · {id}</span>
        <select disabled={saving} aria-label={'Access for ' + id}
          value={permissions.find((key) => doc.acl[key].includes(id)) || ''} onChange={(e) => changeUser(id, e.target.value)}>
          <option value="">Inherit policy</option><option value="allow_users">Allow</option>
          <option value="read_only_users">View-Only (No Download)</option><option value="deny_users">Revoke access</option>
        </select>
      </article>)}
    </>}
  </section>;
}

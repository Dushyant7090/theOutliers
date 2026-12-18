import { useState } from 'react';
import { Fingerprint, ShieldCheck, Upload } from 'lucide-react';
import { useLiveData, liveRequest } from './liveApi';

const labels = { CP1: 'Auth & Data Transfers (CP1)', CP2: 'Email Security (CP2)',
  CP3: 'Branch Comms (CP3)', CP4: 'Corporate Vault (CP4)' };

export function Source({ event }) {
  const key = event.checkpoint || 'CP1';
  return <span className={'source-tag ' + key}>{labels[key]}</span>;
}

export function BranchTrust() {
  const { data, error } = useLiveData('branches');
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState('');
  async function change(branch) {
    setBusy(branch.branch_id);
    setFailure('');
    try {
      await liveRequest('branches/' + branch.branch_id + (branch.verified ? '/revoke' : '/reinstate'), {});
    } catch (err) { setFailure(err.message); }
    finally { setBusy(''); }
  }
  return <div className="live-page">
    <div className="panel-heading"><div><h2>Branch certificates</h2><p>Metadata only — E2EE payload unreadable</p></div></div>
    {(error || failure) && <p role="alert">{error || failure}</p>}
    <div className="trust-grid">{data?.branches.map((branch) => <article className="panel" key={branch.branch_id}>
      <div className="panel-heading"><h2>{branch.branch_name}</h2>
        <span className={'flow-result ' + (branch.verified ? 'sent' : 'blocked')}>{branch.verified ? 'Verified' :
          branch.status === 'revoked' ? 'Revoked' : 'Expired or invalid'}</span></div>
      <dl className="case-facts"><div><dt>Messages sent</dt><dd>{branch.messages}</dd></div>
        <div><dt>Files sent</dt><dd>{branch.files}</dd></div></dl>
      <small><Fingerprint size={14} /> SHA-256 fingerprint</small><code>{branch.fingerprint}</code>
      <small>Expires {new Date(branch.expires_at).toLocaleDateString()}</small>
      <button disabled={Boolean(busy)} className="secondary-button" onClick={() => change(branch)}>
        {busy === branch.branch_id ? 'Updating…' : branch.verified ? 'Revoke Certificate' : 'Reinstate'}</button>
    </article>)}</div>
    {data && <details className="panel"><summary>Root CA public key</summary><code>{data.root_key}</code></details>}
  </div>;
}

export function Audit() {
  const [status, setStatus] = useState('');
  async function check() {
    setStatus('Checking…');
    try {
      const result = await liveRequest('audit/verify');
      setStatus(result.verified ? 'Verified · ' + result.count + ' events intact' :
        'Integrity failure · ' + (result.row_id ? 'Row ' + result.row_id + ' · ' + result.event_id : 'Chain head mismatch'));
    } catch (err) { setStatus(err.message); }
  }
  return <div className="live-controls"><button className="secondary-button" onClick={check}>
    <ShieldCheck size={15} /> Verify Audit Integrity</button><small role="status">{status}</small></div>;
}

export function Targeted({ state }) {
  if (!state?.phishing?.length) return null;
  return <section className="panel"><div className="panel-heading"><h2>Phishing targets · 24h</h2><p>T1566 · +25 risk</p></div>
    <div className="live-tags">{state.phishing.map((item) => <span key={item.event_id}>
      {item.employee_name} · {item.employee_id} · {item.metadata.verdict}</span>)}</div>
  </section>;
}

export function Canaries({ state }) {
  return <section className="panel"><div className="panel-heading"><h2>Active Honeytokens</h2><p>D3-DF · Decoy files</p></div>
    <div className="live-tags">{['CNRY-SALES-01', 'CNRY-ENG-01'].map((id) => <span key={id}>
      {id} · {state?.honeytokens?.[id] ? 'Tripped by ' + state.honeytokens[id] : state?.connected ? 'Armed' : 'Offline'}</span>)}</div>
  </section>;
}

export function LeakChecker() {
  const [report, setReport] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function check(file) {
    if (!file || busy) return;
    setBusy(true);
    setReport(null);
    setError('');
    try {
      const form = new FormData();
      form.append('file', file);
      const response = await fetch('/api/live/leak-check', { method: 'POST', body: form });
      if (!response.ok) throw new Error('Unable to inspect file. Choose a text file under 8 MiB.');
      setReport(await response.json());
    } catch (err) { setError(err.message); }
    finally { setBusy(false); }
  }
  async function investigate(event) {
    try {
      const record = await liveRequest('transfers/' + event + '/investigate', {});
      location.hash = 'investigations/' + record.investigation_id;
      setReport(null);
    } catch (err) { setError(err.message); }
  }
  return <section className="panel leak-checker">
    <div className="panel-heading"><div><h2>Verify Leaked File</h2><p>Check a recovered CSV or text file against recorded downloads.</p></div>
      <label onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); check(e.dataTransfer.files[0]); }}>
        <Upload size={15} /> {busy ? 'Checking…' : 'Drop or choose file'}
        <input type="file" disabled={busy} onChange={(e) => { check(e.target.files[0]); e.target.value = ''; }} />
      </label></div>
    {error && <p role="alert">{error}</p>}
    {report && <p role="status">{report.exact ? 'Watermark matched a specific download.' :
      report.total ? report.total + ' candidate downloads. Review the evidence before attributing disclosure.' : 'No matching download found.'}</p>}
    {report?.matches.map((m) => <article className="live-actions" key={m.watermark_id}>
      <div><strong>{m.employee_id} · {m.employee_name} · {m.department}</strong>
        <p>{m.doc_title} · {new Date(m.timestamp).toLocaleString()} · {m.session_id}</p>
        <small>{m.method} · {m.matched_rows} matching rows</small></div>
      <button className="secondary-button" onClick={() => investigate(m.event_id)}>Open Investigation Case</button>
    </article>)}
  </section>;
}

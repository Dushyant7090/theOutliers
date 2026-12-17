import { useEffect, useState } from 'react';
import { AlertCircle, CheckCircle2, Mail, ScanLine, ShieldCheck, Trash2, Upload } from 'lucide-react';

const modes = { paste: 'Paste Email', file: 'Upload Email File', raw: 'Raw Email' };
const authHelp = {
  spf: 'Whether the sending server was authorized for the envelope sender domain.',
  dkim: 'Whether a signature from a domain validated.',
  dmarc: 'Whether SPF or DKIM aligned with the visible From domain.',
};
const pct = (value) => value == null ? 'Unavailable' : (100 * value).toFixed(1) + '%';

async function api(path, options = {}) {
  const response = await fetch('/api/email' + path, options);
  if (response.status === 204) return null;
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error || 'The request could not be completed.');
  return body;
}

function useResource(path, initial) {
  const [data, setData] = useState(initial);
  const [error, setError] = useState('');
  const [revision, refresh] = useState(0);
  useEffect(() => {
    const abort = new AbortController();
    api(path, { signal: abort.signal }).then(setData).catch((failure) => {
      if (!abort.signal.aborted) setError(failure.message);
    });
    return () => abort.abort();
  }, [path, revision]);
  return [data, error, () => refresh((count) => count + 1)];
}

export function EmailEvaluation() {
  const [report, error] = useResource('/evaluation', null);
  return <section className="panel email-panel">
    <div className="panel-heading">
      <div>
        <h2>Checkpoint 2 · Email Security</h2>
        <p>{report?.evaluation_scope ? report.evaluation_scope + ' Performance on current email traffic may differ.' : 'Held-out evaluation of email content and combined detection.'}</p>
      </div>
    </div>
    {error && <p role="alert" className="placeholder">{error}</p>}
    {!report && !error && <p role="status" className="placeholder">Loading held-out results…</p>}
    {report?.available === false && <p className="placeholder">No email evaluation has been run on this installation.</p>}
    {report?.nlp && <>
      <dl className="evaluation-metrics">
        {[
          ['Combined precision', pct(report.combined.precision), 'Share of flagged emails that were phishing.'],
          ['Combined recall', pct(report.combined.recall), 'Share of phishing emails caught.'],
          ['Combined F1', pct(report.combined.f1), 'Harmonic mean of precision and recall.'],
          ['Combined accuracy', pct(report.combined.accuracy), 'Overall classification accuracy on held-out corpus.'],
          ['NLP F1', pct(report.nlp.f1), 'Standalone TF-IDF + Logistic Regression score.'],
        ].map(([name, value, help]) => <div key={name}><dt><abbr tabIndex={0} title={help}>{name}</abbr></dt><dd>{value}</dd></div>)}
      </dl>
      <div className="evaluation-grid">
        {Object.entries({ nlp: 'Standalone content model', combined: 'Combined analyzer' }).map(([key, label]) =>
          <table key={key}><caption>{label}</caption><tbody>
            {Object.entries({precision: 'Precision', recall: 'Recall', f1: 'F1 score', accuracy: 'Accuracy',
              tp: 'True positives', tn: 'True negatives', fp: 'False positives', fn: 'False negatives'}).map(([field, title]) =>
              <tr key={field}><th scope="row">{title}</th><td>{field.length === 2 && field !== 'f1' ? report[key][field] : pct(report[key][field])}</td></tr>)}
          </tbody></table>)}
      </div>
    </>}
  </section>;
}

function DirectorySettings() {
  const [directory, error] = useResource('/configuration', null);
  const [status, setStatus] = useState('');
  async function save(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const employees = {};
    for (const line of form.get('employees').split('\n').map((value) => value.trim()).filter(Boolean)) {
      const parts = line.split('=');
      if (parts.length !== 2) { setStatus('Enter one Name = address per line.'); return; }
      employees[parts[0].trim()] = parts[1].trim();
    }
    try {
      await api('/configuration', { method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domains: form.get('domains').split(/[\s,]+/).filter(Boolean), employees }) });
      setStatus('Trusted identities saved.');
    } catch (failure) { setStatus(failure.message); }
  }
  return <details className="panel email-panel email-settings">
    <summary>Trusted domains and identities</summary>
    <p className="email-summary-note">Optional. Configure domains and known addresses for organization and employee comparisons.</p>
    {error && <p role="alert" className="email-alert">{error}</p>}
    {directory && <form className="email-fields" onSubmit={save}>
      <label>Trusted domains<textarea name="domains" rows={2} placeholder="company.com&#10;partner.org" defaultValue={directory.domains.join('\n')} /></label>
      <label>Known employees · Name = address<textarea name="employees" rows={3} placeholder="Jane Doe = jane@company.com"
        defaultValue={Object.entries(directory.employees).map(([name, address]) => name + ' = ' + address).join('\n')} /></label>
      <div className="email-form-footer"><button className="run-button">Save trusted identities</button>
        {status && <span role="status" className="email-inline-status">{status}</span>}</div>
    </form>}
  </details>;
}

function Result({ result, Workflow, openRelated }) {
  const [caseRecord, setCaseRecord] = useState(null);
  const [error, setError] = useState('');
  const message = result.message;
  const related = result.related_activity;
  const route = '/api/email/analysis/' + result.id;
  async function openCase() {
    try { setCaseRecord(await api('/analysis/' + result.id + '/investigation')); }
    catch (failure) { setError(failure.message); }
  }
  return <section className="panel email-panel" aria-labelledby="email-verdict">
    <div className="panel-heading">
      <div>
        <h2 id="email-verdict">{result.verdict}</h2>
        <p><strong>{message.subject || '(No subject)'}</strong>{message.sender ? ' · ' + message.sender : ''}</p>
      </div>
      <span className={'evidence-pill ' + result.severity.toLowerCase()}>{result.severity} · {result.risk}/100</span>
    </div>

    <div className="case-findings">
      <h3>Assessment</h3>
      <p>{result.rules[0]?.explanation || (result.nlp_score >= .5
        ? 'The content model found similarities to phishing email in its training data.' : 'The available checks produced few or no concerning signals.')}</p>
      <p>Risk is a review priority. A low score does not guarantee the email is safe.</p>
      {result.model_notice && <p role="status">{result.model_notice}</p>}
    </div>

    <h3>Sender and links</h3>
    <p>{result.identity?.registered_address_for_name
      ? 'Configured address for this display name: ' + result.identity.registered_address_for_name
      : result.identity?.domain ? 'Sender domain: ' + result.identity.domain : 'Sender identity comparison was unavailable.'}</p>
    {result.rules.length > 0 && <ul>{result.rules.slice(0, 12)
      .map((rule, index) => <li key={rule.id + index}>{rule.explanation}</li>)}</ul>}

    <h3>Authentication</h3>
    {result.authentication ? <div className="email-auth">{Object.entries(result.authentication).map(([method, item]) =>
      <div key={method}><strong>{method.toUpperCase()} · <span className={item.status === 'Pass' ? 'email-pass' : item.status === 'Fail' ? 'email-fail' : ''}>{item.status}</span></strong>
        <small>{authHelp[method]}</small><small>{item.source}</small></div>)}</div>
      : <p>Authentication details were excluded from the saved summary.</p>}

    <h3>Attachments</h3>
    <p>{result.attachments?.length ? result.attachments.length + ' item(s) inspected through metadata.' : 'No attachment metadata available.'}</p>

    <h3>What to do next</h3>
    <ul>{result.actions.map((action) => <li key={action}>{action}</li>)}</ul>
    {related ? <p><button className="secondary-button" onClick={() => openRelated(related)}>Open related data leak investigation</button></p>
      : <p>No related corporate activity evidence was available for this email.</p>}

    {message.body && <details className="evidence-details"><summary>Preview email text</summary><pre className="raw-evidence">{message.body}</pre></details>}
    <details className="evidence-details">
      <summary>View technical evidence</summary>
      <p>Content classifier score: {pct(result.nlp_score)}. Risk uses the strongest indicator per group, subject to its cap.</p>
      <dl className="email-breakdown">{Object.entries(result.breakdown).map(([key, points]) =>
        <div key={key}><dt>{key === 'nlp' ? 'Content model' : key}</dt><dd>{points} points</dd></div>)}</dl>
      <p>Available: {Object.keys(result.checks).filter((key) => result.checks[key]).join(', ') || 'none'}.
        {' '}Unavailable: {Object.keys(result.checks).filter((key) => !result.checks[key]).join(', ') || 'none'}.</p>
      {(result.urls || []).map((link, index) => <p className="email-wrap" key={index}>{link.url} {link.findings.join(' ')}</p>)}
      {(result.attachments || []).map((item, index) => <p className="email-wrap" key={index}>{item.name} · {item.mime} · {item.size == null ? 'size unavailable' : item.size + ' bytes'} {item.findings.join(' ')}</p>)}
      <pre className="raw-evidence">{JSON.stringify({ message, indicators: result.rules }, null, 2)}</pre>
    </details>

    {result.saved && <div className="email-actions">
      {result.severity !== 'Low' && <button className="run-button" onClick={openCase}>Open email investigation</button>}
      <a className="report-link" href={route + '/report'}>Download report</a>
    </div>}
    {error && <p role="alert">{error}</p>}
    {caseRecord && <Workflow detail={{ id: result.id, investigation: caseRecord }} endpoint={route} />}
  </section>;
}

export default function EmailSecurity({ Workflow, openRelated }) {
  const [mode, setMode] = useState('paste');
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [save, setSave] = useState(false);
  const [filter, setFilter] = useState('');
  const [verdict, setVerdict] = useState('');
  const [status] = useResource('/model-status', null);
  const [history, historyError, refreshHistory] = useResource('/history', []);

  async function submit(event) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const file = data.get('email');
    if (mode === 'file' && (!file?.size || file.size > 2 * 1024 * 1024)) {
      setError('Choose an .eml file up to 2 MiB.');
      return;
    }
    data.set('save', String(save));
    data.set('save_body', String(save && data.has('save_body')));
    const payload = { ...Object.fromEntries(data), save, save_body: data.get('save_body') === 'true' };
    setError('');
    setBusy(true);
    try {
      setResult(await api(mode === 'file' ? '/analyze-file' : '/analyze', {
        method: 'POST', ...(mode === 'file' ? { body: data }
          : { body: JSON.stringify(payload), headers: { 'Content-Type': 'application/json' } }),
      }));
      if (save) refreshHistory();
    } catch (failure) { setError(failure.message); }
    finally { setBusy(false); }
  }

  async function historyAction(id, method) {
    setError('');
    try {
      const entry = await api('/analysis/' + id, { method });
      if (method === 'DELETE') {
        if (result?.id === id) setResult(null);
        refreshHistory();
      } else setResult(entry);
    } catch (failure) { setError(failure.message); }
  }

  const optionalFields = [
    ['sender_name', 'Sender name', 'e.g. Jane Doe'],
    ['sender', 'Sender address', 'e.g. sender@company.com'],
    ['recipient', 'Recipient address', 'e.g. you@company.com'],
    ['reply_to', 'Reply-To address', 'e.g. reply@domain.com'],
  ];

  const filteredHistory = history.filter((item) => (!verdict || item.verdict === verdict) &&
    [item.subject, item.sender, item.category].join(' ').toLowerCase().includes(filter.toLowerCase()));

  return <div className="email-workspace">
    <div className="email-main">
      <section className="panel email-panel">
        <div className="panel-heading">
          <div>
            <h2>Analyze an email</h2>
            <p>Analyzed locally on this machine. Links and attachments are inspected as text and metadata.</p>
          </div>
          <span className="panel-icon-badge"><Mail size={16} /></span>
        </div>
        {status && <div className={'email-model-pill ' + (status.available ? 'ready' : 'unavailable')}>
          {status.available ? <CheckCircle2 size={14} /> : <AlertCircle size={14} />}
          <span>{status.available ? 'Content model ready · ' + status.backend : status.message}</span>
        </div>}
        <div className="segmented email-modes" role="group" aria-label="Email input method">
          {Object.entries(modes).map(([key, label]) => <button type="button" key={key} disabled={busy}
            aria-pressed={key === mode} onClick={() => { setMode(key); setError(''); }}>{label}</button>)}
        </div>
        <form className="email-fields" onSubmit={submit}>
          {mode === 'paste' && <>
            <label>Subject<input type="text" name="subject" maxLength={2000} placeholder="Email subject line" /></label>
            <label>Email body<textarea name="body" rows={7} maxLength={120000} placeholder="Paste email content here..." /></label>
            <details className="evidence-details"><summary>Optional sender information and headers</summary>
              <div className="email-fields">
                <div className="email-field-grid">
                  {optionalFields.map(([name, label, placeholder]) =>
                    <label key={name}>{label}<input type="text" name={name} maxLength={2000} placeholder={placeholder} /></label>)}
                </div>
                <label>Email headers<textarea name="headers" rows={4} maxLength={32000} placeholder="Authentication-Results: ...&#10;Received: ..." /></label>
              </div>
            </details>
          </>}
          {mode === 'file' && <div className="email-dropzone">
            <label className="email-dropzone-label">
              <span className="email-dropzone-title"><Upload size={15} /> Original .eml file (up to 2 MiB)</span>
              <input name="email" type="file" accept=".eml,message/rfc822" required />
              <small>In your mail app, look for Download message, Save as, or Show original.</small>
            </label>
          </div>}
          {mode === 'raw' && <label>Raw email<textarea name="raw" rows={10} required placeholder="Paste raw RFC email headers and body..." />
            <small>Copy the full message source, including headers and body, from Show original or View source.</small></label>}
          <div className="email-form-footer">
            <div className="email-checkbox-group">
              <label className="email-checkbox"><input type="checkbox" checked={save} onChange={(event) => setSave(event.target.checked)} />
                Save analysis and subject/sender to local history</label>
              {save && <label className="email-checkbox"><input type="checkbox" name="save_body" /> Also retain message contents and technical evidence</label>}
            </div>
            <button className="run-button" disabled={busy}><ScanLine size={15} /> {busy ? 'Analyzing…' : 'Analyze Email'}</button>
          </div>
        </form>
        {error && <p role="alert" className="email-alert">{error}</p>}
      </section>

      {result && <Result key={result.id + ':' + Boolean(result.message.body)} result={result} Workflow={Workflow} openRelated={openRelated} />}
    </div>

    <aside className="email-aside">
      <section className="panel email-panel">
        <div className="panel-heading">
          <div><h2>Saved analyses</h2><p>History of locally stored email checks.</p></div>
          <span className="count-pill">{history.length}</span>
        </div>
        <div className="email-history-filters">
          <label>Search<input type="search" value={filter} placeholder="Search subject, sender or category" onChange={(event) => setFilter(event.target.value)} /></label>
          <label>Verdict<select value={verdict} onChange={(event) => setVerdict(event.target.value)}>
            <option value="">All verdicts</option>{[...new Set(history.map((item) => item.verdict))].map((item) => <option key={item}>{item}</option>)}
          </select></label>
        </div>
        {historyError && <p role="alert" className="email-alert">{historyError}</p>}
        <div className="email-history-list">
          {filteredHistory.map((item) =>
            <div key={item.id} className="email-history-row">
              <div className="email-history-meta">
                <button className="text-button" onClick={() => historyAction(item.id, 'GET')}>
                  {item.subject || '(No subject)'}
                </button>
                <small>{item.sender || 'Sender unavailable'} · {new Date(item.analyzed_at).toLocaleString()}</small>
                <div className="email-history-tags">
                  <span className="email-history-verdict">{item.verdict}</span>
                  <span className="email-history-risk">{item.risk}/100</span>
                </div>
              </div>
              <button className="email-delete-btn" title="Delete saved analysis" aria-label="Delete saved analysis"
                onClick={() => { if (window.confirm('Delete this saved analysis and its investigation notes?')) historyAction(item.id, 'DELETE'); }}>
                <Trash2 size={14} />
              </button>
            </div>)}
          {!history.length && <div className="email-empty"><ShieldCheck size={18} /><span>Saved emails will appear here.</span></div>}
          {history.length > 0 && !filteredHistory.length && <div className="email-empty"><span>No saved analyses match your filter.</span></div>}
        </div>
      </section>

      <DirectorySettings />
    </aside>
  </div>;
}

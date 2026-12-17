import { useEffect, useState } from 'react';
import {
  AlertTriangle, ArrowRight, ChevronRight, FileWarning, Globe2, Link2, Mail,
  Play, Search, ShieldAlert, ShieldCheck, Upload, UserCheck,
} from 'lucide-react';
import { dayLabel, number } from './format';

const times = new Intl.DateTimeFormat('en-GB', {
  hour: '2-digit', minute: '2-digit', second: '2-digit', timeZone: 'Asia/Kolkata',
});
const timeLabel = (value) => value ? times.format(new Date(value)) : '—';

export const threatLabels = {
  executive_impersonation: 'Executive impersonation',
  trusted_domain_impersonation: 'Trusted-domain impersonation',
  credential_phishing: 'Credential phishing',
  suspicious_attachment: 'Suspicious attachment',
  reply_to_mismatch: 'Suspicious Reply-To mismatch',
  auth_spoofing: 'Authentication spoofing',
  benign: 'No threat detected',
};

export function EmailDetailPanel({ detail, dataset, loading, error, onRetry, onOpenLeak, WorkflowComponent }) {
  if (error) return <div className="panel placeholder" role="alert">{error} {onRetry && <button className="text-button" onClick={onRetry}>Retry</button>}</div>;
  if (loading) return <div className="panel placeholder" role="status">Loading email investigation details…</div>;
  if (!detail) return <div className="panel placeholder">Select a flagged message or run a manual email check to inspect evidence.</div>;

  const ev = detail.supporting_evidence || {};
  const auth = ev.authentication || {};
  const urls = ev.urls || [];
  const mismatches = ev.link_mismatches || [];
  const attachments = ev.attachments || [];
  const correlations = detail.correlated_leaks || [];
  const breakdown = detail.score_breakdown || {};

  return <section className="panel flow-panel" aria-labelledby="email-detail-title">
    <div className="panel-heading">
      <div>
        <h2 id="email-detail-title">{detail.subject || '(No subject)'}</h2>
        <p>{detail.threat_label} · {dayLabel(detail.timestamp)} {timeLabel(detail.timestamp)} (UTC+05:30)</p>
      </div>
      <span className={'evidence-pill ' + detail.severity.toLowerCase()}>
        {detail.severity} · {detail.risk_score}/100
      </span>
    </div>

    <div className="email-qa-grid">
      <div>
        <span>Who sent it?</span>
        <strong>{detail.sender.name || 'Unknown sender'} &lt;{detail.sender.email || '—'}&gt;</strong>
        <small>Reply-To: {detail.sender.reply_to || detail.sender.email || '—'}</small>
      </div>
      <div>
        <span>Who received it?</span>
        <strong>{detail.recipient || '—'}</strong>
        <small>{detail.employee_id ? 'Employee ' + detail.employee_id : 'Manual submission'}</small>
      </div>
      <div>
        <span>Trusted identity claim?</span>
        <strong>
          {ev.matched_employee
            ? `Matches ${ev.matched_employee.display_name} (${ev.matched_employee.role})`
            : ev.is_known_partner ? 'Known external partner domain' : 'No directory employee match'}
        </strong>
        <small>
          {ev.domain_lookalike
            ? `Lookalike domain targeting ${ev.domain_lookalike.target}`
            : ev.is_external_sender ? 'External sender domain' : 'Corporate domain'}
        </small>
      </div>
      <div>
        <span>Linked to another incident?</span>
        <strong>{correlations.length ? `${correlations.length} correlated data leak(s)` : 'No linked data leak'}</strong>
        <small>{detail.interactions?.length ? `${detail.interactions.length} recorded email interaction(s)` : 'No recorded user click/open'}</small>
      </div>
    </div>

    <div className="case-findings">
      <h3>Why this email was flagged</h3>
      {detail.detection_explanations?.length
        ? <ul>{detail.detection_explanations.map((line) => <li key={line}>{line}</li>)}</ul>
        : <p>No suspicious signals exceeded the threshold. Risk score reflects low investigation priority.</p>}

      <h3>What does the message request? (Safe plain-text preview)</h3>
      <pre className="safe-email-body">{detail.body || '(Empty message body)'}</pre>

      <h3>What should the investigator do next?</h3>
      <ul>{(detail.recommended_actions || []).map((action) => <li key={action}>{action}</li>)}</ul>
    </div>

    {correlations.length > 0 && (
      <div className="correlation-box">
        <div className="panel-heading">
          <div>
            <h3>Cross-Checkpoint Correlation Timeline</h3>
            <p>{correlations[0].summary}</p>
          </div>
          {onOpenLeak && (
            <button className="run-button" type="button" onClick={() => onOpenLeak(correlations[0].leak_incident_id)}>
              Open Data Leak Incident <ArrowRight size={14} />
            </button>
          )}
        </div>
        <div className="correlation-stages">
          {correlations[0].observed_evidence.map((step, index) => (
            <div className="correlation-step" key={step.reference_id + index}>
              <span className="step-badge">{step.stage}</span>
              <strong>{step.detail}</strong>
              <small>{dayLabel(step.timestamp)} {timeLabel(step.timestamp)} · {step.source} · <code>{step.reference_id}</code></small>
            </div>
          ))}
        </div>
        <p className="correlation-caveat">
          <strong>Strength:</strong> {correlations[0].strength} ·{' '}
          <strong>Email→Click:</strong> {correlations[0].temporal_associations.email_to_interaction_seconds}s ·{' '}
          <strong>Email→Leak:</strong> {correlations[0].temporal_associations.email_to_leak_seconds}s.{' '}
          {correlations[0].caveat}
        </p>
      </div>
    )}

    <div className="email-signals-grid">
      <div className="signal-card">
        <h4>Authentication (Simulated / Unverified)</h4>
        <div className="auth-badges">
          <span>SPF: <strong>{auth.spf || 'none'}</strong></span>
          <span>DKIM: <strong>{auth.dkim || 'none'}</strong></span>
          <span>DMARC: <strong>{auth.dmarc || 'none'}</strong></span>
        </div>
        <small>{auth.disclaimer}</small>
      </div>
      <div className="signal-card">
        <h4>NLP & Risk Score Breakdown</h4>
        <p><strong>NLP score:</strong> {Math.round((detail.nlp_score || 0) * 100)}% suspicious phrasing (+{breakdown.nlp_contribution ?? 0} pts)</p>
        <p><strong>Rule subtotal:</strong> +{breakdown.rule_subtotal ?? 0} pts</p>
        <small>{breakdown.note}</small>
      </div>
    </div>

    <details className="evidence-details">
      <summary>Static URL & Domain Analysis <span>{urls.length} URL(s) · {mismatches.length} mismatch(es)</span></summary>
      {mismatches.length > 0 && (
        <ul className="static-list">
          {mismatches.map((m, idx) => (
            <li key={idx}><strong>Link mismatch:</strong> Displayed <code>{m.displayed}</code> → Actual <code>{m.actual}</code></li>
          ))}
        </ul>
      )}
      {urls.length ? (
        <ul className="static-list">
          {urls.map((u) => (
            <li key={u.url}>
              <code>{u.url}</code> ({u.trusted ? 'Trusted domain' : 'External/unverified'})
              {u.suspicious_reasons?.length > 0 && ` — ${u.suspicious_reasons.join('; ')}`}
            </li>
          ))}
        </ul>
      ) : <p className="evidence-key">No URLs present in this message.</p>}
    </details>

    <details className="evidence-details">
      <summary>Attachment Metadata Analysis <span>{attachments.length} attachment(s)</span></summary>
      {attachments.length ? (
        <ul className="static-list">
          {attachments.map((att, idx) => (
            <li key={idx}>
              <code>{att.name}</code> (.{att.extension}, {number.format(att.size_bytes)} B)
              {att.double_extension && ' — Misleading double extension'}
              {att.unsafe_extension && !att.double_extension && ' — Potentially unsafe extension'}
              {att.unexpected_type && ' — Unexpected macro/HTML/archive type'}
            </li>
          ))}
        </ul>
      ) : <p className="evidence-key">No attachments present.</p>}
    </details>

    <details className="evidence-details">
      <summary>Triggered Rules & Technical Breakdown <span>{detail.triggered_rules?.length || 0} rule(s)</span></summary>
      <div className="event-table" role="table" aria-label="Triggered phishing rules">
        {(detail.triggered_rules || []).map((rule) => (
          <div className="event-row" role="row" key={rule.rule_id}>
            <span role="cell">+{rule.severity_contribution}</span>
            <strong role="cell">{rule.rule_id}</strong>
            <span role="cell">{rule.explanation} {rule.weak_indicator && <em>(weak indicator)</em>}</span>
          </div>
        ))}
      </div>
    </details>

    {WorkflowComponent && !detail.manual_submission && (
      <WorkflowComponent key={detail.message_id} detail={detail} dataset={dataset} endpointPrefix="/api/emails" />
    )}
  </section>;
}

function ManualAnalyzer({ dataset, fetchData }) {
  const [form, setForm] = useState({
    sender_name: '', sender_email: '', recipient_email: '', reply_to: '',
    subject: '', body: '', urls: '', attachment_names: '',
    spf_result: 'none', dkim_result: 'none', dmarc_result: 'none',
  });
  const [emlFile, setEmlFile] = useState(null);
  const [result, setResult] = useState(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');

  async function submitForm(event) {
    event.preventDefault();
    setRunning(true);
    setError('');
    try {
      const url = '/api/emails/analyze?dataset=' + encodeURIComponent(dataset);
      if (emlFile) {
        const body = new FormData();
        body.append('file', emlFile);
        const resp = await fetch(url, { method: 'POST', body });
        const json = await resp.json();
        if (!resp.ok) throw new Error(json.error || 'Failed to analyze .eml file.');
        setResult(json);
      } else {
        setResult(await fetchData(url, undefined, 'POST', form));
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setRunning(false);
    }
  }

  function loadExample() {
    setEmlFile(null);
    setForm({
      sender_name: 'IT Helpdesk',
      sender_email: 'support@ft0.example',
      recipient_email: 'employee0001@fto.example',
      reply_to: 'verify@quickbox.example',
      subject: 'Urgent: SSO password verification required before EOD',
      body: 'Hello,\n\nYour corporate SSO session expires in 2 hours. Sign in via [https://sso.fto.example/login](https://sso.fto.example.ft0.example/auth?redirect=token) with your password to avoid lockout.',
      urls: '',
      attachment_names: '',
      spf_result: 'fail',
      dkim_result: 'none',
      dmarc_result: 'fail',
    });
  }

  return <div className="manual-layout">
    <form className="panel manual-form" onSubmit={submitForm}>
      <div className="panel-heading">
        <div><h2>Manual Email & .eml Analyzer</h2><p>Analyze untrusted emails independently of ground truth. Links and attachments are never opened or executed.</p></div>
        <button type="button" className="text-button" onClick={loadExample}>Load sample phish</button>
      </div>
      <div className="manual-grid">
        <label>Sender name<input type="text" value={form.sender_name} onChange={(e) => setForm({ ...form, sender_name: e.target.value })} placeholder="e.g. Allison Hill" /></label>
        <label>Sender email<input type="email" value={form.sender_email} onChange={(e) => setForm({ ...form, sender_email: e.target.value })} placeholder="sender@example.com" /></label>
        <label>Recipient email<input type="email" value={form.recipient_email} onChange={(e) => setForm({ ...form, recipient_email: e.target.value })} placeholder="employee@fto.example" /></label>
        <label>Reply-To<input type="email" value={form.reply_to} onChange={(e) => setForm({ ...form, reply_to: e.target.value })} placeholder="Optional Reply-To address" /></label>
      </div>
      <label>Subject<input type="text" value={form.subject} onChange={(e) => setForm({ ...form, subject: e.target.value })} placeholder="Email subject line" /></label>
      <label>Email body (or raw RFC headers + body)<textarea rows={5} value={form.body} onChange={(e) => setForm({ ...form, body: e.target.value })} placeholder="Paste plain email text here..." /></label>
      <div className="manual-grid">
        <label>Attachment names (comma-separated)<input type="text" value={form.attachment_names} onChange={(e) => setForm({ ...form, attachment_names: e.target.value })} placeholder="e.g. invoice.pdf.exe" /></label>
        <label>Additional URLs<input type="text" value={form.urls} onChange={(e) => setForm({ ...form, urls: e.target.value })} placeholder="https://..." /></label>
      </div>
      <div className="manual-auth-row">
        <label>SPF<select value={form.spf_result} onChange={(e) => setForm({ ...form, spf_result: e.target.value })}>
          {['none', 'pass', 'fail', 'softfail', 'neutral'].map((v) => <option key={v}>{v}</option>)}
        </select></label>
        <label>DKIM<select value={form.dkim_result} onChange={(e) => setForm({ ...form, dkim_result: e.target.value })}>
          {['none', 'pass', 'fail', 'neutral'].map((v) => <option key={v}>{v}</option>)}
        </select></label>
        <label>DMARC<select value={form.dmarc_result} onChange={(e) => setForm({ ...form, dmarc_result: e.target.value })}>
          {['none', 'pass', 'fail', 'neutral'].map((v) => <option key={v}>{v}</option>)}
        </select></label>
        <label className="eml-upload"><Upload size={14} /> Or upload .eml
          <input type="file" accept=".eml" onChange={(e) => setEmlFile(e.target.files?.[0] || null)} />
        </label>
      </div>
      {emlFile && <p className="run-status">Selected .eml file: <strong>{emlFile.name}</strong> <button type="button" className="text-button" onClick={() => setEmlFile(null)}>Clear</button></p>}
      <div><button className="run-button" disabled={running}><Play size={14} />{running ? 'Analyzing…' : 'Run Email Analysis'}</button></div>
      {error && <p className="placeholder" role="alert">{error}</p>}
    </form>
    <EmailDetailPanel detail={result} dataset={dataset} loading={running} error="" />
  </div>;
}

export default function EmailSecurity({ dataset, overview, fetchData, onOpenLeak, WorkflowComponent, preselectId }) {
  const [tab, setTab] = useState('inbox');
  const [selected, setSelected] = useState(preselectId || null);
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [filters, setFilters] = useState({ search: '', threat: '', severity: '', correlatedOnly: false });
  const [sort, setSort] = useState('risk');

  useEffect(() => {
    if (preselectId) {
      setSelected(preselectId);
      setTab('inbox');
    } else if (overview?.emails?.length && !overview.emails.some((e) => e.message_id === selected)) {
      setSelected(overview.emails[0].message_id);
    }
  }, [overview, preselectId]);

  useEffect(() => {
    if (!selected || !overview?.available) return;
    const abort = new AbortController();
    setLoading(true);
    setDetailError('');
    fetchData(`/api/emails/${encodeURIComponent(selected)}?dataset=${encodeURIComponent(dataset)}`, abort.signal)
      .then(setDetail)
      .catch((err) => { if (!abort.signal.aborted) setDetailError(err.message); })
      .finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [selected, dataset, overview, fetchData]);

  if (!overview) return <div className="panel placeholder" role="status">Loading email security findings…</div>;
  if (!overview.available) {
    return <>
      <div className="panel placeholder">{overview.reason || 'This dataset has no raw/email_messages.csv. You can still analyze manual emails below.'}</div>
      <ManualAnalyzer dataset={dataset} fetchData={fetchData} />
    </>;
  }

  const emails = overview.emails || [];
  const filtered = emails
    .filter((item) => (!filters.threat || item.suspected_threat_category === filters.threat)
      && (!filters.severity || item.severity === filters.severity)
      && (!filters.correlatedOnly || item.has_correlated_leak)
      && [item.sender.name, item.sender.email, item.recipient, item.subject, item.short_explanation]
        .join(' ').toLowerCase().includes(filters.search.trim().toLowerCase()))
    .sort((a, b) => sort === 'date' ? b.timestamp.localeCompare(a.timestamp)
      : sort === 'nlp' ? b.nlp_score - a.nlp_score
      : b.risk_score - a.risk_score || b.timestamp.localeCompare(a.timestamp));

  const c = overview.counts;
  return <>
    <div className="email-metrics">
      <article className="metric"><span className="metric-icon mint"><Mail size={18} /></span><div><h2>Emails analyzed</h2><strong>{number.format(c.totalEmails)}</strong><p>Raw messages scanned</p></div></article>
      <article className="metric"><span className="metric-icon amber"><ShieldAlert size={18} /></span><div><h2>Suspicious detected</h2><strong>{number.format(c.suspiciousEmails)}</strong><p>Flagged for triage</p></div></article>
      <article className="metric"><span className="metric-icon violet"><UserCheck size={18} /></span><div><h2>Impersonation attempts</h2><strong>{number.format(c.impersonationAttempts)}</strong><p>Identity &amp; domain spoofs</p></div></article>
      <article className="metric"><span className="metric-icon amber"><AlertTriangle size={18} /></span><div><h2>Critical &amp; High risk</h2><strong>{number.format(c.criticalAndHigh)}</strong><p>Priority investigations</p></div></article>
      <article className="metric"><span className="metric-icon cyan"><Link2 size={18} /></span><div><h2>Linked to data leaks</h2><strong>{number.format(c.correlatedWithLeaks)}</strong><p>Cross-checkpoint chains</p></div></article>
    </div>

    <section className="panel security-summary">
      <div className="panel-heading">
        <div><h2>Email Security Summary</h2><p>{overview.summary}</p></div>
        <div className="segmented" role="tablist" aria-label="Email security view">
          <button type="button" aria-pressed={tab === 'inbox'} onClick={() => setTab('inbox')}>Suspicious Inbox ({c.suspiciousEmails})</button>
          <button type="button" aria-pressed={tab === 'manual'} onClick={() => setTab('manual')}>Manual &amp; .eml Analyzer</button>
        </div>
      </div>
    </section>

    {tab === 'manual' ? (
      <ManualAnalyzer dataset={dataset} fetchData={fetchData} />
    ) : (
      <div className="investigations-layout">
        <section className="panel queue-panel" aria-labelledby="email-inbox-title">
          <div className="panel-heading">
            <div><h2 id="email-inbox-title">Suspicious email inbox</h2><p>Select a flagged email to investigate.</p></div>
            <span className="count-pill">{filtered.length}</span>
          </div>
          <div className="queue-filter">
            <label>Search inbox<input type="search" value={filters.search} placeholder="Sender, recipient, subject..."
              onChange={(e) => setFilters({ ...filters, search: e.target.value })} /></label>
            <label>Sort by<select value={sort} onChange={(e) => setSort(e.target.value)}>
              <option value="risk">Highest risk</option><option value="date">Most recent</option><option value="nlp">NLP score</option>
            </select></label>
            <label>Threat category<select value={filters.threat} onChange={(e) => setFilters({ ...filters, threat: e.target.value })}>
              <option value="">All categories</option>
              {Object.entries(threatLabels).filter(([k]) => k !== 'benign').map(([k, label]) => <option key={k} value={k}>{label}</option>)}
            </select></label>
            <label>Severity<select value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })}>
              <option value="">All levels</option>
              {['Critical', 'High', 'Medium', 'Low'].map((l) => <option key={l}>{l}</option>)}
            </select></label>
          </div>
          <label className="checkbox-filter">
            <input type="checkbox" checked={filters.correlatedOnly} onChange={(e) => setFilters({ ...filters, correlatedOnly: e.target.checked })} />
            Only show emails linked to data leaks ({c.correlatedWithLeaks})
          </label>
          <div className="case-list">
            {filtered.length === 0 && <p className="empty-queue">No flagged emails match your current filters.</p>}
            {filtered.map((item) => (
              <button className="case" key={item.message_id} aria-pressed={selected === item.message_id} onClick={() => setSelected(item.message_id)}>
                <span className="case-icon"><Mail size={17} /></span>
                <span className="case-copy">
                  <strong>{item.sender.name || item.sender.email} · {item.subject}</strong>
                  <small>{item.sender.email} → {item.recipient} · {dayLabel(item.timestamp)} {timeLabel(item.timestamp)}</small>
                  <small className="case-reason">{item.threat_label} — {item.short_explanation}</small>
                  {item.has_correlated_leak && <small className="linked-badge">Linked to Data Leak</small>}
                </span>
                <span className={'case-risk ' + item.severity.toLowerCase()}>{item.severity}<strong>{item.risk_score}</strong></span>
                <ChevronRight className="case-arrow" size={15} />
              </button>
            ))}
          </div>
        </section>

        <EmailDetailPanel
          detail={detail}
          dataset={dataset}
          loading={loading}
          error={detailError}
          onOpenLeak={onOpenLeak}
          WorkflowComponent={WorkflowComponent}
        />
      </div>
    )}
  </>;
}

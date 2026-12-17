import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  Activity, ArrowRight, ArrowUpRight, CalendarDays, ChevronRight, CircleHelp,
  Database, Fingerprint, FolderLock, GitFork, Globe2, HardDrive, LayoutDashboard,
  Layers3, Link2, Mail, Play, ShieldAlert, UserCheck, Users,
} from 'lucide-react';
import LeakCharts from './LeakCharts';
import Evaluation from './Evaluation';
import EmailSecurity, { EmailDetailPanel, threatLabels } from './EmailSecurity';
import { bytes, dayLabel, number } from './format';
import './styles.css';

const scenarioIcons = {
  insider_data_leakage: FolderLock,
  account_compromise: Fingerprint,
  unauthorized_external_email: Mail,
  large_confidential_transfer: HardDrive,
  repeated_suspicious_transfers: GitFork,
};
const labels = {
  insider_data_leakage: 'Unapproved confidential transfer',
  account_compromise: 'Possible account compromise',
  unauthorized_external_email: 'Unapproved external attachment',
  large_confidential_transfer: 'Unusually large transfer',
  repeated_suspicious_transfers: 'Repeated confidential transfers',
  ...threatLabels,
};
const datasetNames = {
  employees: 'Employees', auth_logs: 'Sign-ins', file_logs: 'File activity',
  network_logs: 'Network traffic', email_logs: 'Email activity',
};
const impersonationCategories = new Set([
  'executive_impersonation', 'trusted_domain_impersonation', 'auth_spoofing', 'reply_to_mismatch',
]);
const times = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit', timeZone: 'Asia/Kolkata' });
const sections = {
  overview: 'Security overview',
  investigations: 'Investigations',
  'email-security': 'Email Security',
  sources: 'Data Sources',
  performance: 'Detection Performance',
};
const levels = ['Critical', 'High', 'Medium', 'Low'];
const currentSection = () => Object.hasOwn(sections, location.hash.slice(1)) ? location.hash.slice(1) : 'overview';
const timeLabel = (value) => times.format(new Date(value));

async function fetchData(path, signal, method = 'GET', payload) {
  const response = await fetch(path, { signal, method, ...(payload ? {
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
  } : {}) });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.error || 'The dashboard could not load this dataset.');
  }
  return response.json();
}

function Brand() {
  return <a className="brand" href="#overview" aria-label="FTO overview">
    <span className="brand-icon"><Layers3 size={21} strokeWidth={1.8} /></span>
    <span><strong>FTO<span className="brand-dot">.</span></strong><small>Finding the Outlier</small></span>
  </a>;
}

function Metric({ label, value, subtitle, icon: Icon, tone }) {
  return <article className="metric">
    <span className={'metric-icon ' + tone}><Icon size={18} /></span>
    <div><h2>{label}</h2><strong>{value}</strong><p>{subtitle}</p></div>
  </article>;
}

function IncidentQueue({ incidents, emailItems, selected, onSelect, initialFilters }) {
  const [filters, setFilters] = useState({
    category: 'all', scenario: '', severity: '', department: '', date: '', search: '', ...initialFilters,
  });
  const [sort, setSort] = useState('risk');

  const unified = [
    ...incidents.map((item) => ({
      kind: 'leak',
      uid: 'leak:' + item.id,
      id: item.id,
      categoryGroup: 'data_leak',
      correlated: (item.correlatedEmailCount || 0) > 0,
      scenario: item.scenario,
      title: item.title,
      primaryLabel: `${item.employee.display_name} · ${item.title}`,
      metaLabel: `${item.employee.department} · ${dayLabel(item.start)} – ${dayLabel(item.end)} · ${bytes(item.bytes)}`,
      reason: item.reasons[0],
      severity: item.severity,
      risk: item.risk,
      end: item.end,
      bytes: item.bytes,
      department: item.employee.department,
      transferDays: item.transferDays || [],
      searchText: [item.employee.display_name, item.employee.employee_id, item.employee.department, ...item.destinations].join(' '),
    })),
    ...(emailItems || []).map((item) => {
      const isImp = impersonationCategories.has(item.suspected_threat_category);
      return {
        kind: 'email',
        uid: 'email:' + item.message_id,
        id: item.message_id,
        categoryGroup: isImp ? 'impersonation' : 'phishing',
        correlated: item.has_correlated_leak,
        scenario: item.suspected_threat_category,
        title: item.threat_label,
        primaryLabel: `${item.sender.name || item.sender.email} · ${item.subject}`,
        metaLabel: `${item.threat_label} · ${dayLabel(item.timestamp)} · ${item.recipient}`,
        reason: item.short_explanation,
        severity: item.severity,
        risk: item.risk_score,
        end: item.timestamp,
        bytes: 0,
        department: '',
        transferDays: [item.timestamp.slice(0, 10)],
        searchText: [item.sender.name, item.sender.email, item.recipient, item.subject, item.employee_id, item.short_explanation].join(' '),
      };
    }),
  ];

  const departments = [...new Set(incidents.map((item) => item.employee.department))].sort();
  const matches = (item, query) => {
    if (query.category === 'data_leak' && item.categoryGroup !== 'data_leak') return false;
    if (query.category === 'phishing' && item.kind !== 'email') return false;
    if (query.category === 'impersonation' && item.categoryGroup !== 'impersonation') return false;
    if (query.category === 'correlated' && !item.correlated) return false;
    if (query.scenario && item.scenario !== query.scenario) return false;
    if (query.severity && item.severity !== query.severity) return false;
    if (query.department && item.department !== query.department) return false;
    if (query.date && !item.transferDays.includes(query.date)) return false;
    return item.searchText.toLowerCase().includes(query.search.trim().toLowerCase());
  };

  const ordered = [...unified].sort((a, b) => sort === 'date' ? b.end.localeCompare(a.end)
    : sort === 'bytes' ? b.bytes - a.bytes : b.risk - a.risk || b.end.localeCompare(a.end));
  const visible = ordered.filter((item) => matches(item, filters));

  function changeFilter(name, value) {
    const query = { ...filters, [name]: value };
    setFilters(query);
    const results = ordered.filter((item) => matches(item, query));
    if (!results.some((item) => item.uid === selected)) onSelect(results[0]?.uid ?? null);
  }

  return <section className="panel queue-panel" aria-labelledby="queue-title" id="incidents">
    <div className="panel-heading"><div><h2 id="queue-title">Unified investigations</h2><p>Data leaks, phishing, impersonation, and correlated chains.</p></div><span className="count-pill" aria-label={visible.length + ' incidents shown'}>{visible.length}</span></div>
    <div className="queue-filter">
      <label>Search investigations<input type="search" value={filters.search} placeholder="Employee, sender, subject or destination"
        onChange={(event) => changeFilter('search', event.target.value)} /></label>
      <label>Threat category<select value={filters.category} onChange={(event) => changeFilter('category', event.target.value)}>
        <option value="all">All categories</option>
        <option value="data_leak">Data leaks (Checkpoint 1)</option>
        <option value="phishing">Phishing &amp; Email (Checkpoint 2)</option>
        <option value="impersonation">Impersonation attempts</option>
        <option value="correlated">Cross-category correlated</option>
      </select></label>
      <label>Sort by<select value={sort} onChange={(event) => setSort(event.target.value)}>
        <option value="risk">Highest risk</option><option value="date">Most recent</option><option value="bytes">Most data sent</option>
      </select></label>
      <label>Scenario / rule<select value={filters.scenario} onChange={(event) => changeFilter('scenario', event.target.value)}>
        <option value="">All types</option>{Object.entries(labels).filter(([k]) => k !== 'benign').map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
      <label>Severity<select value={filters.severity} onChange={(event) => changeFilter('severity', event.target.value)}>
        <option value="">All levels</option>{levels.map((level) => <option key={level}>{level}</option>)}
      </select></label>
      <label>Department<select value={filters.department} onChange={(event) => changeFilter('department', event.target.value)}>
        <option value="">All departments</option>{departments.map((department) => <option key={department}>{department}</option>)}
      </select></label>
      <label>Date<input type="date" value={filters.date} onChange={(event) => changeFilter('date', event.target.value)} /></label>
    </div>
    <div className="case-list">
      {visible.length === 0 && <p className="empty-queue">{unified.length ? 'No incidents match these filters.' : 'No incidents detected in this dataset.'}</p>}
      {visible.map((item) => {
        const Icon = item.kind === 'email' ? (item.categoryGroup === 'impersonation' ? UserCheck : Mail) : (scenarioIcons[item.scenario] || ShieldAlert);
        return <button className="case" key={item.uid} aria-pressed={selected === item.uid} onClick={() => onSelect(item.uid)}>
          <span className="case-icon"><Icon size={17} /></span>
          <span className="case-copy">
            <strong>{item.primaryLabel}</strong>
            <small>{item.metaLabel}</small>
            <small className="case-reason">{item.reason}</small>
            {item.correlated && <small className="linked-badge">Correlated Phishing + Data Leak</small>}
          </span>
          <span className={'case-risk ' + item.severity.toLowerCase()}>{item.severity}<strong>{item.risk}</strong></span>
          <ChevronRight className="case-arrow" size={15} />
        </button>;
      })}
    </div>
  </section>;
}

function describe(event) {
  if (event.table === 'auth_logs') return (event.outcome === 'failure' ? 'Failed sign-in' : 'Successful sign-in') + ' · ' + (event.device_managed ? 'managed device' : 'unmanaged device');
  if (event.table === 'file_logs') return event.classification + ' file in ' + event.repository + ' · ' + bytes(event.file_size_bytes);
  if (event.table === 'email_logs') return 'Attachment to ' + event.recipient_domain + ' · ' + bytes(event.attachment_size_bytes);
  return event.destination_host + ' · ' + bytes(event.bytes_sent) + ' sent';
}

function Workflow({ detail, dataset, endpointPrefix = '/api/incidents' }) {
  const id = detail.id || detail.message_id;
  const [form, setForm] = useState(detail.investigation || { status: 'Open', notes: '', conclusion: '' });
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState('');
  const [failed, setFailed] = useState(false);
  const route = endpointPrefix + '/' + encodeURIComponent(id);
  const query = '?dataset=' + encodeURIComponent(dataset);
  async function save(event) {
    event.preventDefault();
    setSaving(true);
    setFeedback('');
    setFailed(false);
    try {
      setForm(await fetchData(route + '/investigation' + query, undefined, 'PUT', form));
      setFeedback('Investigation saved.');
    } catch (error) {
      setFailed(true);
      setFeedback(error.message);
    } finally {
      setSaving(false);
    }
  }
  return <form className="investigation-form" onSubmit={save}>
    <h3>Investigation record</h3>
    <label>Status<select value={form.status} disabled={saving} onChange={(event) => setForm({ ...form, status: event.target.value })}>
      {['Open', 'Investigating', 'Resolved', 'False alarm'].map((status) => <option key={status}>{status}</option>)}
    </select></label>
    {['notes', 'conclusion'].map((key) => <label key={key}>{key === 'notes' ? 'Notes' : 'Conclusion'}
      <textarea rows={3} maxLength={12000} value={form[key]} disabled={saving} onChange={(event) => setForm({ ...form, [key]: event.target.value })} />
    </label>)}
    <div><button className="run-button" disabled={saving}>{saving ? 'Saving…' : 'Save investigation'}</button>
      <a className="report-link" href={route + '/report' + query}>Download report</a></div>
    {feedback && <p role={failed ? 'alert' : 'status'}>{feedback}</p>}
  </form>;
}

function IncidentFlow({ detail, dataset, loading, error, onRetry, onOpenEmail }) {
  const [sessionIndex, setSessionIndex] = useState(0);
  const sessions = detail ? [...new Set(detail.events.map((event) => event.session_id))] : [];
  const activeSession = sessions[sessionIndex] || sessions[0];
  const events = detail?.events.filter((event) => event.session_id === activeSession) || [];
  const auth = events.find((event) => event.category === 'Authentication' && event.outcome === 'success');
  const files = events.filter((event) => event.category === 'File access');
  const email = events.find((event) => event.category === 'Email');
  const external = events.filter((event) => detail.transferIds.includes(event.event_id));
  const volume = bytes(external.reduce((sum, event) => sum + (event.bytes_sent || event.attachment_size_bytes || 0), 0));
  const outbound = external[0];
  const destinations = [...new Set(external.map((event) => event.destination_host || event.recipient_domain))];
  const destination = destinations.join(', ');
  const nodes = [
    { label: 'Sign-in', value: detail?.employee.display_name, meta: auth?.device_managed ? 'Managed device' : 'Unmanaged device', icon: Fingerprint, tone: 'violet' },
    { label: 'Confidential files', value: files.length + (files.length === 1 ? ' file read' : ' files read'), meta: files[0]?.repository + ' repository', icon: FolderLock, tone: 'mint' },
    { label: 'Data sent', value: volume, meta: email ? 'Email attachment' : 'Network transfer', icon: email ? Mail : ArrowUpRight, tone: 'cyan' },
    { label: 'External destination', value: destination, meta: outbound?.approval_ref ? 'Approval recorded' : 'No approval recorded', icon: Globe2, tone: 'amber' },
  ];
  const correlatedEmails = detail?.correlatedEmails || [];

  return <section className="panel flow-panel" id="flow" aria-labelledby="flow-title">
    <div className="panel-heading">
      <div><h2 id="flow-title">{detail ? detail.title : 'Incident evidence'}</h2>
        <p>{detail ? detail.employee.department + ' · ' + dayLabel(detail.start) + (detail.sessionCount > 1 ? ' – ' + dayLabel(detail.end) : '') : 'Follow the activity from sign-in to the external destination.'}</p></div>
      {detail && <span className={'evidence-pill ' + detail.severity.toLowerCase()}>{detail.severity} · {detail.risk}/100</span>}
    </div>
    {error && <div className="placeholder">{error} <button className="text-button" onClick={onRetry}>Retry</button></div>}
    {!error && loading && <div className="placeholder" role="status">Loading incident evidence…</div>}
    {!error && !loading && !detail && <div className="placeholder">Select a detected incident to see its timeline.</div>}
    {detail && !loading && !error && <>
      {correlatedEmails.length > 0 && (
        <div className="correlation-box">
          <div className="panel-heading">
            <div>
              <h3>Preceding Suspicious Email Detected</h3>
              <p>{correlatedEmails[0].suspected_causal_relationship.summary}</p>
            </div>
            {onOpenEmail && (
              <button className="run-button" type="button" onClick={() => onOpenEmail(correlatedEmails[0].message_id)}>
                Inspect Email <ArrowRight size={14} />
              </button>
            )}
          </div>
          <div className="correlation-stages">
            {correlatedEmails[0].observed_evidence.map((step, index) => (
              <div className="correlation-step" key={step.reference_id + index}>
                <span className="step-badge">{step.stage}</span>
                <strong>{step.detail}</strong>
                <small>{dayLabel(step.timestamp)} {timeLabel(step.timestamp)} · {step.source}</small>
              </div>
            ))}
          </div>
          <p className="correlation-caveat">{correlatedEmails[0].suspected_causal_relationship.caveat}</p>
        </div>
      )}
      <div className="case-findings">
        <h3>What was observed</h3>
        <p>The account for <strong>{detail.employee.display_name}</strong> ({detail.employee.employee_id}, {detail.employee.department})
          sent {bytes(detail.bytes)} across {detail.sessionCount} {detail.sessionCount === 1 ? 'session' : 'sessions'} to {detail.destinations.join(', ')}.
          Confidential files were accessed in {[...new Set(detail.events.filter((event) => event.table === 'file_logs').map((event) => event.repository))].join(', ')}.</p>
        <p>{dayLabel(detail.start)} {timeLabel(detail.start)} – {dayLabel(detail.end)} {timeLabel(detail.end)} (UTC+05:30)</p>
        <h3>Why it was flagged</h3>
        <ul>{detail.reasons.map((reason) => <li key={reason}>{reason}</li>)}</ul>
        <details className="risk-explanation"><summary>How the risk score was calculated</summary>
          <ul>{detail.rules.map((rule, index) => <li key={rule}>{labels[rule]} · {index === 0
            ? '+' + detail.riskBreakdown.base + ' base points' : '+' + (detail.riskBreakdown.additional / (detail.rules.length - 1)) + ' supporting points'}</li>)}
            <li>Isolation Forest · +{detail.riskBreakdown.anomaly.toFixed(1)} points</li></ul>
          <p>The most unusual session ranked above {Math.round(detail.anomalyScore * 100)}% of normal training sessions.
            Risk and anomaly scores guide review. Neither is a probability of guilt.
            {detail.riskBreakdown.beforeCap > 100 && ' The total was capped at 100.'}</p>
        </details>
      </div>
      {sessions.length > 1 && <div className="session-options" aria-label="Incident sessions">
        <span>Session date</span>
        {sessions.map((session, index) => <button key={session} aria-pressed={activeSession === session} onClick={() => setSessionIndex(index)}>
          {dayLabel(detail.events.find((event) => event.session_id === session).timestamp)}
        </button>)}
      </div>}
      <div className="flow-track" key={activeSession}>
        {nodes.map(({ icon: Icon, label, value, meta, tone }, index) => <div className="flow-segment" key={label}>
          <article className={'flow-node ' + tone} style={{ '--step': index }}>
            <Icon size={18} /><span>{label}</span><strong title={value}>{value}</strong><small>{meta}</small>
          </article>
          {index < nodes.length - 1 && <div className={'connector ' + (index === 2 ? 'toward-external' : '')} aria-hidden="true"><span /><ArrowRight size={14} /></div>}
        </div>)}
      </div>
      <div className="evidence-details">
        <h3>Activity in this session <small>{volume} sent · {bytes(detail.bytes)} across the incident</small></h3>
        <div className="event-table" role="table" aria-label="Session evidence">
          {events.map((event) => <div className="event-row" role="row" key={event.event_id}>
            <span role="cell">{timeLabel(event.timestamp)}</span><strong role="cell">{event.category}</strong>
            <span role="cell">{describe(event)} {detail.transferIds.includes(event.event_id) && <em className="evidence-flag">Flagged transfer</em>}</span>
          </div>)}
        </div>
      </div>
      <details className="evidence-details">
        <summary>View technical evidence <span>{detail.events.length} original records</span></summary>
        <pre className="raw-evidence">{JSON.stringify(detail.events, null, 2)}</pre>
      </details>
      <Workflow key={detail.id} detail={detail} dataset={dataset} endpointPrefix="/api/incidents" />
    </>}
  </section>;
}

function App() {
  const [overview, setOverview] = useState(null);
  const [emailOverview, setEmailOverview] = useState(null);
  const [selected, setSelected] = useState(null);
  const [emailJumpId, setEmailJumpId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [emailDetail, setEmailDetail] = useState(null);
  const [error, setError] = useState('');
  const [detailError, setDetailError] = useState('');
  const [loading, setLoading] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [detailAttempt, setDetailAttempt] = useState(0);
  const [section, setSection] = useState(currentSection);
  const [drilldown, setDrilldown] = useState(null);
  const [datasets, setDatasets] = useState([]);
  const [dataset, setDataset] = useState('');
  const [running, setRunning] = useState(false);

  useEffect(() => {
    const sync = () => { setSection(currentSection()); window.scrollTo({ top: 0, behavior: 'instant' }); };
    window.addEventListener('hashchange', sync);
    return () => window.removeEventListener('hashchange', sync);
  }, []);

  useEffect(() => {
    const abort = new AbortController();
    fetchData('/api/datasets', abort.signal).then((data) => {
      setDatasets(data.options);
      setDataset(data.default);
    }).catch((failure) => { if (!abort.signal.aborted) setError(failure.message); });
    return () => abort.abort();
  }, []);

  useEffect(() => {
    if (!dataset) return;
    const abort = new AbortController();
    setOverview(null);
    setEmailOverview(null);
    setSelected(null);
    setError('');
    Promise.all([
      fetchData('/api/overview?dataset=' + encodeURIComponent(dataset), abort.signal),
      fetchData('/api/emails/overview?dataset=' + encodeURIComponent(dataset), abort.signal).catch(() => ({ available: false })),
    ]).then(([ov, eov]) => {
      setOverview(ov);
      setEmailOverview(eov);
      setSelected(ov.incidents[0]?.id ? 'leak:' + ov.incidents[0].id : (eov?.emails?.[0]?.message_id ? 'email:' + eov.emails[0].message_id : null));
    }).catch((failure) => { if (!abort.signal.aborted) setError(failure.message); });
    return () => abort.abort();
  }, [dataset, attempt]);

  useEffect(() => {
    if (section !== 'investigations' || !selected || !overview) return;
    const abort = new AbortController();
    setLoading(true);
    setDetailError('');
    setDetail(null);
    setEmailDetail(null);
    const [kind, id] = selected.includes(':') ? selected.split(':', 2) : ['leak', selected];
    const route = kind === 'email' ? '/api/emails/' : '/api/incidents/';
    fetchData(route + encodeURIComponent(id) + '?dataset=' + encodeURIComponent(overview.dataset), abort.signal)
      .then((data) => { if (kind === 'email') setEmailDetail(data); else setDetail(data); })
      .catch((failure) => { if (!abort.signal.aborted) setDetailError(failure.message); })
      .finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [selected, detailAttempt, overview, section]);

  async function rerun() {
    setRunning(true);
    setError('');
    try {
      const [result, eov] = await Promise.all([
        fetchData('/api/detect?dataset=' + encodeURIComponent(dataset), undefined, 'POST'),
        fetchData('/api/emails/detect?dataset=' + encodeURIComponent(dataset), undefined, 'POST').catch(() => ({ available: false })),
      ]);
      setOverview(result);
      setEmailOverview(eov);
      setSelected((current) => current || (result.incidents[0]?.id ? 'leak:' + result.incidents[0].id : null));
    } catch (failure) {
      setError(failure.message);
    } finally {
      setRunning(false);
    }
  }

  function openInvestigations(filter) {
    const match = overview.incidents.find((item) => filter.date
      ? item.transferDays.includes(filter.date) : item.destinations.includes(filter.search));
    setSelected(match?.id ? 'leak:' + match.id : null);
    setDrilldown(filter);
    location.hash = 'investigations';
  }

  function openLeakById(leakId) {
    setSelected('leak:' + leakId);
    setDrilldown(null);
    location.hash = 'investigations';
  }

  function openEmailById(messageId) {
    setEmailJumpId(messageId);
    location.hash = 'email-security';
  }

  const severity = Object.fromEntries(levels.map((level) => [level, overview?.incidents.filter((item) => item.severity === level).length ?? 0]));
  const priority = severity.Critical + severity.High;
  const selectedKind = selected?.startsWith('email:') ? 'email' : 'leak';

  return <div className="shell">
    <aside className="sidebar">
      <Brand />
      <nav aria-label="Workspace">
        <a href="#overview" aria-current={section === 'overview' ? 'location' : undefined} onClick={() => setSection('overview')}><LayoutDashboard size={17} /> Overview</a>
        <a href="#investigations" aria-current={section === 'investigations' ? 'location' : undefined}><GitFork size={17} /> Investigations</a>
        <a href="#email-security" aria-current={section === 'email-security' ? 'location' : undefined}><Mail size={17} /> Email Security</a>
        <a href="#sources" aria-current={section === 'sources' ? 'location' : undefined}><Database size={17} /> Data Sources</a>
        <a href="#performance" aria-current={section === 'performance' ? 'location' : undefined}><Activity size={17} /> Detection Performance</a>
      </nav>
      <div className="sidebar-foot"><span className="status-dot" /><div><strong>Synthetic dataset</strong><small>All activity is simulated</small></div></div>
    </aside>
    <main>
      <div className="content">
        <header className="page-heading"><div><h1>{sections[section]}</h1><p>Simulated corporate activity and email security</p></div>
          <div className="workspace-actions">
            <label>Dataset<select value={dataset} disabled={running || !datasets.length} onChange={(event) => setDataset(event.target.value)}>
              {datasets.map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
            </select></label>
            <button className="run-button" disabled={!dataset || running || (!overview && !error)} onClick={rerun}><Play size={15} />{running ? 'Running detection…' : 'Run Detection'}</button>
          </div>
        </header>
        {error && <div className="panel placeholder" role="alert">{error} {dataset && <button className="text-button" onClick={() => setAttempt(attempt + 1)}>Retry</button>}</div>}
        {running && <p className="run-status" role="status">Analyzing raw activity, emails, and cross-checkpoint evidence…</p>}
        {!overview ? (!error && <div className="panel placeholder" role="status">Analyzing the selected dataset…</div>)
          : section === 'overview' ? <>
            <div className="dataset-period"><CalendarDays size={15} />{dayLabel(overview.dateStart)} – {dayLabel(overview.dateEnd)}</div>
            <p className="scan-summary" role="status">{running ? 'Analysis running' : error ? 'Last scan failed. Showing previous results.' : 'Analysis complete'} · Last completed {new Date(overview.scannedAt).toLocaleString()}</p>
            <div className="metrics">
              <Metric label="Potential data leaks" value={number.format(overview.totalIncidents)} subtitle="Flagged for review" icon={ShieldAlert} tone="amber" />
              <Metric label="Potentially exposed data" value={bytes(overview.totalIncidentBytes)} subtitle="Flagged external transfers" icon={ArrowUpRight} tone="amber" />
              <Metric label="Employees monitored" value={number.format(overview.counts.employees)} subtitle="Synthetic accounts" icon={Users} tone="violet" />
              <Metric label="Analyzed events" value={number.format(overview.totalEvents)} subtitle="Across four activity logs" icon={Activity} tone="mint" />
            </div>
            <section className="panel security-summary"><h2>Security summary</h2>
              <p>{overview.totalIncidents
                ? 'FTO flagged ' + overview.totalIncidents + ' potential leaks involving ' + new Set(overview.incidents.map((item) => item.employee.employee_id)).size
                  + ' accounts. ' + (priority ? priority + ' are high or critical priority.' : 'None are high or critical priority.')
                : 'FTO found no potential leaks in the selected activity.'}</p>
              <div className="severity-list">{levels.map((level) => <span key={level} className={level.toLowerCase()}>{level} <strong>{severity[level]}</strong></span>)}</div>
            </section>
            {emailOverview?.available && (
              <section className="panel security-summary">
                <div className="panel-heading">
                  <div><h2>Email Security Overview (Checkpoint 2)</h2><p>{emailOverview.summary}</p></div>
                  <a className="run-button" href="#email-security">Open Email Security <ArrowRight size={14} /></a>
                </div>
                <div className="severity-list">
                  <span className="low">Emails analyzed <strong>{number.format(emailOverview.counts.totalEmails)}</strong></span>
                  <span className="high">Suspicious <strong>{number.format(emailOverview.counts.suspiciousEmails)}</strong></span>
                  <span className="medium">Impersonations <strong>{number.format(emailOverview.counts.impersonationAttempts)}</strong></span>
                  <span className="critical"><Link2 size={12} /> Correlated w/ Leaks <strong>{number.format(emailOverview.counts.correlatedWithLeaks)}</strong></span>
                </div>
              </section>
            )}
            <LeakCharts overview={overview} onOpen={openInvestigations} />
          </> : section === 'investigations' ? <div className="investigations-layout">
            <IncidentQueue key={overview.dataset + JSON.stringify(drilldown)} incidents={overview.incidents}
              emailItems={emailOverview?.available ? emailOverview.emails : []}
              selected={selected} onSelect={setSelected} initialFilters={drilldown} />
            {selectedKind === 'email'
              ? <EmailDetailPanel detail={emailDetail} dataset={overview.dataset} loading={loading} error={detailError}
                  onRetry={() => setDetailAttempt(detailAttempt + 1)} onOpenLeak={openLeakById} WorkflowComponent={Workflow} />
              : <IncidentFlow key={selected} detail={detail && ('leak:' + detail.id === selected) ? detail : null}
                  dataset={overview.dataset} loading={Boolean(selected && loading)} error={selected ? detailError : ''}
                  onRetry={() => setDetailAttempt(detailAttempt + 1)} onOpenEmail={openEmailById} />}
          </div> : section === 'email-security' ? (
            <EmailSecurity
              dataset={overview.dataset}
              overview={emailOverview}
              fetchData={fetchData}
              onOpenLeak={openLeakById}
              WorkflowComponent={Workflow}
              preselectId={emailJumpId}
            />
          ) : section === 'sources' ?
            <section className="panel dataset" id="dataset">
              <div className="panel-heading"><div><h2>Dataset</h2><p>CSV records in the selected synthetic dataset</p></div><Database size={18} /></div>
              <div className="dataset-counts">
                {Object.entries(datasetNames).map(([name, label]) => <div key={name}><span>{label}<small>{name}.csv</small></span><strong>{number.format(overview.counts[name])}</strong></div>)}
                {emailOverview?.available && <>
                  <div><span>Email messages<small>email_messages.csv</small></span><strong>{number.format(emailOverview.counts.totalEmails)}</strong></div>
                  <div><span>Email interactions<small>email_interactions.csv</small></span><strong>{number.format(emailOverview.counts.interactions)}</strong></div>
                </>}
              </div>
              <div className="dataset-note"><CircleHelp size={15} /> Detection uses only raw CSVs without reading evaluation labels. Dates and times are shown in UTC+05:30.</div>
            </section>
          : <Evaluation key={overview.dataset} run={overview} fetchData={fetchData} />}
      </div>
    </main>
  </div>;
}

createRoot(document.getElementById('root')).render(<App />);

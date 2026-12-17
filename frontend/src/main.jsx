import { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  Activity, ArrowUpRight, BarChart3, CalendarDays, ChevronRight, CircleHelp,
  Database, Fingerprint, FolderLock, GitFork, Globe2, HardDrive, LayoutGrid,
  Layers, Mail, Play, Radio, Shield, Users,
} from 'lucide-react';
import LeakCharts from './LeakCharts';
import EmailSecurity, { EmailEvaluation } from './EmailSecurity';
import Evaluation from './Evaluation';
import LiveAccess, { LiveInvestigations, LiveToasts, useLivePortal } from './LiveAccess';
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
};
const datasetNames = {
  employees: 'Employees', auth_logs: 'Sign-ins', file_logs: 'File activity',
  network_logs: 'Network traffic', email_logs: 'Email activity',
};
const times = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit', timeZone: 'Asia/Kolkata' });
const sections = { overview: 'Security overview', live: 'Live Access Monitor', investigations: 'Investigations',
  email: 'Email Security', sources: 'Data Sources', performance: 'Detection Performance' };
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
    <span className="brand-icon"><Layers size={18} strokeWidth={2} /></span>
    <span><strong>FTO<span className="brand-dot">.</span></strong><small>Finding the Outlier</small></span>
  </a>;
}

function Metric({ label, value, subtitle, icon: Icon }) {
  return <article className="metric">
    <div className="metric-top">
      <h2>{label}</h2>
      <span className="metric-icon"><Icon size={15} strokeWidth={1.8} /></span>
    </div>
    <strong>{value}</strong>
    <p>{subtitle}</p>
  </article>;
}

function IncidentQueue({ incidents, selected, onSelect, initialFilters }) {
  const [filters, setFilters] = useState({ scenario: '', severity: '', department: '', date: '', search: '', ...initialFilters });
  const [sort, setSort] = useState('risk');
  const departments = [...new Set(incidents.map((item) => item.employee.department))].sort();
  const matches = (item, query) => (!query.scenario || item.scenario === query.scenario)
    && (!query.severity || item.severity === query.severity)
    && (!query.department || item.employee.department === query.department)
    && (!query.date || item.transferDays.includes(query.date))
    && [item.employee.display_name, item.employee.employee_id, item.employee.department, ...item.destinations]
      .join(' ').toLowerCase().includes(query.search.trim().toLowerCase());
  const ordered = [...incidents].sort((a, b) => sort === 'date' ? b.end.localeCompare(a.end)
    : sort === 'bytes' ? b.bytes - a.bytes : b.risk - a.risk || b.end.localeCompare(a.end));
  const visible = ordered.filter((item) => matches(item, filters));
  function changeFilter(name, value) {
    const query = { ...filters, [name]: value };
    setFilters(query);
    const results = ordered.filter((item) => matches(item, query));
    if (!results.some((item) => item.id === selected)) onSelect(results[0]?.id ?? null);
  }
  return <section className="panel queue-panel" aria-labelledby="queue-title" id="incidents">
    <div className="panel-heading"><div><h2 id="queue-title">Detected incidents</h2><p>Select an incident to inspect the evidence.</p></div><span className="count-pill" aria-label={visible.length + ' incidents shown'}>{visible.length}</span></div>
    <div className="queue-filter">
      <label>Search investigations<input type="search" value={filters.search} placeholder="Employee, account, department or destination"
        onChange={(event) => changeFilter('search', event.target.value)} /></label>
      <label>Sort by<select value={sort} onChange={(event) => setSort(event.target.value)}>
        <option value="risk">Highest risk</option><option value="date">Most recent</option><option value="bytes">Most data sent</option>
      </select></label>
      <label>Type<select value={filters.scenario} onChange={(event) => changeFilter('scenario', event.target.value)}>
        <option value="">All types</option>{Object.entries(labels).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
      <label>Severity<select value={filters.severity} onChange={(event) => changeFilter('severity', event.target.value)}>
        <option value="">All levels</option>{levels.map((level) => <option key={level}>{level}</option>)}
      </select></label>
      <label>Date<input type="date" value={filters.date} onChange={(event) => changeFilter('date', event.target.value)} /></label>
      <label>Department<select value={filters.department} onChange={(event) => changeFilter('department', event.target.value)}>
        <option value="">All departments</option>{departments.map((department) => <option key={department}>{department}</option>)}
      </select></label>
    </div>
    <div className="case-list">
      {visible.length === 0 && <p className="empty-queue">{incidents.length ? 'No incidents match these filters.' : 'No incidents detected in this dataset.'}</p>}
      {visible.map((item) => {
        const Icon = scenarioIcons[item.scenario] || Shield;
        return <button className="case" key={item.id} aria-pressed={selected === item.id} onClick={() => onSelect(item.id)}>
          <span className="case-icon"><Icon size={16} /></span>
          <span className="case-copy"><strong>{item.employee.display_name} · {item.title}</strong>
            <small>{item.employee.department} · {dayLabel(item.start)} – {dayLabel(item.end)} · {bytes(item.bytes)}</small>
            <small className="case-reason">{item.reasons[0]}</small></span>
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

function Workflow({ detail, dataset, endpoint }) {
  const [form, setForm] = useState(detail.investigation);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState('');
  const [failed, setFailed] = useState(false);
  const route = endpoint || '/api/incidents/' + detail.id;
  const query = dataset ? '?dataset=' + encodeURIComponent(dataset) : '';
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
      <textarea rows={3} maxLength={12000} value={form[key]} disabled={saving}
        placeholder={key === 'notes' ? 'Add analyst observations or corroborating context...' : 'Document final determination and remediation...'}
        onChange={(event) => setForm({ ...form, [key]: event.target.value })} />
    </label>)}
    <div><button className="run-button" disabled={saving}>{saving ? 'Saving…' : 'Save investigation'}</button>
      <a className="report-link" href={route + '/report' + query}>Download report</a></div>
    {feedback && <p role={failed ? 'alert' : 'status'}>{feedback}</p>}
  </form>;
}

function IncidentFlow({ detail, dataset, loading, error, onRetry }) {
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
    { label: 'Sign-in', value: detail?.employee.display_name, meta: auth?.device_managed ? 'Managed device' : 'Unmanaged device', icon: Fingerprint, tone: '' },
    { label: 'Confidential files', value: files.length + (files.length === 1 ? ' file read' : ' files read'), meta: files[0]?.repository + ' repository', icon: FolderLock, tone: '' },
    { label: 'Data sent', value: volume, meta: email ? 'Email attachment' : 'Network transfer', icon: email ? Mail : ArrowUpRight, tone: '' },
    { label: 'External destination', value: destination, meta: outbound?.approval_ref ? 'Approval recorded' : 'No approval recorded', icon: Globe2, tone: 'amber' },
  ];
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
        {nodes.map(({ icon: Icon, label, value, meta, tone }) => <div className="flow-segment" key={label}>
          <article className={'flow-node ' + tone}>
            <div className="flow-node-top"><Icon size={14} /><span>{label}</span></div>
            <strong title={value}>{value}</strong>
            <small>{meta}</small>
          </article>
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
      <Workflow key={detail.id} detail={detail} dataset={dataset} />
    </>}
  </section>;
}

function App() {
  const [overview, setOverview] = useState(null);
  const [selected, setSelected] = useState(null);
  const [detail, setDetail] = useState(null);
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
  const pendingRelated = useRef(null);
  const isEmail = section === 'email';
  const isLive = section === 'live';
  const skipSynthetic = isEmail || isLive;
  const live = useLivePortal();
  const [focusedAlert, setFocusedAlert] = useState(null);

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
    if (!dataset || skipSynthetic) return;
    const abort = new AbortController();
    setOverview(null);
    setSelected(null);
    setError('');
    fetchData('/api/overview?dataset=' + encodeURIComponent(dataset), abort.signal).then((data) => {
      setOverview(data);
      const linked = pendingRelated.current;
      pendingRelated.current = null;
      setSelected(data.incidents.some((incident) => incident.id === linked) ? linked : data.incidents[0]?.id || null);
    }).catch((failure) => { if (!abort.signal.aborted) setError(failure.message); });
    return () => abort.abort();
  }, [dataset, attempt, skipSynthetic]);

  useEffect(() => {
    if (section !== 'investigations' || !selected || !overview) return;
    const abort = new AbortController();
    setLoading(true);
    setDetailError('');
    setDetail(null);
    fetchData('/api/incidents/' + selected + '?dataset=' + encodeURIComponent(overview.dataset), abort.signal)
      .then(setDetail).catch((failure) => {
      if (!abort.signal.aborted) setDetailError(failure.message);
    }).finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [selected, detailAttempt, overview, section]);

  async function rerun() {
    setRunning(true);
    setError('');
    try {
      const result = await fetchData('/api/detect?dataset=' + encodeURIComponent(dataset), undefined, 'POST');
      setOverview(result);
      setSelected((current) => result.incidents.some((incident) => incident.id === current)
        ? current : result.incidents[0]?.id ?? null);
    } catch (failure) {
      setError(failure.message);
    } finally {
      setRunning(false);
    }
  }

  function openInvestigations(filter) {
    const match = overview.incidents.find((item) => filter.date
      ? item.transferDays.includes(filter.date) : item.destinations.includes(filter.search));
    setSelected(match?.id ?? null);
    setDrilldown(filter);
    location.hash = 'investigations';
  }

  function openRelated(related) {
    pendingRelated.current = related.incident_id;
    setDrilldown(null);
    setDataset(related.dataset);
    location.hash = 'investigations';
  }

  const severity = Object.fromEntries(levels.map((level) => [level, overview?.incidents.filter((item) => item.severity === level).length ?? 0]));
  const priority = severity.Critical + severity.High;
  const incidentCount = overview?.totalIncidents ?? null;

  const navItems = [
    { key: 'overview', href: '#overview', label: 'Overview', icon: LayoutGrid, active: section === 'overview' },
    { key: 'live', href: '#live', label: 'Live Access Monitor', icon: Radio, active: isLive, badge: live.state?.counts.active ?? 0 },
    { key: 'investigations', href: '#investigations', label: 'Investigations', icon: GitFork, active: section === 'investigations', badge: incidentCount },
    { key: 'email', href: '#email', label: 'Email Security', icon: Mail, active: isEmail },
    { key: 'sources', href: '#sources', label: 'Data Sources', icon: Database, active: section === 'sources' },
    { key: 'performance', href: '#performance', label: 'Detection Performance', icon: BarChart3, active: section === 'performance' },
  ];

  return <div className="shell">
    <aside className="sidebar">
      <div className="window-dots" aria-hidden="true"><span /><span /><span /></div>
      <Brand />
      <span className="sidebar-section">Workspace</span>
      <nav aria-label="Workspace">
        {navItems.map(({ key, href, label, icon: Icon, active, badge }) => (
          <a key={key} href={href} aria-current={active ? 'location' : undefined}
            onClick={() => key === 'overview' && setSection('overview')}>
            <span><Icon size={16} strokeWidth={1.8} /> {label}
              {key === 'live' && <span className={'live-dot' + (live.state?.connected && !live.offline ? ' connected' : '')} aria-hidden="true" />}</span>
            {badge != null && <span className={'nav-badge' + (key === 'live' && badge > 0 ? ' live-badge' : '')}>{badge}</span>}
          </a>
        ))}
      </nav>
      <div className="sidebar-foot"><span className="status-dot" /><div><strong>{isEmail ? 'Local analysis' : 'Synthetic dataset'}</strong>
        <small>{isEmail ? 'Submitted emails stay here' : 'All activity is simulated'}</small></div></div>
    </aside>

    <main>
      <div className="content">
        <header className="page-heading"><div><h1>{sections[section]}</h1><p>{isEmail ? 'Review a real email for phishing and impersonation indicators.' : isLive ? 'Northstar Enterprise access and response' : 'Simulated corporate activity'}</p></div>
          {!skipSynthetic && <div className="workspace-actions">
            <label>Dataset<select value={dataset} disabled={running || !datasets.length} onChange={(event) => setDataset(event.target.value)}>
              {datasets.map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
            </select></label>
            <button className="run-button" disabled={!dataset || running || (!overview && !error)} onClick={rerun}><Play size={13} />{running ? 'Running detection…' : 'Run Detection'}</button>
          </div>}
        </header>
        {isEmail ? <EmailSecurity Workflow={Workflow} openRelated={openRelated} /> : isLive
          ? <LiveAccess live={live} focusedAlert={focusedAlert} /> : <>
        {error && <div className="panel placeholder" role="alert">{error} {dataset && <button className="text-button" onClick={() => setAttempt(attempt + 1)}>Retry</button>}</div>}
        {running && <p className="run-status" role="status">Analyzing raw activity and rebuilding incident evidence…</p>}
        {!overview ? (!error && <div className="panel placeholder" role="status">Analyzing the selected dataset…</div>)
          : section === 'overview' ? <>
            <div className="status-strip">
              <div className="dataset-period"><CalendarDays size={14} />{dayLabel(overview.dateStart)} – {dayLabel(overview.dateEnd)}</div>
              <p className="scan-summary" role="status">{running ? 'Analysis running' : error ? 'Last scan failed. Showing previous results.' : 'Analysis complete'} · Last completed {new Date(overview.scannedAt).toLocaleString()}</p>
            </div>
            <div className="metrics">
              <Metric label="Potential data leaks" value={number.format(overview.totalIncidents)} subtitle="Flagged for review" icon={Shield} />
              <Metric label="Potentially exposed data" value={bytes(overview.totalIncidentBytes)} subtitle="Flagged external transfers" icon={ArrowUpRight} />
              <Metric label="Employees monitored" value={number.format(overview.counts.employees)} subtitle="Synthetic accounts" icon={Users} />
              <Metric label="Analyzed events" value={number.format(overview.totalEvents)} subtitle="Across four activity logs" icon={Activity} />
            </div>
            <section className="panel security-summary"><h2>Security summary</h2>
              <p>{overview.totalIncidents
                ? 'FTO flagged ' + overview.totalIncidents + ' potential leaks involving ' + new Set(overview.incidents.map((item) => item.employee.employee_id)).size
                  + ' accounts. ' + (priority ? priority + ' are high or critical priority.' : 'None are high or critical priority.')
                : 'FTO found no potential leaks in the selected activity.'}</p>
              <div className="severity-list">{levels.map((level) => <span key={level} className={level.toLowerCase()}>{level} <strong>{severity[level]}</strong></span>)}</div>
            </section>
            <LeakCharts overview={overview} onOpen={openInvestigations} />
          </> : section === 'investigations' ? <div className="investigations-layout">
            <IncidentQueue key={overview.dataset + JSON.stringify(drilldown)} incidents={overview.incidents}
              selected={selected} onSelect={setSelected} initialFilters={drilldown} />
            <IncidentFlow key={selected} detail={detail?.id === selected ? detail : null} dataset={overview.dataset} loading={Boolean(selected && loading)} error={selected ? detailError : ''}
              onRetry={() => setDetailAttempt(detailAttempt + 1)} />
          </div> : section === 'sources' ? <section className="panel dataset" id="dataset">
              <div className="panel-heading"><div><h2>Dataset</h2><p>CSV records in the selected synthetic dataset</p></div><span className="panel-icon-badge"><Database size={16} /></span></div>
              <div className="dataset-counts">
                {Object.entries(datasetNames).map(([name, label]) => <div key={name}><span>{label}<small>{name}.csv</small></span><strong>{number.format(overview.counts[name])}</strong></div>)}
              </div>
              <div className="dataset-note"><CircleHelp size={15} /> Detection uses the five raw CSVs. Dates and times are shown in UTC+05:30.</div>
            </section>
          : <><h2 className="section-link">Checkpoint 1 · Data Leak Detection</h2><Evaluation key={overview.dataset} run={overview} fetchData={fetchData} /></>}
        {section === 'investigations' && <LiveInvestigations cases={live.state?.investigations} />}
        {section === 'performance' && <EmailEvaluation />}
        </>}
      </div>
    </main>
    <LiveToasts notices={live.notices} dismiss={live.dismiss} inspect={setFocusedAlert} />
  </div>;
}

createRoot(document.getElementById('root')).render(<App />);

import { useEffect, useId, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  Activity, ArrowRight, ArrowUpRight, CalendarDays, ChevronRight, CircleHelp,
  Crosshair, Database, Fingerprint, FolderLock, GitFork, Globe2, HardDrive, LayoutDashboard,
  Mail, Radio, ShieldAlert, Users,
} from 'lucide-react';
import './styles.css';

const scenarioIcons = {
  insider_data_leakage: FolderLock,
  account_compromise: Fingerprint,
  unauthorized_external_email: Mail,
  large_confidential_transfer: HardDrive,
  repeated_suspicious_transfers: GitFork,
};
const labels = {
  insider_data_leakage: 'Data access',
  account_compromise: 'Authentication',
  unauthorized_external_email: 'External mail',
  large_confidential_transfer: 'Transfer volume',
  repeated_suspicious_transfers: 'Recurring transfer',
};
const number = new Intl.NumberFormat('en-US');
const days = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', timeZone: 'Asia/Kolkata' });
const times = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit', timeZone: 'Asia/Kolkata' });
const dayLabel = (value) => value ? days.format(new Date(value)) : '—';
const timeLabel = (value) => times.format(new Date(value));
const bytes = (value) => {
  if (!value) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const power = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  return (value / 1024 ** power).toLocaleString('en-US', { maximumFractionDigits: power ? 1 : 0 }) + ' ' + units[power];
};

async function fetchData(path, signal) {
  const response = await fetch(path, { signal });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.error || 'The dashboard could not load this dataset.');
  }
  return response.json();
}

function Brand() {
  return <a className="brand" href="#overview" aria-label="FTO overview">
    <span className="brand-icon"><Crosshair size={21} strokeWidth={2.3} /></span>
    <span><strong>FTO<span className="brand-dot">.</span></strong><small>Finding the outlie</small></span>
  </a>;
}

function Metric({ label, value, subtitle, icon: Icon, tone }) {
  return <article className="metric">
    <span className={'metric-icon ' + tone}><Icon size={18} /></span>
    <div><h2>{label}</h2><strong>{value}</strong><p>{subtitle}</p></div>
  </article>;
}

function Timeline({ series }) {
  const [range, setRange] = useState('30D');
  const [mode, setMode] = useState('activity');
  const [hovered, setHovered] = useState(null);
  const gradient = useId();
  const window = range === 'All' ? series : series.slice(-Number.parseInt(range, 10));
  const key = mode === 'activity' ? 'events' : 'outboundBytes';
  const alertKey = mode === 'activity' ? 'incidentEvents' : 'incidentBytes';
  const max = Math.max(1, ...window.map((point) => point[key]));
  const x = (index) => 60 + (window.length === 1 ? 300 : index * 674 / Math.max(window.length - 1, 1));
  const y = (value) => 155 - value * 130 / max;
  const points = window.map((point, index) => [x(index), y(point[key])]);
  const path = points.map(([xp, yp], index) => (index ? 'L ' : 'M ') + xp + ' ' + yp).join(' ');
  const fill = points.length ? path + ' L ' + points.at(-1)[0] + ' 155 L ' + points[0][0] + ' 155 Z' : '';
  const format = mode === 'activity' ? number.format : bytes;
  const focused = hovered === null ? null : window[hovered];

  return <section className="panel chart-panel" aria-labelledby="timeline-title">
    <div className="panel-heading">
      <div><h2 id="timeline-title">Activity timeline</h2><p>Daily activity across the selected dataset</p></div>
      <div className="segmented" aria-label="Date range">
        {['7D', '30D', 'All'].map((item) => <button key={item} aria-pressed={item === range} onClick={() => { setRange(item); setHovered(null); }}>{item}</button>)}
      </div>
    </div>
    <div className="chart-toolbar">
      <div className="legend"><span><i />{mode === 'activity' ? 'Activity events' : 'Outbound data'}</span><span><i className="legend-amber" />Incident evidence</span></div>
      <select aria-label="Chart metric" value={mode} onChange={(event) => { setMode(event.target.value); setHovered(null); }}>
        <option value="activity">Events</option><option value="volume">Volume</option>
      </select>
    </div>
    <div className="plot" onMouseLeave={() => setHovered(null)}>
      <svg key={range + mode} viewBox="0 0 750 194" role="img" aria-label="Daily activity with markers on days containing incident evidence">
        <defs><linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#42e8b4" stopOpacity=".28" />
          <stop offset="100%" stopColor="#42e8b4" stopOpacity=".015" />
        </linearGradient></defs>
        {[0, .25, .5, .75, 1].map((portion) => <g key={portion} className="grid-line">
          <line x1="60" x2="734" y1={y(max * portion)} y2={y(max * portion)} />
          <text x="49" y={y(max * portion) + 4} textAnchor="end">{format(Math.round(max * portion))}</text>
        </g>)}
        <path d={fill} fill={'url(#' + gradient + ')'} className="chart-fill" />
        <path d={path} className="chart-line" pathLength="1" />
        {window.map((point, index) => <g key={point.date}>
          {point[alertKey] > 0 && <circle className="chart-alert" cx={x(index)} cy={y(point[key])} r="3.8" />}
          {(index === 0 || index === window.length - 1 || (index % Math.ceil(window.length / 6) === 0 && index < window.length - 2)) &&
            <text className="axis-date" textAnchor="middle" x={x(index)} y="180">{dayLabel(point.date)}</text>}
          <rect x={x(index) - 11} y="14" width={Math.max(22, Math.min(96, 674 / Math.max(window.length, 1)))} height="147" fill="transparent" onMouseEnter={() => setHovered(index)} />
        </g>)}
        {focused && <g pointerEvents="none"><line className="cross-line" x1={x(hovered)} x2={x(hovered)} y1="15" y2="155" />
          <circle cx={x(hovered)} cy={y(focused[key])} r="5" fill="#42e8b4" stroke="#0e1725" strokeWidth="2" /></g>}
      </svg>
      {focused && <div className="chart-tooltip" style={{ left: Math.min(80, x(hovered) / 7.5) + '%' }}>
        <strong>{dayLabel(focused.date)}</strong><span>{format(focused[key])} total</span><span>{format(focused[alertKey])} in incidents</span>
      </div>}
    </div>
  </section>;
}

function IncidentQueue({ incidents, selected, onSelect }) {
  const [filter, setFilter] = useState('all');
  const visible = filter === 'all' ? incidents : incidents.filter((item) => item.scenario === filter);
  return <section className="panel queue-panel" aria-labelledby="queue-title">
    <div className="panel-heading"><div><h2 id="queue-title">Simulated incidents</h2><p>Select a case to inspect its evidence</p></div><span className="count-pill">{incidents.length}</span></div>
    <div className="queue-filter"><select aria-label="Filter incident scenarios" value={filter} onChange={(event) => setFilter(event.target.value)}>
      <option value="all">All scenarios</option>
      {Object.entries(labels).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
    </select></div>
    <div className="case-list">
      {visible.length === 0 && <p className="empty-queue">No labeled incidents in this view.</p>}
      {visible.map((item) => {
        const Icon = scenarioIcons[item.scenario] || ShieldAlert;
        return <button className="case" key={item.id} aria-pressed={selected === item.id} onClick={() => onSelect(item.id)}>
          <span className="case-icon"><Icon size={17} /></span>
          <span className="case-copy"><strong>{item.title}</strong><small>{item.employee.department} <span>·</span> {dayLabel(item.start)}</small></span>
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

function IncidentFlow({ detail, loading, error, onRetry }) {
  const [sessionIndex, setSessionIndex] = useState(0);
  const sessions = detail ? [...new Set(detail.events.map((event) => event.session_id))] : [];
  const activeSession = sessions[sessionIndex] || sessions[0];
  const events = detail?.events.filter((event) => event.session_id === activeSession) || [];
  const auth = events.find((event) => event.category === 'Authentication' && event.outcome === 'success');
  const files = events.filter((event) => event.category === 'File access');
  const email = events.find((event) => event.category === 'Email');
  const external = events.filter((event) => event.destination_type === 'external' || event.recipient_type === 'external');
  const volume = bytes(external.reduce((sum, event) => sum + (event.bytes_sent || event.attachment_size_bytes || 0), 0));
  const outbound = external[0];
  const destination = outbound?.destination_host || outbound?.recipient_domain;
  const nodes = [
    { label: 'Authentication', value: detail?.employee.employee_id, meta: auth?.device_managed ? 'Managed device' : 'Unmanaged device', icon: Fingerprint, tone: 'violet' },
    { label: 'Confidential access', value: files[0]?.repository, meta: files.length + (files.length === 1 ? ' file read' : ' files read'), icon: FolderLock, tone: 'mint' },
    { label: 'Outbound channel', value: email ? 'Email attachment' : 'Network transfer', meta: volume + ' sent', icon: email ? Mail : ArrowUpRight, tone: 'cyan' },
    { label: 'External destination', value: destination, meta: outbound?.approval_ref ? 'Approval recorded' : 'No approval recorded', icon: Globe2, tone: 'amber' },
  ];
  return <section className="panel flow-panel" id="flow" aria-labelledby="flow-title">
    <div className="panel-heading">
      <div><h2 id="flow-title">Evidence flow</h2><p>{detail ? detail.title + ' · ' + detail.employee.department : 'Trace a simulated incident from sign-in to destination'}</p></div>
      {detail && <span className="evidence-pill"><span /> Ground truth</span>}
    </div>
    {error && <div className="placeholder">{error} <button className="text-button" onClick={onRetry}>Retry</button></div>}
    {!error && loading && <div className="placeholder" role="status">Loading incident evidence…</div>}
    {!error && !loading && !detail && <div className="placeholder">This dataset contains no simulated incident evidence.</div>}
    {detail && !loading && !error && <>
      {sessions.length > 1 && <div className="session-options" aria-label="Incident sessions">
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
      <details className="evidence-details">
        <summary>View session evidence <span>{events.length} events</span></summary>
        <p className="evidence-key">Session <code>{activeSession}</code></p>
        <div className="event-table" role="table" aria-label="Session evidence">
          {events.map((event) => <div className="event-row" role="row" key={event.event_id}>
            <span role="cell">{timeLabel(event.timestamp)}</span><strong role="cell">{event.category}</strong>
            <span role="cell">{describe(event)}
              <code>{event.file_id || event.attachment_file_id || event.device_id}</code>
            </span>
          </div>)}
        </div>
      </details>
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
  const [section, setSection] = useState('overview');

  useEffect(() => {
    const abort = new AbortController();
    fetchData('/api/overview', abort.signal).then((data) => {
      setOverview(data);
      setSelected(data.incidents[0]?.id || null);
    }).catch((failure) => { if (!abort.signal.aborted) setError(failure.message); });
    return () => abort.abort();
  }, [attempt]);

  useEffect(() => {
    if (!selected) return;
    const abort = new AbortController();
    setLoading(true);
    setDetailError('');
    setDetail(null);
    fetchData('/api/incidents/' + selected, abort.signal).then(setDetail).catch((failure) => {
      if (!abort.signal.aborted) setDetailError(failure.message);
    }).finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [selected, detailAttempt]);

  return <div className="shell">
    <aside className="sidebar">
      <Brand />
      <nav aria-label="Workspace">
        <a href="#overview" aria-current={section === 'overview' ? 'location' : undefined} onClick={() => setSection('overview')}><LayoutDashboard size={17} /> Overview</a>
        <a href="#flow" aria-current={section === 'flow' ? 'location' : undefined} onClick={() => setSection('flow')}><GitFork size={17} /> Evidence flow</a>
        <a href="#dataset" aria-current={section === 'dataset' ? 'location' : undefined} onClick={() => setSection('dataset')}><Database size={17} /> Dataset</a>
      </nav>
      <div className="sidebar-foot"><span className="status-dot" /><div><strong>Synthetic workspace</strong><small>Stage 1 simulation</small></div></div>
    </aside>
    <main id="overview">
      <header className="topbar">
        <div className="breadcrumb"><span>Workspace</span><ChevronRight size={14} /><strong>Activity overview</strong></div>
        <div className="date-pill"><CalendarDays size={15} />{dayLabel(overview?.dateStart)} – {dayLabel(overview?.dateEnd)}</div>
      </header>
      <div className="content">
        <div className="page-heading"><div><h1>Activity overview</h1><p>Explore corporate activity and trace simulated confidential data leaks.</p></div>
          <div className="synthetic-pill"><Radio size={15} /> Simulation data</div>
        </div>
        {error ? <div className="panel placeholder">{error} <button className="text-button" onClick={() => { setError(''); setAttempt(attempt + 1); }}>Retry</button></div>
          : !overview ? <div className="panel placeholder" role="status">Loading activity data…</div>
          : <>
            <div className="metrics">
              <Metric label="Activity events" value={number.format(overview.totalEvents)} subtitle="Across four activity logs" icon={Activity} tone="mint" />
              <Metric label="Employees" value={number.format(overview.counts.employees)} subtitle="Across five departments" icon={Users} tone="violet" />
              <Metric label="Simulated incidents" value={number.format(overview.totalIncidents)} subtitle="Ground truth cases" icon={ShieldAlert} tone="amber" />
              <Metric label="Incident outbound data" value={bytes(overview.totalIncidentBytes)} subtitle="Linked external transfers" icon={ArrowUpRight} tone="cyan" />
            </div>
            <div className="overview-grid">
              <Timeline series={overview.series} />
              <IncidentQueue incidents={overview.incidents} selected={selected} onSelect={setSelected} />
            </div>
            <IncidentFlow key={selected} detail={detail?.id === selected ? detail : null} loading={loading} error={detailError}
              onRetry={() => setDetailAttempt(detailAttempt + 1)} />
            <section className="panel dataset" id="dataset">
              <div className="panel-heading"><div><h2>Dataset</h2><p>CSV records in the selected synthetic dataset</p></div><Database size={18} /></div>
              <div className="dataset-counts">
                {Object.entries(overview.counts).map(([name, count]) => <div key={name}><span>{name}.csv</span><strong>{number.format(count)}</strong></div>)}
              </div>
              <div className="dataset-note"><CircleHelp size={15} /> Incident overlays use separate evaluation labels. All dates and times use the simulated office time zone (UTC+05:30).</div>
            </section>
          </>}
      </div>
    </main>
  </div>;
}

createRoot(document.getElementById('root')).render(<App />);

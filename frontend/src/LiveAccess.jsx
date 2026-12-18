import { liveRequest, useLiveData } from './liveApi';
export { liveRequest, useLiveData };
import { Source, Audit, Targeted, Canaries, LeakChecker } from './Forensics';
import { useEffect, useRef, useState } from 'react';
import { Activity, LockKeyhole, Radio, ShieldAlert, Unlock } from 'lucide-react';

import { bytes } from './format';

export const localTime = new Intl.DateTimeFormat('en-IN', {
  timeZone: 'Asia/Kolkata', dateStyle: 'medium', timeStyle: 'medium',
});
const human = (value) => value.replaceAll('_', ' ');
const actionStates = new Set(['blocked', 'contained', 'restored']);

export function useLivePortal() {
  const [state, setState] = useState(null);
  const [offline, setOffline] = useState(false);
  const [notices, setNotices] = useState([]);
  const seen = useRef(null);

  useEffect(() => {
    let disposed = false;
    let timer, request;
    async function poll() {
      request = new AbortController();
      try {
        const result = await liveRequest('state', undefined, request.signal);
        if (disposed) return;
        const next = !seen.current ? [] : result.alerts.filter((item) => item.status !== 'dismissed' && seen.current.get(item.id) !== item.severity);
        seen.current = new Map(result.alerts.map((item) => [item.id, item.severity]));
        setState(result);
        setOffline(false);
        if (next.length) setNotices((previous) => [...next, ...previous.filter((item) =>
          !next.some((alert) => alert.id === item.id))].slice(0, 3));
      } catch {
        if (!disposed) setOffline(true);
      } finally {
        if (!disposed) timer = setTimeout(poll, 950);
      }
    }
    poll();
    return () => { disposed = true; clearTimeout(timer); request?.abort(); };
  }, []);
  return { state, offline, notices, dismiss: (id) => setNotices((items) => items.filter((item) => item.id !== id)) };
}

export function LiveToasts({ notices, dismiss, inspect }) {
  return <aside className="live-toasts" aria-label="Live security notifications" aria-live="polite">
    {notices.map((item) => <article className="live-toast" key={item.id}>
      <ShieldAlert size={18} />
      <div><strong>{item.severity} portal alert</strong><p>{item.employee_name} · {item.risk}/100</p>
        <a href="#live" onClick={() => { inspect(item.id); dismiss(item.id); }}>Inspect &amp; Contain</a></div>
      <button type="button" aria-label={'Dismiss notification for ' + item.employee_name} onClick={() => dismiss(item.id)}>×</button>
    </article>)}
  </aside>;
}

function EventTable({ rows }) {
  if (!rows.length) return <p className="placeholder">No matching portal events.</p>;
  return <div className="live-table-wrap"><table className="live-table">
    <thead><tr>{['Time (IST)', 'Employee', 'Event', 'Resource', 'Device / IP', 'Risk change', 'Status']
      .map((header) => <th key={header} scope="col">{header}</th>)}</tr></thead>
    <tbody>{rows.map((event) => <tr key={event.event_id}>
      <td>{localTime.format(new Date(event.observed_at))}</td>
      <td>{event.employee_name}<small>{event.employee_id === 'UNKNOWN' && event.metadata?.attempted_email
        ? event.metadata.attempted_email : event.employee_id}</small></td>
      <td>{human(event.event_type)}{event.technical_violation && <small title={event.technical_violation.reason}>
        {human(event.technical_violation.vector)} · {event.technical_violation.tag}</small>}</td>
      <td>{event.resource}{event.outbound && <small>{event.outbound.result} · {bytes(event.outbound.bytes)}
        {event.external_destination && ' · ' + event.external_destination}</small>}</td>
      <td>{event.metadata.device_posture === 'unknown' ? 'Unknown' : event.device_managed ? 'Managed' : 'Unmanaged'}<small>{event.ip_address}</small></td>
      <td>{event.risk_delta > 0 ? '+' : ''}{event.risk_delta}</td>
      <td><span className={'severity-pill ' + (actionStates.has(event.status) ? 'medium' : 'low')}>{event.status}</span></td>
    </tr>)}</tbody>
  </table></div>;
}

function Evidence({ alert, inCase = false }) {
  const tags = [...new Set(alert.rules.flatMap((rule) => rule.tags))];
  return <>
    <div className="live-tags">
      {tags.map((tag) => <span key={tag}>{tag}</span>)}
      {alert.context.map((context) => <span key={context}>{context}</span>)}
    </div>
    {alert.behavior && <div className="behavior"><h3>Behavioral Baseline Deviation</h3>
      <small>Streaming UEBA · 24 hours · Isolation Forest runs on offline CSVs</small>
      <dl className="case-facts">
        <div><dt>Transferred / baseline</dt><dd>{bytes(alert.behavior.volume_bytes)} / {bytes(alert.behavior.baseline_bytes)}</dd></div>
        <div><dt>Employee / peers</dt><dd>{bytes(alert.behavior.employee_bytes)} / {bytes(alert.behavior.peer_bytes)}</dd></div>
        <div><dt>Distinct files / threshold</dt><dd>{alert.behavior.distinct_files} / {alert.behavior.breadth_threshold}</dd></div>
        <div><dt>Without preview this session</dt><dd>{alert.behavior.blind_files}</dd></div>
      </dl>
    </div>}
    {!!alert.rules.length && <h3>Why it was flagged</h3>}
    <ul>{alert.rules.map((rule) => <li key={rule.id}>{rule.reason} <small>+{rule.points} per hit
      {rule.hits > 1 ? ' · ' + rule.hits + ' hits' : ''}</small>
      {alert.timeline.some((event) => event.technical_violation?.vector === rule.id) &&
        <small> · {human(rule.id)}</small>}</li>)}</ul>
    {!inCase && <details><summary>Session timeline · {alert.timeline.length} events</summary>
      <EventTable rows={[...alert.timeline].sort((a, b) => a.observed_at.localeCompare(b.observed_at) || a.sequence - b.sequence)} />
    </details>}
  </>;
}

export function CaseTimeline({ detail }) {
  const [mode, setMode] = useState('All');
  const evidenceIds = new Set(detail.rules.flatMap((rule) => rule.evidence_ids));
  const rows = detail.timeline.filter((event) => mode === 'All' || (mode === 'Transfers'
    ? event.outbound : evidenceIds.has(event.event_id) || event.status === 'blocked'));
  return <div className="case-history">
    <div className="panel-heading"><h3>Evidence timeline</h3>
      <div className="live-filters">{['All', 'Flagged', 'Transfers'].map((name) =>
        <button key={name} className="secondary-button" aria-pressed={mode === name} onClick={() => setMode(name)}>{name}</button>)}</div>
    </div>
    {!rows.length && <p className="placeholder">No matching events.</p>}
    {rows.map((event) => <details key={event.event_id} className={'event-line' + (evidenceIds.has(event.event_id) ? ' hit' : '')}>
      <summary><Source event={event} /> <span>{localTime.format(new Date(event.observed_at))}</span>
        <strong>{human(event.event_type)} · {event.status}</strong>
        <small>{event.resource} · {event.ip_address}{event.outbound && ' · ' + bytes(event.outbound.bytes) + ' sent'}
          {event.external_destination && ' → ' + event.external_destination}</small></summary>
      {event.email_evidence && <pre className="raw-evidence">{JSON.stringify(event.email_evidence, null, 2)}</pre>}
      {event.related_context && <small>Related employee activity within 24 hours of escalation</small>}
      <dl className="case-facts">
        <div><dt>Event ID</dt><dd>{event.event_id}</dd></div>
        <div><dt>Session</dt><dd>{event.session_id}</dd></div>
        <div><dt>Classification</dt><dd>{event.classification}</dd></div>
        <div><dt>Risk</dt><dd>{event.risk}/100 · +{event.risk_delta}</dd></div>
        <div><dt>Client</dt><dd>{event.metadata.user_agent || 'Unavailable'}</dd></div>
        {event.outbound && <div><dt>Destination</dt><dd>{event.outbound.destination} · {event.outbound.result}</dd></div>}
        {event.metadata.policy_decision && <div><dt>Share policy</dt><dd>{event.metadata.policy_decision} · {bytes(event.outbound?.requested)} requested</dd></div>}
        {event.metadata.sender_branch && <div><dt>Encrypted route</dt><dd>{event.metadata.sender_branch} → {event.metadata.recipient_branch} · {bytes(event.metadata.encrypted_size_bytes)}</dd></div>}
        {event.metadata.watermark_id && <div><dt>Watermark</dt><dd>{event.metadata.watermark_id}</dd></div>}
        {event.technical_violation && <div><dt>Policy</dt><dd>{event.technical_violation.reason}</dd></div>}
      </dl>
    </details>)}
  </div>;
}

export function LiveInvestigations({ live, caseId, Workflow, inspect }) {
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const cases = live.state?.investigations || [];
  const filtered = cases.filter((item) => (!status || item.workflow_status === status) &&
    [item.employee_name, item.employee_id, item.department, item.session_id, item.investigation_id].join(' ').toLowerCase().includes(search.trim().toLowerCase()));
  const selected = caseId || filtered[0]?.investigation_id;
  const path = selected && 'cases/' + encodeURIComponent(selected);
  const { data: detail, error } = useLiveData(path);
  const addresses = [...new Set(detail?.timeline.filter((e) => e.metadata.user_agent || e.location !== 'Portal service').map((e) => e.ip_address))];
  const current = live.state?.alerts.find((alert) => alert.id === detail?.id);
  return <div className="live-page"><LeakChecker /><div className="portal-cases">
    <section className="panel portal-list">
      <div className="panel-heading"><h2>Portal cases</h2><span className="count-pill">{filtered.length}</span></div>
      <input type="search" aria-label="Find a case" placeholder="Employee, case or session" value={search}
        onChange={(e) => { setSearch(e.target.value); location.hash = 'investigations'; }} />
      <select aria-label="Filter cases by status" value={status} onChange={(e) => { setStatus(e.target.value); location.hash = 'investigations'; }}>
        <option value="">All statuses</option>{['Open', 'Investigating', 'Resolved', 'False alarm'].map((s) => <option key={s}>{s}</option>)}
      </select>
      {filtered.map((item) => <a key={item.investigation_id} href={'#investigations/' + item.investigation_id}
        aria-current={selected === item.investigation_id ? 'true' : undefined}>
        <strong>{item.employee_name}</strong><small>{item.employee_id} · {item.department}</small>
        <span>{item.severity} · {item.risk}/100</span> <span>{item.workflow_status}</span>
        <small>{localTime.format(new Date(item.escalated_at))}</small>
      </a>)}
      {!filtered.length && <p className="placeholder">{live.offline ? 'FTO unavailable.' : 'No matching cases.'}</p>}
    </section>
    <section className="panel case-detail live-case">
      {error && <p role="alert">{error}</p>}
      {!detail && !error && <div className="placeholder">{selected || !live.state && !live.offline ? 'Loading evidence…' :
        <>Open a transfer from <a className="report-link" href="#overview">Overview</a> or escalate an alert in <a className="report-link" href="#live">Live Access Monitor</a>.</>}</div>}
      {detail && <>
        <div className="panel-heading"><div><h2>{detail.employee_name}</h2>
          <p>{detail.employee_id} · {detail.department} · {detail.workflow_status}</p></div>
          <span className={'evidence-pill ' + detail.severity.toLowerCase()}>{detail.severity} · {detail.risk}/100</span></div>
        <dl className="case-facts">
          <div><dt>IP addresses</dt><dd>{addresses.join(', ') || 'Unavailable'}</dd></div>
          <div><dt>Sent in evidence</dt><dd>{bytes(detail.outbound_bytes)}</dd></div>
          <div><dt>Session</dt><dd>{detail.session_id}</dd></div>
          <div><dt>Latest recorded action</dt><dd>{detail.containment}</dd></div>
        </dl>
        {current && <button className="secondary-button" onClick={() => inspect(current.id)}>Review containment</button>}
        <Evidence alert={detail} inCase />
        <CaseTimeline detail={detail} key={'timeline-' + selected} />
        <Workflow key={selected} detail={detail} endpoint={'/api/live/' + path} />
      </>}
    </section>
  </div></div>;
}

export default function LiveAccess({ live, focusedAlert }) {
  const { state, offline } = live;
  const [filter, setFilter] = useState('All');
  const [busy, setBusy] = useState('');
  const [feedback, setFeedback] = useState('');
  const [error, setError] = useState(false);
  const requested = useRef(null);
  useEffect(() => {
    if (focusedAlert && focusedAlert !== requested.current && state?.alerts.some((alert) => alert.id === focusedAlert)) {
      requested.current = focusedAlert;
      document.getElementById('live-alert-' + focusedAlert)?.scrollIntoView({ block: 'center' });
    }
  }, [focusedAlert, state]);

  async function act(path, body = {}, success) {
    setBusy(path); setFeedback(''); setError(false);
    try {
      const result = await liveRequest(path, body);
      setFeedback(typeof success === 'function' ? success(result) : success);
    } catch (failure) { setError(true); setFeedback(failure.message); }
    finally { setBusy(''); }
  }

  const counts = state?.counts;
  const caseLinks = new Map(state?.investigations.map((record) => [record.id, record.investigation_id]));
  const rows = (state?.events || []).filter((event) => filter === 'All' || (filter === 'Flagged only'
    ? ['High', 'Critical'].includes(event.severity) : actionStates.has(event.status)));
  return <div className="live-page">
    <div className="live-controls">
      <p role="status"><span className={'live-dot' + (state?.connected && !offline ? ' connected' : '')} />
        {state?.connected && !offline ? 'Connected to Northstar Enterprise' : 'Northstar Enterprise disconnected'}</p>
      <Audit />
      <label className="live-switch"><input type="checkbox" checked={state?.auto_contain_critical ?? true}
        disabled={!state || Boolean(busy)}
        onChange={(event) => act('settings', { auto_contain_critical: event.target.checked }, 'Containment setting saved.')} />
        Auto-Lock Critical Threats</label>
    </div>
    {feedback && <p className="live-feedback" role={error ? 'alert' : 'status'}>{feedback}</p>}
    <div className="metrics">
      {[['Live Events Processed', counts?.events, Activity], ['Shortlisted Sessions', counts?.shortlisted, Radio],
        ['Active Security Alerts', counts?.active, ShieldAlert], ['Accounts Locked / Sessions Killed',
          counts ? counts.locked + ' / ' + counts.terminated : null, LockKeyhole]].map(([label, count, Icon]) =>
        <article className="metric" key={label}><div className="metric-top"><h2>{label}</h2><Icon size={16} /></div>
          <strong>{count ?? '—'}</strong></article>)}
    </div>
    <Canaries state={state} />
    <Targeted state={state} />
    {state?.restrictions.filter((id) => !state.alerts.some((item) => item.employee_id === id)).map((id) =>
      <div className="live-controls" key={id}><strong>{id} · Read-only vault</strong>
        <button className="secondary-button" disabled={Boolean(busy) || !state.connected}
          onClick={() => act('restrict/' + id, { enabled: false }, 'Download restriction lifted.')}>
          Release Download Restriction</button></div>)}
    <section className="panel">
      <div className="panel-heading"><h2>Active Alerts &amp; Containment Queue</h2></div>
      {!state?.alerts.length && <p className="placeholder">No portal alerts yet.</p>}
      {state?.alerts.map((item) => <article className="live-alert" key={item.id} id={'live-alert-' + item.id}>
        <div className="panel-heading"><div><h3>{item.employee_name} · {item.employee_id}</h3>
          <p>{item.department} · {item.session_id}</p></div>
          <span className={'evidence-pill ' + item.severity.toLowerCase()}>{item.severity} · {item.risk}/100</span></div>
        <p className="live-containment">{item.containment}
          {item.terminated_sessions_count > 0 && ' · ' + item.terminated_sessions_count + ' sessions terminated'}</p>
        {item.containment_error && <p role="alert">{item.containment_error}</p>}
        <Evidence alert={item} />
        <div className="live-actions">
          {item.employee_id !== 'UNKNOWN' && (state.restrictions.includes(item.employee_id) ||
            item.severity === 'High' && ['open','escalated'].includes(item.status)) &&
            <button disabled={Boolean(busy)} className="secondary-button"
              onClick={() => act('restrict/' + item.employee_id, { alert_id: item.id, enabled: !state.restrictions.includes(item.employee_id) },
                (result) => result.restricted ? 'Read-only vault mode applied.' : 'Download restriction lifted.')}>
              {state.restrictions.includes(item.employee_id) ? 'Release Download Restriction' : 'Restrict Downloads (Soft Contain)'}</button>}
          {item.status === 'contained' ? <button className="secondary-button" type="button" disabled={Boolean(busy)}
            onClick={() => act('unlock/' + encodeURIComponent(item.employee_id), {}, 'Account restored. Sign in again.')}>
            <Unlock size={14} /> Unlock Account</button> : item.status !== 'dismissed' && item.employee_id !== 'UNKNOWN' &&
            <button className="run-button" type="button" disabled={Boolean(busy)}
              onClick={() => act('contain/' + encodeURIComponent(item.employee_id), { alert_id: item.id },
                (result) => 'Account locked. Sessions terminated: ' + result.terminated_sessions_count + '.')}>
              <LockKeyhole size={14} /> Lock Account &amp; Terminate All Sessions</button>}
          {caseLinks.has(item.id)
            ? <a className="secondary-button" href={'#investigations/' + caseLinks.get(item.id)}>View investigation</a>
            : <button className="secondary-button" type="button" disabled={Boolean(busy)}
              onClick={() => act('escalate/' + encodeURIComponent(item.id), {}, (result) => { location.hash = 'investigations/' + result.investigation_id; return 'Investigation created.'; })}>
              Escalate to Investigation</button>}
        </div>
      </article>)}
    </section>
    <section className="panel">
      <div className="panel-heading"><h2>Real-Time Activity Stream</h2></div>
      <div className="live-filters" role="group" aria-label="Filter live activity">
        {['All', 'Flagged only', 'Blocked / Contained'].map((name) =>
          <button className="secondary-button" key={name} aria-pressed={filter === name} onClick={() => setFilter(name)}>{name}</button>)}
      </div>
      <EventTable rows={rows} />
    </section>
  </div>;
}

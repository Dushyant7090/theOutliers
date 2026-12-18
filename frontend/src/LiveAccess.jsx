import { useEffect, useRef, useState } from 'react';
import { Activity, LockKeyhole, Radio, ShieldAlert, Unlock } from 'lucide-react';

const localTime = new Intl.DateTimeFormat('en-IN', {
  timeZone: 'Asia/Kolkata', dateStyle: 'medium', timeStyle: 'medium',
});
const human = (value) => value.replaceAll('_', ' ');
const actionStates = new Set(['blocked', 'contained', 'restored']);

async function liveRequest(path, body, signal) {
  const response = await fetch('/api/live/' + path, {
    signal, ...(body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {}),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'The live service did not complete the request.');
  return result;
}

export function useLivePortal() {
  const [state, setState] = useState(null);
  const [offline, setOffline] = useState(false);
  const [notices, setNotices] = useState([]);
  const seen = useRef(new Map());

  useEffect(() => {
    let disposed = false;
    let timer, request;
    async function poll() {
      request = new AbortController();
      try {
        const result = await liveRequest('state', undefined, request.signal);
        if (disposed) return;
        const next = result.alerts.filter((item) => item.status !== 'dismissed' && seen.current.get(item.id) !== item.severity);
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
      <td>{event.resource}</td>
      <td>{event.device_managed ? 'Managed' : 'Unmanaged'}<small>{event.ip_address}</small></td>
      <td>{event.risk_delta > 0 ? '+' : ''}{event.risk_delta}</td>
      <td><span className={'severity-pill ' + (actionStates.has(event.status) ? 'medium' : 'low')}>{event.status}</span></td>
    </tr>)}</tbody>
  </table></div>;
}

function Evidence({ alert }) {
  const tags = [...new Set(alert.rules.flatMap((rule) => rule.tags))];
  return <>
    <div className="live-tags">
      {tags.map((tag) => <span key={tag}>{tag}</span>)}
      {alert.context.map((context) => <span key={context}>{context}</span>)}
    </div>
    <h3>Why it was flagged</h3>
    <ul>{alert.rules.map((rule) => <li key={rule.id}>{rule.reason} <small>+{rule.points} per hit
      {rule.hits > 1 ? ' · ' + rule.hits + ' hits' : ''}</small>
      {alert.timeline.some((event) => event.technical_violation?.vector === rule.id) &&
        <small> · {human(rule.id)}</small>}</li>)}</ul>
    <details><summary>Session timeline · {alert.timeline.length} events</summary>
      <EventTable rows={[...alert.timeline].sort((a, b) => a.observed_at.localeCompare(b.observed_at) || a.sequence - b.sequence)} />
    </details>
  </>;
}

export function LiveInvestigations({ cases = [] }) {
  if (!cases.length) return null;
  return <section className="panel live-investigations">
    <div className="panel-heading"><h2>Live Portal investigations</h2><span className="count-pill">{cases.length}</span></div>
    {cases.map((item) => <details key={item.investigation_id} className="live-case">
      <summary>{item.employee_name} · {item.employee_id} · {item.severity} {item.risk}/100</summary>
      <p>{item.department} · {item.containment}</p><Evidence alert={item} />
    </details>)}
  </section>;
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
  const rows = (state?.events || []).filter((event) => filter === 'All' || (filter === 'Flagged only'
    ? ['High', 'Critical'].includes(event.severity) : actionStates.has(event.status)));
  return <div className="live-page">
    <div className="live-controls">
      <p role="status"><span className={'live-dot' + (state?.connected && !offline ? ' connected' : '')} />
        {state?.connected && !offline ? 'Connected to Northstar Enterprise :8005' : 'Northstar Enterprise disconnected'}</p>
      <label className="live-switch"><input type="checkbox" checked={state?.auto_contain_critical ?? true}
        disabled={!state || Boolean(busy)}
        onChange={(event) => act('settings', { auto_contain_critical: event.target.checked }, 'Containment setting saved.')} />
        Auto-Lock Critical Threats</label>
      <button className="secondary-button" type="button" disabled={!state || Boolean(busy)}
        onClick={() => act('reset', {}, 'Demo reset. Failed sign-in locks still require Unlock Account.')}>Reset Demo</button>
    </div>
    {feedback && <p className="live-feedback" role={error ? 'alert' : 'status'}>{feedback}</p>}
    <div className="metrics">
      {[['Live Events Processed', counts?.events, Activity], ['Shortlisted Sessions', counts?.shortlisted, Radio],
        ['Active Security Alerts', counts?.active, ShieldAlert], ['Accounts Locked / Sessions Killed',
          counts ? counts.locked + ' / ' + counts.terminated : null, LockKeyhole]].map(([label, count, Icon]) =>
        <article className="metric" key={label}><div className="metric-top"><h2>{label}</h2><Icon size={16} /></div>
          <strong>{count ?? '—'}</strong></article>)}
    </div>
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
          {item.status === 'contained' ? <button className="secondary-button" type="button" disabled={Boolean(busy)}
            onClick={() => act('unlock/' + encodeURIComponent(item.employee_id), {}, 'Account restored. Sign in again.')}>
            <Unlock size={14} /> Unlock Account</button> : item.status !== 'dismissed' &&
            <button className="run-button" type="button" disabled={Boolean(busy)}
              onClick={() => act('contain/' + encodeURIComponent(item.employee_id), { alert_id: item.id },
                (result) => 'Account locked. Sessions terminated: ' + result.terminated_sessions_count + '.')}>
              <LockKeyhole size={14} /> Lock Account &amp; Terminate All Sessions</button>}
          {state.investigations.some((record) => record.id === item.id)
            ? <a className="secondary-button" href="#investigations">View investigation</a>
            : <button className="secondary-button" type="button" disabled={Boolean(busy)}
              onClick={() => act('escalate/' + encodeURIComponent(item.id), {}, 'Live Portal case added to Investigations.')}>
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

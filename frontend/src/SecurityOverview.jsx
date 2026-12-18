import { Targeted } from './Forensics';
import { useEffect, useState } from 'react';
import { ArrowUpRight, ChevronRight, FileLock2, Monitor, ShieldAlert, ShieldCheck } from 'lucide-react';
import { bytes, number } from './format';
import { CaseTimeline, liveRequest, localTime, useLiveData } from './LiveAccess';

const clock = new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Kolkata', hour: '2-digit', minute: '2-digit' });
const time = (stamp) => clock.format(new Date(stamp * 1000));
const interval = (bin, step) => time(bin.start) + ' – ' + time(bin.start + step);

function Metric({ icon: Icon, title, value, label }) {
  return <article className="metric">
    <div className="metric-top"><h2>{title}</h2><Icon size={16} /></div>
    <strong>{value ?? '—'}</strong><p>{label}</p>
  </article>;
}

function VolumeChart({ data, bucket, select }) {
  const [hover, setHover] = useState(null);
  const [mode, setMode] = useState('sent');
  const format = mode === 'sent' ? bytes : (n) => number.format(n) + ' blocked';
  const max = Math.max(...data.series.map((bin) => bin[mode]));
  const active = data.series[hover ?? bucket];
  return <section className="panel volume-panel">
    <div className="panel-heading"><div><h2>Outbound activity</h2>
      <p>{active ? interval(active, data.step) + ' · ' + format(active[mode])
        : mode === 'sent' ? 'File payloads · ' + bytes(data.totals.sensitive) + ' confidential or restricted' : 'External share requests denied by policy'}</p></div>
      <div className="live-filters">
        <button className="secondary-button" aria-pressed={mode === 'sent'} onClick={() => setMode('sent')}>Bytes sent</button>
        <button className="secondary-button" aria-pressed={mode === 'blocked'} onClick={() => setMode('blocked')}>Blocked</button>
      </div>
    </div>
    {max === 0 ? <div className="zero-chart"><FileLock2 size={23} />
      <span>{mode === 'sent' ? 'No file transfers in this period' : 'No blocked shares in this period'}</span></div>
      : <div className="volume-chart">
        <div className="volume-scale"><span>{format(max)}</span><span>0</span></div>
        <div className={'volume-bars ' + mode}>
          {data.series.map((bin, i) => <button key={i}
            aria-label={interval(bin, data.step) + ' IST, ' + format(bin[mode])} aria-pressed={bucket === i}
            onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}
            onFocus={() => setHover(i)} onBlur={() => setHover(null)} onClick={() => select(bucket === i ? null : i, mode)}>
            <span style={{ height: bin[mode] ? Math.max(3, 100 * bin[mode] / max) + '%' : 0 }} />
          </button>)}
        </div>
        <div className="volume-times">{[0, .25, .5, .75, 1].map((fraction) => <span key={fraction}>
          {fraction === 1 ? 'Now' : time(data.series[data.series.length * fraction].start)}</span>)}</div>
      </div>}
  </section>;
}

function ReviewQueue({ alerts, inspect }) {
  const review = alerts.filter((item) => item.status !== 'dismissed')
    .sort((a, b) => b.risk - a.risk || b.updated_at.localeCompare(a.updated_at));
  return <section className="panel review-queue">
    <div className="panel-heading"><h2>Priority alerts</h2><a href="#live" className="report-link">View all</a></div>
    {!review.length && <div className="zero-chart"><ShieldCheck size={24} /><span>No active alerts recorded</span></div>}
    {review.slice(0, 3).map((item) => <button key={item.id} onClick={() => inspect(item.id)}>
      <span className={'alert-mark ' + item.severity.toLowerCase()} />
      <div><strong>{item.employee_name}</strong>
        <small>{item.rules.at(-1)?.reason}</small>
        <small>{item.severity} · {item.risk}/100 · {item.containment}</small></div>
      <ChevronRight size={15} />
    </button>)}
  </section>;
}

export default function SecurityOverview({ live, inspect }) {
  const [hours, setHours] = useState(24);
  const [category, setCategory] = useState('all');
  const [bucket, setBucket] = useState(null);
  const [page, setPage] = useState(1);
  const [query, setQuery] = useState('');
  const [search, setSearch] = useState('');
  const [busy, setBusy] = useState('');
  const [failure, setFailure] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => { setSearch(query.trim()); setPage(1); }, 250);
    return () => clearTimeout(timer);
  }, [query]);
  const params = new URLSearchParams({ hours, category, q: search, page });
  if (bucket != null) params.set('bucket', bucket);
  const { data, error } = useLiveData('overview?' + params);
  const [last, setLast] = useState();
  useEffect(() => { if (data) setLast(data); }, [data]);
  const summary = data || (last?.hours === hours ? last : null);
  const totals = summary?.totals;
  const { state, offline } = live;
  const [selectedCase, setSelectedCase] = useState('');
  const current = selectedCase || state?.investigations[0]?.investigation_id;
  const { data: detail } = useLiveData(current && 'cases/' + current);
  const connected = state?.connected && !offline;
  const cases = new Map(state?.investigations.map((item) => [item.employee_id + ':' + item.session_id, item.investigation_id]));

  function filter(index, mode) {
    setBucket(index);
    setCategory(index == null ? 'all' : mode);
    setPage(1);
  }

  async function investigate(item) {
    setBusy(item.event_id);
    setFailure('');
    try {
      const result = await liveRequest('transfers/' + item.event_id + '/investigate', {});
      location.hash = 'investigations/' + result.investigation_id;
    } catch (reason) { setFailure(reason.message); }
    finally { setBusy(''); }
  }

  return <div className="live-page security-overview">
    <div className="overview-tools">
      <p role="status">{error || (offline ? 'FTO unavailable. Showing the last received data.' :
        !state ? 'Connecting to Northstar…' : !connected ? 'Portal offline. Showing recorded activity.' :
        summary?.last_event ? 'Last event · ' + localTime.format(new Date(summary.last_event * 1000)) : 'Waiting for portal activity')}</p>
      <div className="live-filters">{[1, 24].map((h) => <button key={h} className="secondary-button"
        aria-pressed={hours === h} onClick={() => { setHours(h); filter(null); }}>Last {h}h</button>)}</div>
    </div>
    <div className="metrics">
      <Metric icon={Monitor} title="Active sessions" value={connected ? state.active_sessions : null} label="Signed in now" />
      <Metric icon={ShieldAlert} title="Active alerts" value={state?.counts.active} label={(state?.counts.locked ?? '—') + ' accounts locked'} />
      <Metric icon={ArrowUpRight} title="Data sent" value={totals && bytes(totals.sent)}
        label={(totals?.files ?? '—') + ' downloads and exports · ' + hours + 'h'} />
      <Metric icon={FileLock2} title="Blocked shares" value={totals?.blocked}
        label={(totals?.approved ?? '—') + ' approved requests · ' + hours + 'h'} />
    </div>
    <Targeted state={state} />
    <div className="overview-panels">
      {summary ? <VolumeChart data={summary} bucket={bucket} select={filter} /> :
        <section className="panel placeholder">{error ? 'Transfer history unavailable' : 'Loading activity…'}</section>}
      <ReviewQueue alerts={state?.alerts || []} inspect={inspect} />
    </div>
    {current && <section className="panel live-case">
      <div className="panel-heading"><select aria-label="Case timeline" value={current} onChange={(e) => setSelectedCase(e.target.value)}>
        {state.investigations.map((entry) => <option key={entry.investigation_id} value={entry.investigation_id}>
          {entry.employee_name} · {entry.session_id}</option>)}
      </select><a className="report-link" href={'#investigations/' + current}>Open case</a></div>
      {detail && <details><summary>Cross-checkpoint timeline · {detail.timeline.length} events</summary>
        <CaseTimeline key={current} detail={detail} /></details>}
    </section>}
    <section className="panel transfer-feed">
      <div className="panel-heading">
        <div><h2>Transfer log</h2><p>Share approvals record permission only.</p></div>
        <div className="feed-tools">
          <input type="search" aria-label="Find transfers" maxLength={128} placeholder="Employee, IP, file or recipient"
            value={query} onChange={(e) => setQuery(e.target.value)} />
          <select aria-label="Transfer outcome" value={category} onChange={(e) => { setCategory(e.target.value); setPage(1); }}>
            <option value="all">All outcomes</option><option value="sent">Sent</option>
            <option value="blocked">Blocked</option><option value="approved">Approved</option>
          </select>
        </div>
      </div>
      {summary && bucket != null && <button className="secondary-button interval-chip" onClick={() => filter(null)}>
        {interval(summary.series[bucket], summary.step)} IST ×</button>}
      {failure && <p role="alert">{failure}</p>}
      {!data ? <p className="placeholder">{error ? 'Transfer log unavailable.' : 'Loading transfers…'}</p> :
        !data.transfers.length ? <p className="placeholder">No matching transfers.</p> :
        <div className="live-table-wrap"><table className="live-table"><thead><tr>
          {['Time (IST)', 'Employee', 'File / action', 'Destination', 'Payload', 'Outcome', 'Case'].map((h) => <th key={h}>{h}</th>)}
        </tr></thead>
        <tbody>{data.transfers.map((item) => {
          const flow = item.outbound;
          const id = cases.get(item.employee_id + ':' + item.session_id);
          return <tr key={item.event_id}>
            <td>{localTime.format(new Date(item.observed_at))}</td>
            <td>{item.employee_name}<small>{item.employee_id}</small></td>
            <td>{item.metadata.filename || item.resource}<small>{flow.kind} · {item.classification}</small></td>
            <td>{flow.destination}<small>{item.external_destination ? 'From ' + item.ip_address : 'Portal client'}</small></td>
            <td>{bytes(flow.bytes)}{flow.requested > 0 && <small>{bytes(flow.requested)} requested</small>}</td>
            <td><span className={'flow-result ' + flow.result.toLowerCase()}>{flow.result}</span></td>
            <td>{id ? <a className="report-link" href={'#investigations/' + id}>View case</a> :
              <button className="secondary-button" disabled={Boolean(busy)} onClick={() => investigate(item)}>
                {busy === item.event_id ? 'Opening…' : 'Investigate'}</button>}</td>
          </tr>;
        })}</tbody></table></div>}
      {data && (data.matches > 12 || page > 1) && <div className="feed-pages">
        <span>{number.format(data.matches)} matches · Page {page}</span>
        <button className="secondary-button" disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</button>
        <button className="secondary-button" disabled={page * 12 >= data.matches} onClick={() => setPage(page + 1)}>Next</button>
      </div>}
    </section>
  </div>;
}

import { useState } from 'react';
import { ArrowUpRight } from 'lucide-react';
import { bytes, dayLabel, number } from './format';

function Rows({ rows, format, onOpen }) {
  const max = Math.max(1, ...rows.map((row) => row.value));
  return <ul className="graph-rows">
    {rows.map(({ label, value, filter }) => <li key={label}>
      <button onClick={() => onOpen(filter)} title={'Investigate ' + label}>
        <span className="graph-label">{label}</span><strong>{format(value)}</strong>
        <span className="graph-track" aria-hidden="true"><span style={{ width: 100 * value / max + '%' }} /></span>
        <ArrowUpRight size={14} aria-hidden="true" />
      </button>
    </li>)}
  </ul>;
}

export default function LeakCharts({ overview, onOpen }) {
  const [metric, setMetric] = useState('incidentBytes');
  const days = overview.series.filter((day) => day.incidentTransfers > 0);
  const ranked = [...days].sort((a, b) => b[metric] - a[metric] || b.date.localeCompare(a.date)).slice(0, 6);
  return <div className="overview-grid leak-charts">
    <section className="panel" aria-labelledby="peaks-title">
      <div className="panel-heading"><div><h2 id="peaks-title">Highest-impact days</h2>
        <p>{days.length ? 'Select a day to review its flagged transfers.' : 'No transfers were flagged in this dataset.'}</p></div>
        {days.length > 0 && <label className="graph-metric">Rank by<select value={metric} onChange={(event) => setMetric(event.target.value)}>
          <option value="incidentBytes">Data sent</option><option value="incidentTransfers">Transfer count</option>
        </select></label>}
      </div>
      <Rows rows={ranked.map((day) => ({ label: dayLabel(day.date), value: day[metric], filter: { date: day.date } }))}
        format={metric === 'incidentBytes' ? bytes : number.format} onOpen={onOpen} />
    </section>
    <section className="panel" aria-labelledby="destinations-title">
      <div className="panel-heading"><div><h2 id="destinations-title">Where the data went</h2>
        <p>Flagged data volume by external destination.</p></div></div>
      {overview.destinations.length ? <Rows rows={overview.destinations.slice(0, 6)
        .map(({host, bytes: value}) => ({ label: host, value, filter: { search: host } }))}
        format={bytes} onOpen={onOpen} /> : <p className="placeholder">No flagged destinations.</p>}
    </section>
  </div>;
}

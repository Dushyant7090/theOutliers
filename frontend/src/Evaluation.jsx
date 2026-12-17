import { useEffect, useState } from 'react';

const names = {
  insider_data_leakage: 'Insider data leakage',
  account_compromise: 'Account compromise',
  unauthorized_external_email: 'Unauthorized external email',
  large_confidential_transfer: 'Large confidential transfer',
  repeated_suspicious_transfers: 'Repeated suspicious transfers',
};
const percentage = (value) => value == null ? '—' : new Intl.NumberFormat('en', {
  style: 'percent', maximumFractionDigits: 1,
}).format(value);

export default function Evaluation({ run, fetchData }) {
  const [report, setReport] = useState(null);
  const [error, setError] = useState('');
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!open) return;
    const abort = new AbortController();
    setReport(null);
    setError('');
    fetchData('/api/evaluation?dataset=' + encodeURIComponent(run.dataset), abort.signal)
      .then(setReport).catch((failure) => { if (!abort.signal.aborted) setError(failure.message); });
    return () => abort.abort();
  }, [run, open, fetchData]);

  return <details className="panel evaluation" id="evaluation" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary><span>Detection evaluation</span><small>Compare detected incidents with the simulator’s reference labels.</small></summary>
    {error && <p role="alert" className="placeholder">{error}</p>}
    {!error && !report && <p role="status" className="placeholder">Loading evaluation…</p>}
    {!error && report && !report.available && <p className="placeholder">No evaluation labels are available for this dataset.</p>}
    {!error && report?.available && <>
      <dl className="evaluation-metrics">
        {[
          ['True positives', report.tp], ['False positives', report.fp], ['False negatives', report.fn],
          ['Precision', percentage(report.precision)], ['Recall', percentage(report.recall)], ['F1 score', percentage(report.f1)],
        ].map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}
      </dl>
      <div className="evaluation-grid">
        <table><caption>Detection rate by simulated scenario</caption>
          <thead><tr><th scope="col">Scenario</th><th scope="col">Matched</th><th scope="col">Rate</th></tr></thead>
          <tbody>{Object.entries(report.scenarios).map(([scenario, count]) => <tr key={scenario}>
            <th scope="row">{names[scenario] ?? scenario}</th><td>{count.matched} / {count.total}</td>
            <td>{percentage(count.matched / count.total)}</td>
          </tr>)}</tbody>
        </table>
        <table><caption>Confusion matrix · outbound transfers</caption>
          <thead><tr><th scope="col">Actual</th><th scope="col">Flagged</th><th scope="col">Unflagged</th></tr></thead>
          <tbody>
            <tr><th scope="row">Incident-linked</th><td>{report.matrix.tp}</td><td>{report.matrix.fn}</td></tr>
            <tr><th scope="row">Unlabeled</th><td>{report.matrix.fp}</td><td>{report.matrix.tn}</td></tr>
          </tbody>
        </table>
      </div>
    </>}
  </details>;
}

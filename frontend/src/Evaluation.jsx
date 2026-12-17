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
  useEffect(() => {
    const abort = new AbortController();
    setReport(null);
    setError('');
    fetchData('/api/evaluation?dataset=' + encodeURIComponent(run.dataset), abort.signal)
      .then(setReport).catch((failure) => { if (!abort.signal.aborted) setError(failure.message); });
    return () => abort.abort();
  }, [run, fetchData]);

  return <section className="panel evaluation" id="evaluation">
    <div className="panel-heading"><div><h2>Incident-level results</h2><p>Synthetic dataset validation. Performance on real activity may differ.</p></div></div>
    {error && <p role="alert" className="placeholder">{error}</p>}
    {!error && !report && <p role="status" className="placeholder">Loading evaluation…</p>}
    {!error && report && !report.available && <p className="placeholder">No evaluation labels are available for this dataset.</p>}
    {!error && report?.available && <>
      <dl className="evaluation-metrics">
        {[
          ['True positives', report.tp, 'Reference incidents matched to a detection.'],
          ['False positives', report.fp, 'Detections with no matching reference incident.'],
          ['False negatives', report.fn, 'Reference incidents that were missed.'],
          ['Precision', percentage(report.precision), 'Share of detections that matched a reference incident.', report.precision === 1],
          ['Recall', percentage(report.recall), 'Share of reference incidents that were detected.'],
          ['F1 score', percentage(report.f1), 'Harmonic mean of precision and recall.'],
        ].map(([name, value, help, verified]) => <div key={name}><dt><abbr tabIndex={0} title={help}>{name}</abbr></dt><dd>{value}{verified && <span className="verified-pill">Verified</span>}</dd></div>)}
      </dl>
      <div className="evaluation-grid">
        <table><caption>Detection rate by simulated scenario</caption>
          <thead><tr><th scope="col">Scenario</th><th scope="col">Matched</th><th scope="col">Rate</th></tr></thead>
          <tbody>{Object.entries(report.scenarios).map(([scenario, count]) => <tr key={scenario}>
            <th scope="row">{names[scenario] ?? scenario}</th><td>{count.matched} / {count.total}</td>
            <td className="rate-good">{percentage(count.matched / count.total)}</td>
          </tr>)}</tbody>
        </table>
        <table><caption>Transfer-level confusion matrix</caption>
          <thead><tr><th scope="col">Actual</th><th scope="col">Flagged</th><th scope="col">Unflagged</th></tr></thead>
          <tbody>
            <tr><th scope="row">Incident-linked</th><td>{report.matrix.tp}</td><td>{report.matrix.fn}</td></tr>
            <tr><th scope="row">Unlabeled</th><td>{report.matrix.fp}</td><td>{report.matrix.tn}</td></tr>
          </tbody>
        </table>
      </div>
    </>}
  </section>;
}

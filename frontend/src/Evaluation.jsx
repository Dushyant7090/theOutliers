import { useEffect, useState } from 'react';
import { threatLabels } from './EmailSecurity';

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

function MetricsGrid({ metrics }) {
  return <dl className="evaluation-metrics">
    {[
      ['True positives', metrics.tp, 'Actual threat instances correctly flagged.'],
      ['False positives', metrics.fp, 'Legitimate items flagged erroneously.'],
      ['True negatives', metrics.tn ?? '—', 'Legitimate items correctly cleared.'],
      ['False negatives', metrics.fn, 'Actual threat instances missed.'],
      ['Precision', percentage(metrics.precision), 'Share of flagged items that are true threats.'],
      ['Recall', percentage(metrics.recall), 'Share of actual threats detected.'],
      ['F1 score', percentage(metrics.f1), 'Harmonic mean of precision and recall.'],
    ].map(([name, value, help]) => <div key={name}><dt><abbr tabIndex={0} title={help}>{name}</abbr></dt><dd>{value}</dd></div>)}
  </dl>;
}

export default function Evaluation({ run, fetchData }) {
  const [report, setReport] = useState(null);
  const [emailReport, setEmailReport] = useState(null);
  const [error, setError] = useState('');
  const [emailError, setEmailError] = useState('');

  useEffect(() => {
    const abort = new AbortController();
    setReport(null);
    setEmailReport(null);
    setError('');
    setEmailError('');
    fetchData('/api/evaluation?dataset=' + encodeURIComponent(run.dataset), abort.signal)
      .then(setReport).catch((failure) => { if (!abort.signal.aborted) setError(failure.message); });
    fetchData('/api/emails/evaluation?dataset=' + encodeURIComponent(run.dataset), abort.signal)
      .then(setEmailReport).catch((failure) => { if (!abort.signal.aborted) setEmailError(failure.message); });
    return () => abort.abort();
  }, [run, fetchData]);

  return <div className="evaluation-stack">
    <section className="panel evaluation" id="evaluation-cp1">
      <div className="panel-heading"><div><h2>Checkpoint 1 — Data Leak Detection</h2><p>Synthetic dataset validation. Performance on real activity may differ.</p></div></div>
      {error && <p role="alert" className="placeholder">{error}</p>}
      {!error && !report && <p role="status" className="placeholder">Loading data leak evaluation…</p>}
      {!error && report && !report.available && <p className="placeholder">No data leak evaluation labels are available for this dataset.</p>}
      {!error && report?.available && <>
        <MetricsGrid metrics={report} />
        <div className="evaluation-grid">
          <table><caption>Detection rate by simulated scenario</caption>
            <thead><tr><th scope="col">Scenario</th><th scope="col">Matched</th><th scope="col">Rate</th></tr></thead>
            <tbody>{Object.entries(report.scenarios).map(([scenario, count]) => <tr key={scenario}>
              <th scope="row">{names[scenario] ?? scenario}</th><td>{count.matched} / {count.total}</td>
              <td>{percentage(count.matched / count.total)}</td>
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
    </section>

    <section className="panel evaluation" id="evaluation-cp2">
      <div className="panel-heading">
        <div>
          <h2>Checkpoint 2 — Email Security</h2>
          <p>{emailReport?.note || 'Independent evaluation against held-out synthetic email labels (NLP vs Combined Engine).'}</p>
        </div>
      </div>
      {emailError && <p role="alert" className="placeholder">{emailError}</p>}
      {!emailError && !emailReport && <p role="status" className="placeholder">Loading email security evaluation…</p>}
      {!emailError && emailReport && !emailReport.available && <p className="placeholder">No email evaluation labels are available for this dataset.</p>}
      {!emailError && emailReport?.available && <>
        <p className="run-status">
          Evaluated <strong>{emailReport.total_emails}</strong> emails ({emailReport.phishing_emails} phishing / {emailReport.legitimate_emails} legitimate including hard negatives).
        </p>

        <h3 className="eval-subtitle">Combined Detection Engine (Identity + Rules + NLP)</h3>
        <MetricsGrid metrics={emailReport.combined} />

        <h3 className="eval-subtitle">NLP Classifier Alone (TF-IDF + Logistic Regression, threshold {emailReport.nlp_threshold})</h3>
        <MetricsGrid metrics={emailReport.nlp_only} />

        <div className="evaluation-grid">
          <table><caption>Detection rate by threat category</caption>
            <thead><tr><th scope="col">Threat category</th><th scope="col">Combined</th><th scope="col">NLP only</th></tr></thead>
            <tbody>{Object.entries(emailReport.scenarios).map(([scenario, counts]) => <tr key={scenario}>
              <th scope="row">{threatLabels[scenario] ?? scenario}</th>
              <td>{counts.combined_detected} / {counts.total} ({percentage(counts.combined_rate)})</td>
              <td>{counts.nlp_detected} / {counts.total} ({percentage(counts.nlp_rate)})</td>
            </tr>)}</tbody>
          </table>
          <table><caption>Email-level confusion matrix (Combined Engine)</caption>
            <thead><tr><th scope="col">Actual</th><th scope="col">Flagged</th><th scope="col">Cleared</th></tr></thead>
            <tbody>
              <tr><th scope="row">Phishing / Impersonation</th><td>{emailReport.combined.matrix.tp}</td><td>{emailReport.combined.matrix.fn}</td></tr>
              <tr><th scope="row">Legitimate (incl. edge cases)</th><td>{emailReport.combined.matrix.fp}</td><td>{emailReport.combined.matrix.tn}</td></tr>
            </tbody>
          </table>
        </div>
      </>}
    </section>
  </div>;
}

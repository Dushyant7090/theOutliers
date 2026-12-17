import { useState } from 'react';
import { Download, Send, ShieldAlert, X } from 'lucide-react';
import { portalFetch, triggerDownload } from '../api';

export function ClassificationBadge({ level }) {
  const styles = {
    PUBLIC: 'bg-slate-100 text-slate-700 border-slate-200',
    INTERNAL: 'bg-slate-100 text-slate-700 border-slate-200',
    CONFIDENTIAL: 'bg-amber-50 text-amber-800 border-amber-200',
    RESTRICTED: 'bg-rose-50 text-rose-800 border-rose-200',
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-md border text-[10px] font-semibold tracking-wide ${styles[level] || styles.INTERNAL}`}>
      {level}
    </span>
  );
}

export function DocumentDrawer({ document, token, onClose, onOpenShare, onDownloaded }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  if (!document) return null;

  async function download() {
    setBusy(true);
    setError('');
    try {
      await triggerDownload(`/api/documents/${document.id}/download`, document.filename, token);
      onDownloaded?.(document);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-slate-900/35 backdrop-blur-[1px]">
      <div className="w-full max-w-2xl bg-white h-full shadow-2xl border-l border-slate-200 flex flex-col">
        <div className="px-6 py-4 border-b border-slate-200 flex items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2 mb-1">
              <ClassificationBadge level={document.classification} />
              <span className="text-xs font-mono text-slate-500 truncate">{document.resource}</span>
            </div>
            <h2 className="text-base font-semibold text-slate-900">{document.title}</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Owner: {document.owner} · Department: {document.department} · {(document.bytes_transferred / 1024).toFixed(1)} KiB
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close document preview"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs text-slate-700">
            <span className="font-semibold text-slate-900">Summary: </span>
            {document.summary}
          </div>
          <div>
            <p className="text-xs font-medium text-slate-500 mb-2">Document Contents (Preview)</p>
            <pre className="rounded-xl border border-slate-200 bg-slate-950 text-slate-100 p-4 text-xs font-mono overflow-x-auto leading-relaxed whitespace-pre-wrap">
              {document.content}
            </pre>
          </div>
          {error && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
              {error}
            </div>
          )}
        </div>

        <div className="px-6 py-4 border-t border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-3">
          <span className="text-[11px] font-mono text-slate-500">File ID: {document.file_id}</span>
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => onOpenShare(document)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100"
            >
              <Send className="h-3.5 w-3.5" />
              Share Externally
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={download}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              {busy ? 'Downloading…' : 'Download File'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ShareExternalModal({ document, token, onClose, onCompleted }) {
  const [destination, setDestination] = useState('');
  const [justification, setJustification] = useState('');
  const [approvalRef, setApprovalRef] = useState('');
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState(null);

  if (!document) return null;

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      const res = await portalFetch(`/api/documents/${document.id}/share`, {
        method: 'POST',
        token,
        body: { destination, justification, approval_ref: approvalRef },
      });
      setFeedback({ type: 'ok', message: res.message });
      onCompleted?.();
    } catch (err) {
      setFeedback({ type: 'error', message: err.message });
      onCompleted?.();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4">
      <div className="w-full max-w-md rounded-2xl bg-white border border-slate-200 shadow-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">Share Externally</h3>
            <p className="text-xs text-slate-500 mt-0.5">{document.filename} · {document.classification}</p>
          </div>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-slate-700">
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={submit} className="p-5 space-y-3.5">
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Recipient Email / External Domain</label>
            <input
              type="email"
              required
              value={destination}
              onChange={(e) => setDestination(e.target.value)}
              placeholder="partner@external-vendor.example"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Business Justification</label>
            <input
              type="text"
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              placeholder="Optional reason for external transfer"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">
              Approval Reference <span className="text-slate-400 font-normal">(leave blank to simulate unapproved transfer)</span>
            </label>
            <input
              type="text"
              value={approvalRef}
              onChange={(e) => setApprovalRef(e.target.value)}
              placeholder="e.g. APR-2026-904"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
            />
          </div>

          {feedback && (
            <div className={`rounded-lg border px-3 py-2 text-xs flex items-start gap-2 ${
              feedback.type === 'error'
                ? 'border-rose-200 bg-rose-50 text-rose-700'
                : 'border-emerald-200 bg-emerald-50 text-emerald-700'
            }`}>
              {feedback.type === 'error' && <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />}
              <span>{feedback.message}</span>
            </div>
          )}

          <div className="pt-2 flex justify-end gap-2">
            <button type="button" onClick={onClose} className="rounded-lg border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50">
              Close
            </button>
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {busy ? 'Sending…' : 'Attempt External Share'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

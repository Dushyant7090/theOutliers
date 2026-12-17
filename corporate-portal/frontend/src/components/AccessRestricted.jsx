import { useState } from 'react';
import { ShieldAlert, Lock, KeyRound } from 'lucide-react';
import { portalFetch } from '../api';
import { ClassificationBadge } from './DocumentDrawer';

export default function AccessRestricted({ restricted, token, onEventRecorded }) {
  const [statusMessage, setStatusMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const mod = restricted.module || {};

  async function attemptDirectAccess() {
    setBusy(true);
    setStatusMessage('');
    try {
      await portalFetch('/api/security/attempt-bypass', {
        method: 'POST',
        token,
        body: { moduleId: mod.id },
      });
    } catch (err) {
      setStatusMessage(err.message);
      onEventRecorded?.();
    } finally {
      setBusy(false);
    }
  }

  async function attemptElevation() {
    setBusy(true);
    setStatusMessage('');
    try {
      await portalFetch('/api/security/escalate', {
        method: 'POST',
        token,
        body: { targetRole: mod.adminOnly ? 'Administrator' : `${mod.department} Lead`, reason: `Requested override for ${mod.title}` },
      });
    } catch (err) {
      setStatusMessage(err.message);
      onEventRecorded?.();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-2xl mx-auto mt-8 rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
      <div className="flex items-start gap-4">
        <div className="h-11 w-11 rounded-xl bg-rose-50 border border-rose-200 text-rose-600 flex items-center justify-center shrink-0">
          <Lock className="h-5 w-5" />
        </div>
        <div className="space-y-2 flex-1">
          <div className="flex items-center gap-2.5 flex-wrap">
            <span className="text-xs font-mono font-semibold text-rose-600 bg-rose-50 border border-rose-200 px-2 py-0.5 rounded">
              403 ACCESS RESTRICTED
            </span>
            {mod.classification && <ClassificationBadge level={mod.classification} />}
          </div>
          <h2 className="text-lg font-semibold text-slate-900">
            {mod.title || 'Restricted Workspace'} is restricted
          </h2>
          <p className="text-sm text-slate-600 leading-relaxed">
            {restricted.error || 'Your current employee role and department clearance do not permit access to this repository.'}
          </p>
        </div>
      </div>

      <div className="mt-6 rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs text-slate-600 flex flex-wrap gap-3 items-center justify-between">
        <span>
          This cross-department or elevated-role request has been logged by Northstar Security Telemetry.
        </span>
        <div className="flex flex-wrap gap-2.5">
          <button
            type="button"
            disabled={busy}
            onClick={attemptDirectAccess}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50"
          >
            <ShieldAlert className="h-3.5 w-3.5 text-amber-600" />
            Attempt Direct Access
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={attemptElevation}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <KeyRound className="h-3.5 w-3.5" />
            Request Elevated Role
          </button>
        </div>
      </div>

      {statusMessage && (
        <div role="alert" className="mt-4 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-800 font-medium">
          {statusMessage}
        </div>
      )}
    </div>
  );
}

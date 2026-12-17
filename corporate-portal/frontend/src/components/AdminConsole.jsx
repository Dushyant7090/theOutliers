import { useEffect, useState } from 'react';
import { Activity, Download, Shield, ToggleLeft, ToggleRight } from 'lucide-react';
import { portalFetch, triggerDownload } from '../api';

export default function AdminConsole({ token }) {
  const [users, setUsers] = useState([]);
  const [events, setEvents] = useState([]);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [error, setError] = useState('');

  async function refresh() {
    try {
      const [uRes, tRes] = await Promise.all([
        portalFetch('/api/admin/users', { token }),
        portalFetch('/api/telemetry/events?limit=60', { token }),
      ]);
      setUsers(uRes.users || []);
      setEvents(tRes.events || []);
    } catch (err) {
      setError(err.message);
    }
  }

  useEffect(() => {
    refresh();
  }, [token]);

  async function toggleAdmin(user) {
    try {
      await portalFetch(`/api/admin/users/${user.employee_id}`, {
        method: 'PATCH',
        token,
        body: { is_admin: !user.is_admin },
      });
      refresh();
    } catch (err) {
      setError(err.message);
    }
  }

  async function updateClearance(user, level) {
    try {
      await portalFetch(`/api/admin/users/${user.employee_id}`, {
        method: 'PATCH',
        token,
        body: { clearance_level: level },
      });
      refresh();
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-700">
          {error}
        </div>
      )}

      <section className="rounded-2xl border border-slate-200 bg-white shadow-sm overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Shield className="h-4 w-4 text-slate-600" />
              IAM Directory &amp; Clearance Controls
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">Manage employee administrator roles and repository clearance levels.</p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
              <tr>
                <th className="px-5 py-3 font-medium">Employee</th>
                <th className="px-5 py-3 font-medium">Department &amp; Role</th>
                <th className="px-5 py-3 font-medium">Repositories</th>
                <th className="px-5 py-3 font-medium">Clearance</th>
                <th className="px-5 py-3 font-medium text-right">Admin Privilege</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {users.map((u) => (
                <tr key={u.employee_id} className="hover:bg-slate-50/70">
                  <td className="px-5 py-3">
                    <div className="font-semibold text-slate-900">{u.display_name}</div>
                    <div className="font-mono text-[11px] text-slate-500">{u.employee_id} · {u.email}</div>
                  </td>
                  <td className="px-5 py-3 text-slate-700">{u.department} · {u.role}</td>
                  <td className="px-5 py-3 font-mono text-[11px] text-slate-500">{u.authorized_repositories.join(', ')}</td>
                  <td className="px-5 py-3">
                    <select
                      value={u.clearance_level}
                      onChange={(e) => updateClearance(u, e.target.value)}
                      className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs"
                    >
                      <option value="public">public</option>
                      <option value="internal">internal</option>
                      <option value="confidential">confidential</option>
                    </select>
                  </td>
                  <td className="px-5 py-3 text-right">
                    <button
                      type="button"
                      onClick={() => toggleAdmin(u)}
                      className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium border ${
                        u.is_admin
                          ? 'bg-indigo-50 border-indigo-200 text-indigo-700'
                          : 'bg-white border-slate-300 text-slate-600'
                      }`}
                    >
                      {u.is_admin ? <ToggleRight className="h-4 w-4" /> : <ToggleLeft className="h-4 w-4" />}
                      {u.is_admin ? 'Admin' : 'Standard'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white shadow-sm overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Activity className="h-4 w-4 text-slate-600" />
              Real-Time Corporate Portal Telemetry Feed
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">Live structured audit stream written to telemetry.jsonl in FTO-compatible format.</p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={refresh}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              Refresh Feed
            </button>
            <button
              type="button"
              onClick={() => triggerDownload('/api/telemetry/export', 'corporate-portal-telemetry.csv', token)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" />
              Export FTO CSV
            </button>
          </div>
        </div>
        <div className="overflow-x-auto max-h-96">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-200 sticky top-0">
              <tr>
                <th className="px-4 py-2.5 font-medium">Timestamp (IST)</th>
                <th className="px-4 py-2.5 font-medium">Employee</th>
                <th className="px-4 py-2.5 font-medium">Event Type</th>
                <th className="px-4 py-2.5 font-medium">Resource</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Context</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {events.map((ev) => (
                <tr
                  key={ev.event_id}
                  onClick={() => setSelectedEvent(ev)}
                  className="hover:bg-slate-50 cursor-pointer"
                >
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500 whitespace-nowrap">{ev.timestamp}</td>
                  <td className="px-4 py-2.5">
                    <span className="font-medium text-slate-900">{ev.employee_id}</span>{' '}
                    <span className="text-slate-500">{ev.employee_name}</span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-800">{ev.event_type}</td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600">{ev.resource}</td>
                  <td className="px-4 py-2.5">
                    <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                      ev.status === 'blocked'
                        ? 'bg-rose-50 text-rose-700 border border-rose-200'
                        : ev.status === 'failed'
                        ? 'bg-amber-50 text-amber-800 border border-amber-200'
                        : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                    }`}>
                      {ev.status}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 text-[11px] text-slate-500">
                    {ev.device_managed ? 'Managed' : 'Unmanaged'} · {ev.ip_address}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {selectedEvent && (
          <div className="p-4 border-t border-slate-200 bg-slate-950 text-slate-100">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs font-mono text-slate-400">Event JSON Payload · {selectedEvent.event_id}</span>
              <button type="button" onClick={() => setSelectedEvent(null)} className="text-xs text-slate-400 hover:text-white">
                Close
              </button>
            </div>
            <pre className="text-[11px] font-mono overflow-x-auto">{JSON.stringify(selectedEvent, null, 2)}</pre>
          </div>
        )}
      </section>
    </div>
  );
}

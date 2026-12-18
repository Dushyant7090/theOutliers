import { AccessControl } from './Vault';
import { useEffect, useState } from 'react';
import { Shield, ToggleLeft, ToggleRight } from 'lucide-react';
import { portalFetch } from '../api';

export default function AdminConsole({ token }) {
  const [users, setUsers] = useState([]);
  const [error, setError] = useState('');

  async function refresh() {
    try {
      const uRes = await portalFetch('/api/admin/users', { token });
      setUsers(uRes.users || []);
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
      <AccessControl token={token} users={users} />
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

    </div>
  );
}

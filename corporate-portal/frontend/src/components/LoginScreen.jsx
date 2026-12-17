import { useEffect, useState } from 'react';
import { ChevronDown, ChevronUp, Globe, Laptop, Lock, ShieldCheck, Clock, UserCheck } from 'lucide-react';
import { portalFetch } from '../api';

export default function LoginScreen({ onSuccess }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [context, setContext] = useState({
    device: 'managed',
    network: 'office',
    timeContext: 'business',
  });
  const [showDemo, setShowDemo] = useState(false);
  const [showContext, setShowContext] = useState(false);
  const [accounts, setAccounts] = useState([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    portalFetch('/api/auth/demo-accounts')
      .then((res) => setAccounts(res.accounts || []))
      .catch(() => {});
  }, []);

  async function submit(event) {
    event.preventDefault();
    setError('');
    setLoading(true);
    try {
      const result = await portalFetch('/api/auth/login', {
        method: 'POST',
        body: { email, password, context },
      });
      onSuccess(result);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  function fillAccount(acc) {
    setEmail(acc.email);
    setPassword(acc.password);
    setError('');
  }

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col justify-center py-12 px-4 sm:px-6 lg:px-8">
      <div className="sm:mx-auto sm:w-full sm:max-w-md">
        <div className="flex items-center justify-center gap-3">
          <div className="h-10 w-10 rounded-xl bg-slate-900 text-white flex items-center justify-center shadow-sm">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900">Northstar Enterprise</h1>
            <p className="text-xs text-slate-500">Corporate Single Sign-On · fto.example</p>
          </div>
        </div>
      </div>

      <div className="mt-7 sm:mx-auto sm:w-full sm:max-w-md">
        <div className="bg-white py-8 px-6 shadow-sm border border-slate-200 rounded-2xl sm:px-8">
          <div className="mb-6">
            <h2 className="text-base font-semibold text-slate-900">Sign in to workspace</h2>
            <p className="text-xs text-slate-500 mt-1">
              Use your corporate employee directory credentials (`@fto.example`).
            </p>
          </div>

          <form className="space-y-4" onSubmit={submit}>
            <div>
              <label htmlFor="portal-email" className="block text-xs font-medium text-slate-700 mb-1.5">
                Employee Email
              </label>
              <input
                id="portal-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="employee0010@fto.example"
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900/15 focus:border-slate-900"
              />
            </div>

            <div>
              <label htmlFor="portal-password" className="block text-xs font-medium text-slate-700 mb-1.5">
                Password
              </label>
              <input
                id="portal-password"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter corporate password"
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900/15 focus:border-slate-900"
              />
            </div>

            {error && (
              <div role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50 transition"
            >
              <Lock className="h-4 w-4" />
              {loading ? 'Authenticating…' : 'Sign in with Corporate SSO'}
            </button>
          </form>

          {/* Subtle, tucked-away Session Context & Demo Account Drawers */}
          <div className="mt-6 pt-5 border-t border-slate-100 space-y-2.5">
            <button
              type="button"
              onClick={() => setShowContext((v) => !v)}
              className="w-full flex items-center justify-between text-xs font-medium text-slate-500 hover:text-slate-800 transition"
            >
              <span className="inline-flex items-center gap-1.5">
                <Laptop className="h-3.5 w-3.5" />
                Session Context
                <span className="text-[11px] font-normal text-slate-400">
                  ({context.device === 'managed' ? 'Managed' : 'Unmanaged'} · {context.network === 'office' ? 'Bengaluru' : 'External IP'})
                </span>
              </span>
              {showContext ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            </button>

            {showContext && (
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 space-y-2.5 text-xs">
                <div>
                  <span className="block font-medium text-slate-600 mb-1 flex items-center gap-1">
                    <Laptop className="h-3 w-3" /> Device Posture
                  </span>
                  <select
                    aria-label="Device posture"
                    value={context.device}
                    onChange={(e) => setContext({ ...context, device: e.target.value })}
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                  >
                    <option value="managed">Managed Corporate Device</option>
                    <option value="unmanaged">Unmanaged Personal Device</option>
                  </select>
                </div>
                <div>
                  <span className="block font-medium text-slate-600 mb-1 flex items-center gap-1">
                    <Globe className="h-3 w-3" /> Network / IP Origin
                  </span>
                  <select
                    aria-label="Network IP origin"
                    value={context.network}
                    onChange={(e) => setContext({ ...context, network: e.target.value })}
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                  >
                    <option value="office">Corporate Office (Bengaluru · 10.24.8.14)</option>
                    <option value="external">Simulated External Network (198.51.100.47)</option>
                  </select>
                </div>
                <div>
                  <span className="block font-medium text-slate-600 mb-1 flex items-center gap-1">
                    <Clock className="h-3 w-3" /> Time Context
                  </span>
                  <select
                    aria-label="Time context"
                    value={context.timeContext}
                    onChange={(e) => setContext({ ...context, timeContext: e.target.value })}
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                  >
                    <option value="business">Business Hours (IST)</option>
                    <option value="off_hours">Off-Hours (02:15 AM IST)</option>
                  </select>
                </div>
              </div>
            )}

            <button
              type="button"
              onClick={() => setShowDemo((v) => !v)}
              className="w-full flex items-center justify-between text-xs font-medium text-slate-500 hover:text-slate-800 transition"
            >
              <span className="inline-flex items-center gap-1.5">
                <UserCheck className="h-3.5 w-3.5" />
                Demo Accounts ({accounts.length})
              </span>
              {showDemo ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            </button>

            {showDemo && (
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-2 max-h-56 overflow-y-auto space-y-1.5">
                {accounts.map((acc) => (
                  <button
                    key={acc.employee_id}
                    type="button"
                    onClick={() => fillAccount(acc)}
                    className="w-full text-left rounded-lg border border-slate-200/80 bg-white px-2.5 py-2 hover:border-slate-400 transition flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <p className="text-xs font-semibold text-slate-800 truncate">
                        {acc.display_name} · <span className="font-normal text-slate-500">{acc.role}</span>
                      </p>
                      <p className="text-[11px] font-mono text-slate-500 truncate">{acc.email}</p>
                    </div>
                    <span className={`shrink-0 text-[10px] font-semibold px-2 py-0.5 rounded-full ${
                      acc.is_admin ? 'bg-indigo-50 text-indigo-700 border border-indigo-200' : 'bg-slate-100 text-slate-600'
                    }`}>
                      {acc.is_admin ? 'ADMIN' : acc.department}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

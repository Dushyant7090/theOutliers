import { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { portalFetch } from '../api';

export default function LoginScreen({ onSuccess }) {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    const body = Object.fromEntries(new FormData(event.currentTarget));
    setError('');
    setBusy(true);
    try {
      onSuccess(await portalFetch('/api/auth/login', { method: 'POST', body }));
    } catch (failure) {
      setError(failure.message);
    } finally {
      setBusy(false);
    }
  }

  return <main className="min-h-screen grid place-items-center bg-slate-50 p-6">
    <section className="w-full max-w-sm rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
      <ShieldCheck className="mb-4 text-slate-900" size={24} />
      <h1 className="text-xl font-semibold text-slate-900">Northstar Enterprise</h1>
      <form className="mt-6 space-y-4" onSubmit={submit}>
        <label className="block text-sm">Employee email
          <input className="mt-1 block w-full rounded-lg border border-slate-300 p-2" type="email"
            name="email" autoComplete="username" required />
        </label>
        <label className="block text-sm">Password
          <input className="mt-1 block w-full rounded-lg border border-slate-300 p-2" type="password"
            name="password" autoComplete="current-password" required />
        </label>
        {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
        <button className="w-full rounded-lg bg-slate-900 p-2 text-sm font-medium text-white" disabled={busy}>
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </section>
  </main>;
}

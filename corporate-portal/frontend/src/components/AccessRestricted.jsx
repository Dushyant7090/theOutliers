import { ShieldOff } from 'lucide-react';

export default function AccessRestricted({ onReturn }) {
  return <section className="rounded-2xl border border-slate-200 bg-white p-8">
    <ShieldOff size={24} className="mb-4 text-slate-500" />
    <h2 className="text-lg font-semibold">403 Access Denied</h2>
    <p className="mt-2 text-sm text-slate-600">Your account does not have permission to open this resource.</p>
    <button type="button" onClick={onReturn}
      className="mt-5 rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium">Return to workspace</button>
  </section>;
}

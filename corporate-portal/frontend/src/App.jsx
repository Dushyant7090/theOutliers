import { Vault } from './components/Vault';
import BranchComms from './components/BranchComms';
import './workspace.css';
import { useEffect, useRef, useState } from 'react';
import {
  ArrowUpRight, Briefcase, Building2, Cpu, Download, Eye, FileSpreadsheet,
  FolderArchive, Landmark, LayoutDashboard, LogOut, Send, Shield, ShieldCheck, Users,
} from 'lucide-react';
import { portalFetch, triggerDownload } from './api';
import LoginScreen from './components/LoginScreen';
import { ClassificationBadge, DocumentDrawer, ShareExternalModal } from './components/DocumentDrawer';
import AccessRestricted from './components/AccessRestricted';
import AdminConsole from './components/AdminConsole';

const NAV_ITEMS = [
  { id: 'overview', label: 'Executive Overview', icon: LayoutDashboard, badge: null },
  { id: 'branches', label: 'Branch Comms', icon: Send },
  { id: 'vault', label: 'Corporate Vault', icon: FolderArchive },
  { id: 'sales', label: 'Sales & Revenue', icon: Briefcase, badge: 'CONFIDENTIAL' },
  { id: 'finance', label: 'Finance Vault', icon: Landmark, badge: 'RESTRICTED' },
  { id: 'hr', label: 'HR & People', icon: Users, badge: 'CONFIDENTIAL' },
  { id: 'engineering', label: 'Operations & Engineering', icon: Cpu, badge: 'RESTRICTED' },
  { id: 'admin', label: 'Admin & IAM Console', icon: Shield, badge: 'ADMIN ONLY' },
];

const SESSION_KEY = 'northstar-session';

function readSessionToken() {
  try {
    return sessionStorage.getItem(SESSION_KEY);
  } catch {
    return null;
  }
}

function saveSessionToken(token) {
  try {
    if (token) sessionStorage.setItem(SESSION_KEY, token);
    else sessionStorage.removeItem(SESSION_KEY);
  } catch {
    // Sign-in still works in memory if the browser disables storage.
  }
}

export default function App() {
  const [auth, setAuth] = useState(null);
  const [lockout, setLockout] = useState(null);
  const revokedToken = useRef(null);
  const [restoring, setRestoring] = useState(() => Boolean(readSessionToken()));
  const [restoreError, setRestoreError] = useState('');
  const [restoreAttempt, setRestoreAttempt] = useState(0);
  const [activeModule, setActiveModule] = useState('overview');
  const [overviewData, setOverviewData] = useState(null);
  const [moduleData, setModuleData] = useState(null);
  const [restricted, setRestricted] = useState(null);
  const [loading, setLoading] = useState(false);
  const [previewDoc, setPreviewDoc] = useState(null);
  const [shareDoc, setShareDoc] = useState(null);
  const [toast, setToast] = useState('');
  const [readOnly, setReadOnly] = useState(false);
  const [search, setSearch] = useState('');

  useEffect(() => {
    const token = readSessionToken();
    if (!token) {
      setRestoring(false);
      return;
    }
    const request = new AbortController();
    setRestoring(true);
    setRestoreError('');
    async function restore() {
      try {
        const { user, session } = await portalFetch('/api/auth/session', {
          token, notifyLocked: false, signal: AbortSignal.any([request.signal, AbortSignal.timeout(5000)]),
        });
        if (!request.signal.aborted) setAuth({ token, user, session });
      } catch (error) {
        if (request.signal.aborted) return;
        if (error.status === 423 && error.payload?.error === 'ACCOUNT_LOCKED' && error.payload.locked !== false) {
          revokedToken.current = token;
          setLockout(error.payload);
        } else if (error.status === 401 || (error.status === 423 && error.payload?.locked === false)) {
          saveSessionToken(null);
        } else {
          setRestoreError('Could not verify your session. Try again.');
        }
      } finally {
        if (!request.signal.aborted) setRestoring(false);
      }
    }
    restore();
    return () => request.abort();
  }, [restoreAttempt]);

  function showNotice(msg) {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 4000);
  }

  async function openModule(modId, sessionToken = auth?.token) {
    if (!sessionToken) return;
    setActiveModule(modId);
    setRestricted(null);
    setModuleData(null);
    setLoading(true);
    setSearch('');
    try {
      if (modId === 'branches' || modId === 'vault') return;
      if (modId === 'overview') {
        const res = await portalFetch('/api/overview', { token: sessionToken });
        setOverviewData(res);
      } else {
        const res = await portalFetch(`/api/modules/${modId}`, { token: sessionToken });
        setModuleData(res);
      }
    } catch (err) {
      if (err.status === 403) {
        setRestricted(err.payload);
      } else {
        showNotice(err.message);
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (auth?.token) {
      openModule('overview', auth.token);
    }
  }, [auth?.token]);

  useEffect(() => {
    const channel = typeof BroadcastChannel === 'function' ? new BroadcastChannel('northstar-containment') : null;
    function showLock(detail) {
      if (auth && detail.employee_id !== auth.user.employee_id) return;
      if (auth?.token) revokedToken.current = auth.token;
      setLockout(detail);
      setAuth(null);
      setOverviewData(null);
      setModuleData(null);
      setRestricted(null);
      setPreviewDoc(null);
      setShareDoc(null);
    }
    function onLocked(event) {
      showLock(event.detail);
      channel?.postMessage(event.detail);
    }
    if (channel) channel.onmessage = (event) => {
      if (auth?.user.employee_id === event.data?.employee_id) showLock(event.data);
    };
    window.addEventListener('portal-account-locked', onLocked);
    let inFlight = false;
    const polling = new AbortController();
    async function check() {
      if (!auth?.token || inFlight) return;
      inFlight = true;
      try {
        const status = await portalFetch('/api/auth/session', {
          token: auth.token, signal: AbortSignal.any([polling.signal, AbortSignal.timeout(1400)]),
        });
        if (!polling.signal.aborted) setReadOnly(status.restricted);
      } catch (error) {
        if (!polling.signal.aborted && error.status === 401) {
          saveSessionToken(null);
          setAuth(null);
          setOverviewData(null);
          setModuleData(null);
          setPreviewDoc(null);
          setShareDoc(null);
        }
      } finally {
        inFlight = false;
      }
    }
    const timer = auth?.token ? setInterval(check, 1500) : null;
    check();
    return () => {
      clearInterval(timer);
      polling.abort();
      channel?.close();
      window.removeEventListener('portal-account-locked', onLocked);
    };
  }, [auth]);

  async function handleLogin(loginResult) {
    saveSessionToken(loginResult.token);
    setAuth(loginResult);
  }

  async function handleLogout() {
    saveSessionToken(null);
    if (auth?.token) {
      await portalFetch('/api/auth/logout', { method: 'POST', token: auth.token }).catch(() => {});
    }
    setAuth(null);
    setOverviewData(null);
    setModuleData(null);
    setRestricted(null);
  }

  async function previewDocument(docMeta) {
    try {
      const res = await portalFetch(`/api/documents/${docMeta.id}`, { token: auth.token });
      setPreviewDoc(res.document);
    } catch (err) {
      showNotice(err.message);
    }
  }

  async function downloadDocument(docMeta) {
    try {
      await triggerDownload(`/api/documents/${docMeta.id}/download`, docMeta.filename, auth.token);
      showNotice('Downloaded ' + docMeta.filename);
    } catch (err) {
      showNotice(err.message);
    }
  }

  async function bulkExport(modId) {
    try {
      const res = await portalFetch(`/api/modules/${modId}/bulk-export`, { method: 'POST', token: auth.token });
      const blob = new Blob([res.content], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = res.filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showNotice(`Bulk export completed: ${res.file_count} files (${res.bytes_transferred.toLocaleString()} B).`);
    } catch (err) {
      showNotice(err.message);
    }
  }

  if (lockout) {
    return <main className="min-h-screen grid place-items-center bg-slate-950 p-6 text-white">
      <section className="w-full max-w-lg rounded-2xl border border-slate-700 bg-slate-900 p-8" role="alert">
        <Shield className="mb-4 h-8 w-8 text-rose-300" />
        <h1 className="text-2xl font-semibold">Access Revoked — Session Terminated by Security Operations (FTO)</h1>
        <p className="mt-4 text-sm text-slate-300">All active sessions for this account have been terminated. Contact Security Operations to restore access.</p>
        <dl className="mt-5 space-y-3 text-sm">
          <div><dt className="text-slate-400">Alert ID</dt><dd className="break-all">{lockout.alert_id || 'Unavailable'}</dd></div>
          <div><dt className="text-slate-400">Reason</dt><dd>{lockout.reason || lockout.message}</dd></div>
          <div><dt className="text-slate-400">Terminated</dt><dd>{lockout.terminated_at ? new Date(lockout.terminated_at).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }) + ' IST' : 'Unavailable'}</dd></div>
        </dl>
        <button type="button" className="mt-6 rounded-lg border border-slate-700 px-4 py-2 text-sm"
          onClick={async () => {
            if (revokedToken.current) {
              try {
                const status = await portalFetch('/api/auth/session', { token: revokedToken.current, notifyLocked: false });
              } catch (error) {
                if (error.status !== 401 && error.payload?.locked !== false) return;
              }
            }
            revokedToken.current = null;
            saveSessionToken(null);
            setLockout(null);
          }}>Return to sign-in after access is restored</button>
      </section>
    </main>;
  }
  if (restoring || restoreError) {
    return <main className="min-h-screen grid place-items-center bg-slate-50 p-6">
      <section className="rounded-2xl border border-slate-200 bg-white p-6">
        <p role="status">{restoring ? 'Verifying your session…' : restoreError}</p>
        {restoreError && <button type="button" className="mt-3 rounded-lg border px-3 py-2"
          onClick={() => setRestoreAttempt((attempt) => attempt + 1)}>Try again</button>}
      </section>
    </main>;
  }
  if (!auth) {
    return <LoginScreen onSuccess={handleLogin} />;
  }

  const { user, session } = auth;
  const ctx = session?.context || {};
  const docs = (moduleData?.documents || []).filter((d) =>
    [d.title, d.filename, d.summary, d.owner].join(' ').toLowerCase().includes(search.trim().toLowerCase()),
  );

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Dark Slate Enterprise Sidebar */}
      <aside className="w-64 shrink-0 bg-slate-950 text-slate-200 flex flex-col border-r border-slate-800 sticky top-0 h-screen">
        <div className="px-5 py-5 border-b border-slate-800/80 flex items-center gap-3">
          <div className="h-9 w-9 rounded-xl bg-white text-slate-950 flex items-center justify-center shadow-sm">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold tracking-tight text-white truncate">Northstar</div>
            <div className="text-[11px] text-slate-400 truncate">fto.example workspace</div>
          </div>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto" aria-label="Corporate portal navigation">
          <div className="px-2.5 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Enterprise Modules
          </div>
          {NAV_ITEMS.filter((item) => ['overview','branches','vault'].includes(item.id) || overviewData?.modules.some((mod) => mod.id === item.id)).map(({ id, label, icon: Icon, badge }) => {
            const active = activeModule === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => openModule(id)}
                className={`w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-lg text-xs font-medium transition ${
                  active
                    ? 'bg-slate-800 text-white shadow-sm'
                    : 'text-slate-400 hover:text-white hover:bg-slate-900'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0 truncate">
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="truncate">{label}</span>
                </span>
                {badge && (
                  <span className={`shrink-0 text-[9px] font-semibold px-1.5 py-0.5 rounded ${
                    badge === 'ADMIN ONLY'
                      ? 'bg-indigo-500/20 text-indigo-300'
                      : badge === 'RESTRICTED'
                      ? 'bg-rose-500/20 text-rose-300'
                      : 'bg-amber-500/20 text-amber-300'
                  }`}>
                    {badge === 'ADMIN ONLY' ? 'ADMIN' : badge === 'RESTRICTED' ? 'REST' : 'CONF'}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 bg-slate-900/50 space-y-3">
          <div className="min-w-0">
            <div className="text-xs font-semibold text-white truncate">{user.display_name}</div>
            <div className="text-[11px] text-slate-400 truncate">
              {user.employee_id} · {user.department} · {user.role}
            </div>
            <div className="mt-1.5 inline-flex items-center gap-1.5 text-[10px] font-mono text-slate-400">
              {ctx.ipAddress}
            </div>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white hover:bg-slate-800 transition"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign out
          </button>
        </div>
      </aside>

      {/* Main Enterprise Workspace */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="bg-white border-b border-slate-200 px-8 py-4 flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-lg font-bold tracking-tight text-slate-900">
                {NAV_ITEMS.find((i) => i.id === activeModule)?.label}
              </h1>
              {moduleData?.module?.classification && <ClassificationBadge level={moduleData.module.classification} />}
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              {activeModule === 'overview'
                ? 'Northstar Enterprise internal intranet and protected department vaults'
                : moduleData?.module?.description || 'Authorized departmental resource workspace'}
            </p>
          </div>

          <div className="flex items-center gap-3 text-xs">
            <div className="hidden md:flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-slate-600">
              <span className="font-medium text-slate-800">{ctx.location}</span>
              <span className="text-slate-300">|</span>
              <span className="font-mono text-[11px]">{session.session_id}</span>
            </div>
          </div>
        </header>

        <main className="flex-1 p-8 max-w-7xl w-full mx-auto space-y-6">
          {toast && (
            <div role="status" className="rounded-xl border border-slate-200 bg-white px-4 py-3 text-xs font-medium text-slate-800 shadow-sm">
              {toast}
            </div>
          )}

          {readOnly && <p className="rounded-lg bg-amber-50 p-3 text-sm text-amber-900">Read-only vault mode · Downloads and shares restricted by FTO</p>}
          {loading ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-10 text-center text-sm text-slate-500">
              Loading corporate workspace…
            </div>
          ) : restricted ? (
            <AccessRestricted
              onReturn={() => openModule('overview')}
            />
          ) : activeModule === 'branches' ? (
            <BranchComms auth={auth} />
          ) : activeModule === 'vault' ? (
            <Vault auth={auth} preview={previewDocument} download={downloadDocument} share={setShareDoc} restricted={readOnly} />
          ) : activeModule === 'admin' ? (
            <AdminConsole token={auth.token} />
          ) : activeModule === 'overview' && overviewData ? (
            <div className="space-y-6">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                {overviewData.kpis.map((kpi) => (
                  <div key={kpi.label} className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                    <div className="text-xs font-medium text-slate-500">{kpi.label}</div>
                    <div className="mt-2 text-2xl font-bold tracking-tight text-slate-900">{kpi.value}</div>
                    <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500">
                      <span className="font-medium text-emerald-700">{kpi.delta}</span>
                      <span>{kpi.note}</span>
                    </div>
                  </div>
                ))}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <section className="lg:col-span-2 rounded-2xl border border-slate-200 bg-white p-6 shadow-xs space-y-4">
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                      <Building2 className="h-4 w-4 text-slate-500" />
                      Executive Announcements
                    </h2>
                  </div>
                  <div className="divide-y divide-slate-100">
                    {overviewData.announcements.map((ann) => (
                      <article key={ann.id} className="py-3.5 first:pt-0 last:pb-0">
                        <div className="flex items-center gap-2 mb-1">
                          <span className="text-[10px] font-semibold px-2 py-0.5 rounded bg-slate-100 text-slate-700">
                            {ann.tag}
                          </span>
                          <span className="text-[11px] text-slate-400">{ann.date}</span>
                        </div>
                        <h3 className="text-sm font-semibold text-slate-900">{ann.title}</h3>
                        <p className="text-xs text-slate-600 mt-1 leading-relaxed">{ann.body}</p>
                      </article>
                    ))}
                  </div>
                </section>

                <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs space-y-3">
                  <h2 className="text-sm font-semibold text-slate-900">Department Vaults</h2>
                  <p className="text-xs text-slate-500">Access is governed by your department clearance and IAM role.</p>
                  <div className="space-y-2 pt-1">
                    {overviewData.modules.filter((m) => m.id !== 'overview').map((mod) => (
                      <button
                        key={mod.id}
                        type="button"
                        onClick={() => openModule(mod.id)}
                        className="w-full text-left rounded-xl border border-slate-200 px-3.5 py-2.5 hover:border-slate-400 transition flex items-center justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-slate-900 truncate">{mod.title}</div>
                        </div>
                        <div className="flex items-center gap-2">
                          <ClassificationBadge level={mod.classification} />
                          <ArrowUpRight className="h-3.5 w-3.5 text-slate-400" />
                        </div>
                      </button>
                    ))}
                  </div>
                </section>
              </div>

              <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs">
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900">Recent Authorized Documents</h2>
                    <p className="text-xs text-slate-500 mt-0.5">Quick access to files within your department repositories.</p>
                  </div>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {overviewData.recentDocuments.map((doc) => (
                    <div key={doc.id} className="rounded-xl border border-slate-200 p-4 flex flex-col justify-between gap-3 hover:border-slate-300 transition">
                      <div>
                        <div className="flex items-center justify-between gap-2 mb-2">
                          <ClassificationBadge level={doc.classification} />
                          <span className="text-[11px] text-slate-400">{doc.bytes_transferred.toLocaleString()} B</span>
                        </div>
                        <h3 className="text-xs font-semibold text-slate-900">{doc.title}</h3>
                        <p className="text-[11px] text-slate-500 mt-1 line-clamp-2">{doc.summary}</p>
                      </div>
                      <div className="flex items-center gap-2 pt-2 border-t border-slate-100">
                        <button type="button" onClick={() => previewDocument(doc)} className="text-xs font-medium text-slate-800 hover:underline inline-flex items-center gap-1">
                          <Eye className="h-3.5 w-3.5" /> View
                        </button>
                        <button type="button" disabled={readOnly || doc.view_only} onClick={() => downloadDocument(doc)} className="text-xs font-medium text-slate-600 hover:text-slate-900 inline-flex items-center gap-1 ml-auto">
                          <Download className="h-3.5 w-3.5" /> Download
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            </div>
          ) : moduleData && (
            <div className="space-y-6">
              <div className="rounded-2xl border border-slate-200 bg-white shadow-xs overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-3 flex-1 min-w-[220px]">
                    <input
                      type="search"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder={`Search ${moduleData.module.title} files...`}
                      className="w-full max-w-sm rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
                    />
                  </div>
                  <button
                    type="button"
                    disabled={readOnly} onClick={() => bulkExport(moduleData.module.id)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800"
                  >
                    <FolderArchive className="h-3.5 w-3.5" />
                    Bulk Export Vault
                  </button>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                      <tr>
                        <th className="px-6 py-3 font-medium">Document</th>
                        <th className="px-4 py-3 font-medium">Classification</th>
                        <th className="px-4 py-3 font-medium">Owner</th>
                        <th className="px-4 py-3 font-medium">Size</th>
                        <th className="px-6 py-3 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {docs.map((doc) => (
                        <tr key={doc.id} className="hover:bg-slate-50/70">
                          <td className="px-6 py-3.5">
                            <div className="flex items-start gap-2.5">
                              <FileSpreadsheet className="h-4 w-4 text-slate-400 mt-0.5 shrink-0" />
                              <div>
                                <div className="font-semibold text-slate-900">{doc.title}</div>
                                <div className="text-[11px] font-mono text-slate-500">{doc.resource}</div>
                                <div className="text-[11px] text-slate-500 mt-0.5">{doc.summary}</div>
                              </div>
                            </div>
                          </td>
                          <td className="px-4 py-3.5"><ClassificationBadge level={doc.classification} /></td>
                          <td className="px-4 py-3.5 text-slate-700">{doc.owner}</td>
                          <td className="px-4 py-3.5 font-mono text-slate-600">{doc.bytes_transferred.toLocaleString()} B</td>
                          <td className="px-6 py-3.5 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => previewDocument(doc)}
                                className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                              >
                                <Eye className="h-3 w-3" /> Preview
                              </button>
                              <button
                                type="button"
                                disabled={readOnly || doc.view_only} onClick={() => downloadDocument(doc)}
                                className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                              >
                                <Download className="h-3 w-3" /> Download
                              </button>
                              <button
                                type="button"
                                disabled={readOnly || doc.view_only} onClick={() => setShareDoc(doc)}
                                className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                              >
                                <Send className="h-3 w-3" /> Share
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {moduleData.directory && (
                <div className="rounded-2xl border border-slate-200 bg-white shadow-xs overflow-hidden">
                  <div className="px-6 py-4 border-b border-slate-200">
                    <h2 className="text-sm font-semibold text-slate-900">Internal Employee Directory</h2>
                    <p className="text-xs text-slate-500 mt-0.5">Synchronized corporate identities (`fto.example`).</p>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                        <tr>
                          <th className="px-6 py-2.5 font-medium">Employee ID</th>
                          <th className="px-4 py-2.5 font-medium">Name</th>
                          <th className="px-4 py-2.5 font-medium">Department</th>
                          <th className="px-4 py-2.5 font-medium">Role</th>
                          <th className="px-4 py-2.5 font-medium">Email</th>
                          <th className="px-6 py-2.5 font-medium">Clearance</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {moduleData.directory.map((emp) => (
                          <tr key={emp.employee_id}>
                            <td className="px-6 py-2.5 font-mono text-slate-600">{emp.employee_id}</td>
                            <td className="px-4 py-2.5 font-medium text-slate-900">{emp.display_name}</td>
                            <td className="px-4 py-2.5 text-slate-700">{emp.department}</td>
                            <td className="px-4 py-2.5 text-slate-700">{emp.role}</td>
                            <td className="px-4 py-2.5 font-mono text-slate-500">{emp.email}</td>
                            <td className="px-6 py-2.5 uppercase text-[10px] font-semibold text-slate-600">{emp.clearance_level}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}

        </main>
      </div>

      <DocumentDrawer
        document={previewDoc && { ...previewDoc, view_only: readOnly || previewDoc.view_only }}
        token={auth.token}
        onClose={() => setPreviewDoc(null)}
        onOpenShare={(doc) => { setPreviewDoc(null); setShareDoc(doc); }}
        onDownloaded={(doc) => {
          showNotice(`Downloaded ${doc.filename}.`);
        }}
      />

      <ShareExternalModal
        document={shareDoc}
        token={auth.token}
        onClose={() => setShareDoc(null)}
      />
    </div>
  );
}

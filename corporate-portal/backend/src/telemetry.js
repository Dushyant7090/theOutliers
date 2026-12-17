import { randomUUID } from 'node:crypto';
import { appendFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const MAX_BUFFER = 500;
const recentEvents = [];
const logFile = resolve(process.cwd(), process.env.TELEMETRY_LOG_FILE || './logs/telemetry.jsonl');
const forwardUrl = (process.env.TELEMETRY_FORWARD_URL || 'http://127.0.0.1:5000/api/events/ingest').trim();
export const containmentSecret = process.env.CONTAINMENT_SHARED_SECRET || 'fto-local-containment-key';
const pending = [];
let forwarding = false;

async function forwardEvents() {
  if (forwarding) return;
  forwarding = true;
  let delay = 250;
  try {
    while (pending.length) {
      try {
        const response = await fetch(forwardUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-FTO-Containment-Secret': containmentSecret },
          body: JSON.stringify(pending[0]),
          signal: AbortSignal.timeout(2500),
          redirect: 'error',
        });
        if (!response.ok) {
          if (response.status === 400 || response.status === 413 || response.status === 422) {
            console.error('[telemetry] FTO rejected an event kept in telemetry.jsonl:', pending[0].event_id);
          } else {
            throw new Error('FTO returned ' + response.status);
          }
        }
        pending.shift();
        delay = 250;
      } catch (error) {
        if (delay === 250) console.warn('[telemetry] FTO forwarding will retry:', error.message);
        await new Promise((resume) => setTimeout(resume, delay));
        delay = Math.min(4000, delay * 2);
      }
    }
  } finally {
    forwarding = false;
  }
}

export function formatIstTimestamp(timeContext = 'business') {
  const now = new Date();
  const istMillis = now.getTime() + (5 * 60 + 30) * 60 * 1000;
  const ist = new Date(istMillis);
  const yyyy = ist.getUTCFullYear();
  const mm = String(ist.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(ist.getUTCDate()).padStart(2, '0');
  if (timeContext === 'off_hours') {
    const ss = String(ist.getUTCSeconds()).padStart(2, '0');
    return `${yyyy}-${mm}-${dd}T02:15:${ss}+05:30`;
  }
  const hh = String(ist.getUTCHours()).padStart(2, '0');
  const mi = String(ist.getUTCMinutes()).padStart(2, '0');
  const ss = String(ist.getUTCSeconds()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}T${hh}:${mi}:${ss}+05:30`;
}

export function emitTelemetry({
  user = null,
  session = null,
  event_type,
  action,
  resource,
  resource_department = 'Shared',
  classification = 'INTERNAL',
  status = 'success',
  bytes_transferred = 0,
  external_destination = null,
  metadata = {},
}) {
  const ctx = session?.context || {};
  const deviceManaged = ctx.deviceManaged ?? true;
  const ipAddress = ctx.ipAddress || '10.24.8.14';
  const location = ctx.location || 'Bengaluru Office';
  const timeContext = ctx.timeContext || 'business';

  const event = {
    event_id: randomUUID(),
    timestamp: formatIstTimestamp(timeContext),
    source: 'corporate_portal',
    employee_id: user?.employee_id || metadata.attempted_employee_id || 'UNKNOWN',
    employee_name: user?.display_name || metadata.attempted_name || 'Unauthenticated User',
    email: user?.email || metadata.attempted_email || '',
    department: user?.department || 'Unknown',
    role: user?.role || 'Unknown',
    session_id: session?.session_id || metadata.session_id || 'sess_unauthenticated',
    event_type,
    action,
    resource,
    resource_department,
    classification,
    status,
    device_managed: deviceManaged,
    ip_address: ipAddress,
    location,
    bytes_transferred: Number(bytes_transferred) || 0,
    external_destination: external_destination || null,
    metadata: {
      ...metadata,
      device_id: ctx.deviceId || user?.primary_device_id || null,
      source_zone: ctx.networkMode === 'external' ? 'remote' : 'office',
      time_context: timeContext,
      simulated_context: true,
      recorded_at_utc: new Date().toISOString(),
    },
  };

  recentEvents.unshift(event);
  if (recentEvents.length > MAX_BUFFER) {
    recentEvents.length = MAX_BUFFER;
  }

  try {
    mkdirSync(dirname(logFile), { recursive: true });
    appendFileSync(logFile, JSON.stringify(event) + '\n', 'utf8');
  } catch (err) {
    console.error('[telemetry] failed to write log file:', err.message);
  }

  pending.push(event);
  void forwardEvents();

  return event;
}

export function getRecentTelemetry(limit = 100) {
  return recentEvents.slice(0, limit);
}

export function toFtoCompatibleCsv() {
  const header = 'event_id,timestamp,employee_id,session_id,device_id,event_type,action,resource,classification,status,device_managed,ip_address,bytes_transferred,external_destination';
  const rows = recentEvents.map((e) => [
    e.event_id,
    e.timestamp,
    e.employee_id,
    e.session_id,
    e.metadata?.device_id || '',
    e.event_type,
    e.action,
    `"${String(e.resource).replace(/"/g, '""')}"`,
    e.classification,
    e.status,
    e.device_managed,
    e.ip_address,
    e.bytes_transferred,
    e.external_destination || '',
  ].join(','));
  return [header, ...rows].join('\n');
}

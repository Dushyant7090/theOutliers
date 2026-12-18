import { useEffect, useState } from 'react';

export async function liveRequest(path, body, signal) {
  const response = await fetch('/api/live/' + path, {
    signal, ...(body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {}),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'The live service did not complete the request.');
  return result;
}

export function useLiveData(path) {
  const [result, setResult] = useState({});
  useEffect(() => {
    if (!path) return;
    const abort = new AbortController();
    let timer;
    async function refresh() {
      try {
        const data = await liveRequest(path, undefined, abort.signal);
        if (!abort.signal.aborted) setResult({ path, data });
      } catch (error) {
        if (!abort.signal.aborted) setResult((old) => ({ path, error: error.message, data: old.path === path ? old.data : null }));
      }
      if (!abort.signal.aborted) timer = setTimeout(refresh, 2000);
    }
    refresh();
    return () => { abort.abort(); clearTimeout(timer); };
  }, [path]);
  return result.path === path ? result : {};
}

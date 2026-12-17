function portalError(response, data, notifyLocked = true) {
  if (response.status === 423 && data.error === 'ACCOUNT_LOCKED' && notifyLocked) {
    window.dispatchEvent(new CustomEvent('portal-account-locked', { detail: data }));
  }
  const error = new Error(data.message || data.error || 'Request failed (' + response.status + ')');
  error.status = response.status;
  error.payload = data;
  return error;
}

export async function portalFetch(path, { method = 'GET', body, token, signal, notifyLocked = true } = {}) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(path, {
    method, headers, signal, body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw portalError(response, data, notifyLocked);
  return data;
}

export async function triggerDownload(path, filename, token) {
  const response = await fetch(path, {
    headers: token ? { Authorization: 'Bearer ' + token } : {},
  });
  if (!response.ok) throw portalError(response, await response.json().catch(() => ({})));
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

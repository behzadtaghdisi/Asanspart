// The panel API client. Every call goes under the panel's secret base path,
// which the server writes into index.html.
export const BASE = document.querySelector('meta[name="asp-base"]')?.getAttribute('content') ?? '';

export interface FieldError {
  field: string;
  code: string;
  message: string;
}

export class ApiError extends Error {
  status: number;
  code: string;
  field?: string;
  fields?: FieldError[];
  params?: Record<string, unknown>;
  constructor(status: number, body: { code?: string; error?: string; field?: string; fields?: FieldError[]; params?: Record<string, unknown> }) {
    super(body.error || `HTTP ${status}`);
    this.status = status;
    this.code = body.code || 'error';
    this.field = body.field;
    this.fields = body.fields;
    this.params = body.params;
  }
}

function csrfToken(): string {
  const m = document.cookie.match(/(?:^|;\s*)asp_csrf=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : '';
}

// Without a limit a request that got lost on the way (a changed network, a
// VPN that switched) leaves the page loading for good. The panel itself gives
// up on reading after 25 s; actions such as installing a core take longer.
const READ_TIMEOUT = 30_000;
const ACTION_TIMEOUT = 130_000;

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (method !== 'GET') headers['X-CSRF-Token'] = csrfToken();
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res: Response;
  let text = '';
  const stop = new AbortController();
  const timer = setTimeout(() => stop.abort(), method === 'GET' ? READ_TIMEOUT : ACTION_TIMEOUT);
  try {
    res = await fetch(`${BASE}/api${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: stop.signal,
    });
    if (res.status !== 204) text = await res.text();
  } catch {
    if (stop.signal.aborted) throw new ApiError(0, { code: 'timeout', error: 'the panel did not answer in time' });
    throw new ApiError(0, { code: 'network', error: 'network error' });
  } finally {
    clearTimeout(timer);
  }
  if (res.status === 204) return undefined as T;
  let data: any = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (!res.ok) {
    const err = new ApiError(res.status, data ?? {});
    if (res.status === 401 && !path.startsWith('/auth/')) window.dispatchEvent(new Event('asp:unauthorized'));
    throw err;
  }
  return data as T;
}

export const get = <T,>(path: string) => api<T>('GET', path);
export const post = <T,>(path: string, body?: unknown) => api<T>('POST', path, body ?? {});
export const put = <T,>(path: string, body: unknown) => api<T>('PUT', path, body);
export const patch = <T,>(path: string, body: unknown) => api<T>('PATCH', path, body);
export const del = <T,>(path: string, body?: unknown) => api<T>('DELETE', path, body);

export function qs(params: Record<string, string | number | undefined | null | false>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '' && v !== false && v !== 0) p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : '';
}

/** upload sends a file as the raw request body (backups, exports). */
export async function upload<T = unknown>(path: string, file: Blob): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE}/api${path}`, {
      method: 'POST',
      headers: { Accept: 'application/json', 'X-CSRF-Token': csrfToken(), 'Content-Type': 'application/octet-stream' },
      credentials: 'same-origin',
      body: file,
    });
  } catch {
    throw new ApiError(0, { code: 'network', error: 'network error' });
  }
  const text = await res.text();
  let data: any = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (!res.ok) throw new ApiError(res.status, data ?? {});
  return data as T;
}

/** download fetches a file the API makes and saves it in the browser. */
export async function download(path: string, fallbackName: string): Promise<void> {
  const res = await fetch(`${BASE}/api${path}`, { credentials: 'same-origin' });
  if (!res.ok) {
    let data: any = {};
    try {
      data = await res.json();
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, data);
  }
  const m = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '');
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement('a');
  a.href = url;
  a.download = m?.[1] ?? fallbackName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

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

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (method !== 'GET') headers['X-CSRF-Token'] = csrfToken();
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res: Response;
  try {
    res = await fetch(`${BASE}/api${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, { code: 'network', error: 'network error' });
  }
  if (res.status === 204) return undefined as T;
  let data: any = null;
  const text = await res.text();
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
